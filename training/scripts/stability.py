"""Seed-stability candidates of issue #226: a new WORK whose model replaces a trained run's last epoch.

For experiments only; nothing here runs in the release pipeline. Each command makes a new WORK, OUT, that
shares the data stages (ingest to augment) of a finished WORK by hard links, and writes the stage that
changes, so `export` (or, for an ensemble, `calibrate`) and the later stages run on it as usual:

    swa      BASE EPOCHS OUT [--last K]   the mean of the weights after the last K epochs (default 5), with the
                                          batch-normalisation statistics measured again on training windows;
                                          writes OUT/train/
    select   BASE EPOCHS OUT              the epoch with the highest validation cmdi detection at 0.1% FPR on
                                          validation benign requests (request score as the engine computes it,
                                          a tie goes to the later epoch); writes OUT/train/
    ensemble OUT BASE [BASE ...] [--combine mean|median]
                                          one graph that combines the exported models of the BASEs (each after
                                          `export`); writes OUT/train/ (the first BASE's) and OUT/export/, with
                                          its golden vectors. Every BASE must have the first BASE's split,
                                          augment and network shape. `mean` (default): the mean of the members'
                                          probabilities. `median` (odd number of members, issue #284): the
                                          benign probability is the median of the members', so a window's score
                                          (1 - benign, C6) is the median of the members' scores; the attack
                                          classes share the rest in the proportions of the members' mean, so a
                                          row still sums to 1 and the engine's attack class is the mean's

EPOCHS is the directory `train --keep-epochs` wrote for BASE. Every command takes --manifest (default
training/data/manifest.yaml) and --device (default auto).
"""

import argparse
import json
import math
import os
import pathlib
import shutil
import sys
import time

import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from shrike_training import data  # noqa: E402
from shrike_training import model as M  # noqa: E402
from shrike_training import train  # noqa: E402
from shrike_training.manifest import Manifest  # noqa: E402
from shrike_training.stage import read_stage, sha256_file, write_stage  # noqa: E402

DATA_STAGES = ("ingest", "extract", "split", "augment")
SELECT_FPR = 0.001
BN_BATCHES = 200


def new_work(base, out, copy=()):
    """OUT with BASE's data stages as hard links, and copies of the stages in copy."""
    if out.exists():
        raise SystemExit(f"{out} exists")
    out.mkdir(parents=True)
    for stage in DATA_STAGES:
        (out / stage).mkdir()
        for p in (base / stage).iterdir():
            os.link(p, out / stage / p.name)
    for stage in copy:
        shutil.copytree(base / stage, out / stage)


def epochs_of(path):
    files = sorted(path.glob("epoch-*.pt"))
    if not files:
        raise SystemExit(f"{path}: no epoch-NN.pt files")
    return files


def write_train(manifest, base, out, net, torch, candidate):
    """OUT/train/ for net, with BASE's train report and what the candidate is."""
    doc = read_stage(base, "train", manifest)
    d = out / "train"
    d.mkdir()
    net.eval()
    with np.load(base / "train" / "check.npz") as z:
        check_tokens = z["tokens"]
    train.write_model(d, net, check_tokens, torch)
    shutil.copy2(base / "train" / "log.jsonl", d / "log.jsonl")
    report = dict(doc["report"])
    report["candidate"] = candidate
    write_stage(out, "train", manifest, doc["inputs"], report)


def network(state, torch, dev, config=None):
    net = M.torch_model(config)
    net.load_state_dict(state)
    return net.to(dev)


def device(name, torch):
    return torch.device(("cuda" if torch.cuda.is_available() else "cpu") if name == "auto" else name)


def swa(args, manifest, torch):
    files = epochs_of(args.epochs)[-args.last:]
    saved = [torch.load(f, map_location="cpu", weights_only=False) for f in files]
    if any(c["config"] != saved[0]["config"] for c in saved):
        raise SystemExit("swa: the epochs were saved with different architectures")
    states = [c["state_dict"] for c in saved]
    avg = {}
    for k in states[0]:
        if states[0][k].dtype.is_floating_point:
            avg[k] = sum(s[k] for s in states) / len(states)
        else:
            avg[k] = states[-1][k].clone()
    dev = device(args.device, torch)
    net = network(avg, torch, dev, saved[0]["config"])
    # Batch normalisation: the averaged weights need their own statistics. One pass over training windows drawn
    # as train draws them, in train mode without gradients, with a cumulative mean (momentum None).
    width = data.sequence_length(read_stage(args.base, "augment", manifest))
    table, labels, _rep = data.load(args.base / "augment" / "train.jsonl.gz", width, manifest)
    rows = np.flatnonzero(labels >= 0)
    probs, _shares = train._class_probabilities(labels[rows].astype(np.int64), train.DEFAULTS["benign_share"])
    rng = np.random.default_rng([args.seed, 2])
    bns = [m for m in net.modules() if isinstance(m, torch.nn.BatchNorm1d)]
    for m in bns:
        m.reset_running_stats()
        m.momentum = None
    net.train()
    with torch.no_grad():
        for _ in range(BN_BATCHES):
            idx = rng.choice(len(rows), size=train.DEFAULTS["batch_size"], replace=True, p=probs)
            net.logits(torch.from_numpy(table[rows[idx]].astype(np.int64)).to(dev))
    for m in bns:
        m.momentum = 0.1
    write_train(manifest, args.base, args.out, net, torch,
                {"kind": "swa", "epochs": [int(f.stem.split("-")[1]) for f in files], "bn_batches": BN_BATCHES,
                 "bn_seed": [args.seed, 2]})
    print(f"swa: epochs {[f.name for f in files]} -> {args.out}")


def validation_metric(net, vtable, reqs, torch, dev):
    """(cmdi detection, threshold, per-class detection) at SELECT_FPR on validation benign requests."""
    net.eval()
    with torch.no_grad():
        s = torch.cat([1.0 - torch.softmax(net.logits(torch.from_numpy(vtable[i:i + 8192].astype(np.int64)).to(dev)),
                                           dim=1)[:, data.BENIGN] for i in range(0, len(vtable), 8192)])
    scores, _partial = data.request_scores(s.double().cpu().numpy(), reqs)
    label = np.array(reqs.label)
    t, _allowed, _ok = data.threshold_at_fpr(scores[label == data.BENIGN], SELECT_FPR)
    per = {c: float((scores[label == i] >= t).mean()) for i, c in enumerate(data.CLASSES)
           if i != data.BENIGN and (label == i).any()}
    return per.get("cmdi", float("nan")), t, per


def select(args, manifest, torch):
    files = epochs_of(args.epochs)
    dev = device(args.device, torch)
    width = data.sequence_length(read_stage(args.base, "augment", manifest))
    vtable, _vl, _rep, reqs = data.load(args.base / "split" / "validation.jsonl.gz", width, manifest, requests=True)
    rows, best = [], None
    for f in files:
        saved = torch.load(f, map_location="cpu", weights_only=False)
        state = saved["state_dict"]
        net = network(state, torch, dev, saved["config"])
        cmdi, t, per = validation_metric(net, vtable, reqs, torch, dev)
        epoch = int(f.stem.split("-")[1])
        if math.isnan(cmdi):
            raise SystemExit(f"select: epoch {epoch} has no validation cmdi detection (no cmdi request in "
                             "validation?), so there is nothing to select on")
        rows.append({"epoch": epoch, "cmdi": cmdi, "threshold": t, "per_class": per})
        print(f"select: epoch {epoch} validation cmdi {cmdi:.4f} at {t:.4f}")
        if best is None or cmdi >= best[0]:
            best = (cmdi, epoch, state, saved["config"])
    net = network(best[2], torch, dev, best[3])
    write_train(manifest, args.base, args.out, net, torch,
                {"kind": "select", "metric": f"validation cmdi request detection at {SELECT_FPR:.1%} FPR",
                 "epoch": best[1], "epochs": rows})
    print(f"select: epoch {best[1]} -> {args.out}")


# What the members of an ensemble must share: OUT is measured on the first BASE's data, so every BASE must have
# been trained on the same split and augment, with the same network shape (and so the same token layout).
SHARED = ("split/stage.json", "augment/stage.json", "train/config.json")


def unshared(bases):
    """The files of SHARED that differ between the first BASE and another one, as "BASE: file" (empty: none)."""
    first = {rel: sha256_file(bases[0] / rel) for rel in SHARED}
    return [f"{b}: {rel}" for b in bases[1:] for rel in SHARED if sha256_file(b / rel) != first[rel]]


COMBINES = ("mean", "median")


def median_nodes(outputs, out="probabilities"):
    """Nodes and initializers for the median combination of `outputs` (each [batch, 8]), as `merge` documents.

    ONNX has no median operator: the members' benign columns are stacked on a new leading axis (never the batch
    axis, so rows stay independent, C6), TopK takes the (n+1)/2 largest along it and Gather the last of them,
    which for an odd n is the median. Default-domain operators only, no control flow (C6).
    """
    from onnx import TensorProto, helper

    n = len(outputs)
    if n % 2 == 0:
        raise SystemExit(f"a median ensemble needs an odd number of members, not {n}")
    def c(name, kind, vals):  # a 1-D tensor for a list, a scalar otherwise
        return helper.make_tensor(name, kind, [len(vals)], vals) if isinstance(vals, list) else \
            helper.make_tensor(name, kind, [], [vals])

    inits = [c("med_axis0", TensorProto.INT64, [0]), c("med_axis1", TensorProto.INT64, [1]),
             c("med_k", TensorProto.INT64, [(n + 1) // 2]), c("med_last", TensorProto.INT64, (n - 1) // 2),
             c("med_b0", TensorProto.INT64, [0]), c("med_b1", TensorProto.INT64, [1]), c("med_a1", TensorProto.INT64, [8]),
             c("med_one", TensorProto.FLOAT, 1.0), c("med_tiny", TensorProto.FLOAT, 1e-30)]
    nodes = []
    for i, o in enumerate(outputs):
        nodes.append(helper.make_node("Slice", [o, "med_b0", "med_b1", "med_axis1"], [f"med_ben{i}"]))
        nodes.append(helper.make_node("Unsqueeze", [f"med_ben{i}", "med_axis0"], [f"med_stk{i}"]))
    nodes += [helper.make_node("Concat", [f"med_stk{i}" for i in range(n)], ["med_stack"], axis=0),
              helper.make_node("TopK", ["med_stack", "med_k"], ["med_top", "med_top_idx"], axis=0, largest=1, sorted=1),
              helper.make_node("Gather", ["med_top", "med_last"], ["med_benign"], axis=0),
              helper.make_node("Mean", list(outputs), ["med_mean"]),
              helper.make_node("Slice", ["med_mean", "med_b1", "med_a1", "med_axis1"], ["med_att"]),
              helper.make_node("ReduceSum", ["med_att", "med_axis1"], ["med_att_sum"], keepdims=1),
              helper.make_node("Max", ["med_att_sum", "med_tiny"], ["med_att_den"]),
              helper.make_node("Div", ["med_att", "med_att_den"], ["med_att_share"]),
              helper.make_node("Sub", ["med_one", "med_benign"], ["med_rest"]),
              helper.make_node("Mul", ["med_att_share", "med_rest"], ["med_att_out"]),
              helper.make_node("Concat", ["med_benign", "med_att_out"], [out], axis=1, name="ensemble_median")]
    return nodes, inits


def merge(models, onnx, combine="mean"):
    """One graph: input `tokens`, output `probabilities`, the models' probabilities combined (`mean` or `median`)."""
    from onnx import helper

    nodes, inits, means = [], [], []
    for i, m in enumerate(models):
        g = onnx.compose.add_prefix(m, f"m{i}_").graph
        for n in g.node:
            n.input[:] = ["tokens" if x == f"m{i}_tokens" else x for x in n.input]
            nodes.append(n)
        inits.extend(g.initializer)
        means.append(f"m{i}_probabilities")
    if combine == "median":
        more, extra = median_nodes(means)
        nodes += more
        inits += extra
    else:
        nodes.append(helper.make_node("Mean", means, ["probabilities"], name="ensemble_mean"))
    g0 = models[0].graph
    graph = helper.make_graph(nodes, "ensemble", list(g0.input), list(g0.output), inits)
    out = helper.make_model(graph, opset_imports=list(models[0].opset_import),
                            producer_name=models[0].producer_name)
    out.ir_version = models[0].ir_version
    onnx.checker.check_model(out)
    return out


def latency(model_bytes, tokens, repeats=200):
    """Median seconds per call of 32 windows, one thread, the engine's session config."""
    import onnxruntime as ort

    from shrike_training import bundlecheck

    opts = ort.SessionOptions()
    opts.intra_op_num_threads = opts.inter_op_num_threads = 1
    for k, v in bundlecheck.SESSION_CONFIG:
        opts.add_session_config_entry(k, v)
    sess = ort.InferenceSession(model_bytes, opts)
    x = {sess.get_inputs()[0].name: tokens}
    for _ in range(20):
        sess.run(None, x)
    times = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        sess.run(None, x)
        times.append(time.perf_counter() - t0)
    return float(np.median(times))


def ensemble(args, manifest):
    import onnx
    import shrike_core

    from shrike_training import bundlecheck, export, windows

    bases = args.bases
    if args.combine == "median" and len(bases) % 2 == 0:
        raise SystemExit(f"a median ensemble needs an odd number of members, not {len(bases)}")
    for b in bases:
        read_stage(b, "export", manifest)
    differ = unshared(bases)
    if differ:
        raise SystemExit(f"the ensemble's members must share {bases[0]}'s data and network shape; these differ:\n"
                         + "\n".join(differ))
    new_work(bases[0], args.out, copy=("train",))
    q = [onnx.load(str(b / "export" / "model.onnx")) for b in bases]
    f = [onnx.load(str(b / "export" / "model-float.onnx")) for b in bases]
    quant_bytes = merge(q, onnx, args.combine).SerializeToString()
    float_bytes = merge(f, onnx, args.combine).SerializeToString()
    bundlecheck.check_model_proto(quant_bytes)
    bundlecheck.check_session_io(quant_bytes)
    if len(quant_bytes) > bundlecheck.MAX_FILE_BYTES[1]:
        raise SystemExit(f"model.onnx is {len(quant_bytes)} bytes, C6 allows {bundlecheck.MAX_FILE_BYTES[1]}")
    params = [M.count_parameters(train.load_weights(b)) for b in bases]
    sp = read_stage(args.out, "split", manifest)
    kinds = list(shrike_core.LOCATION_KINDS)
    values = export._synthetic_values(kinds) + export._real_values(args.out, manifest, sp["report"]["line"])
    prefilter = windows.recorded_prefilter_version(sp)
    vectors = export.golden_vectors(quant_bytes, values, kinds, prefilter)
    errors = export.coverage_errors(vectors, kinds, prefilter)
    if errors:
        raise SystemExit("the golden vectors do not cover what C6 requires:\n" + "\n".join(errors))
    vectors_bytes = export.dump_vectors(vectors)
    local = export.verify(quant_bytes, vectors_bytes, prefilter)
    if not local["passed"]:
        raise SystemExit(f"the golden check fails on this machine: {local['error']}")
    # The ensemble's own quantisation loss, measured as export measures it (spec 10.2): evaluate reads it.
    quant = export.quantisation_check(float_bytes, quant_bytes, args.out, data.sequence_length(sp), manifest)
    if not quant["passed"]:
        raise SystemExit(f"quantisation costs {quant['loss']:.4f} detection, at most {quant['max_loss']} is allowed")
    with np.load(bases[0] / "train" / "check.npz") as z:
        tokens = z["tokens"].astype(np.int64)
    single = (bases[0] / "export" / "model.onnx").read_bytes()
    lat = {"ensemble_seconds": latency(quant_bytes, tokens), "single_seconds": latency(single, tokens),
           "windows_per_call": int(len(tokens)), "threads": 1}
    lat["ratio"] = lat["ensemble_seconds"] / lat["single_seconds"]
    d = args.out / "export"
    d.mkdir()
    (d / "model.onnx").write_bytes(quant_bytes)
    (d / "model-float.onnx").write_bytes(float_bytes)
    (d / "vectors.jsonl").write_bytes(vectors_bytes)
    report = {"candidate": {"kind": "ensemble", "combine": args.combine, "members": [str(b) for b in bases],
                            "member_parameters": params, "latency": lat},
              "parameters": sum(params), "model_bytes": len(quant_bytes),
              "single_model_bytes": len(single), "golden_check": local, "line": sp["report"]["line"],
              "vectors": {"records": len(vectors)}, "quantisation": quant}
    if sum(params) > M.MAX_PARAMETERS:
        raise SystemExit(f"the ensemble has {sum(params)} parameters, spec 9.2 allows {M.MAX_PARAMETERS}")
    inputs = {"train/stage.json": sha256_file(args.out / "train" / "stage.json"),
              "split/stage.json": sha256_file(args.out / "split" / "stage.json")}
    write_stage(args.out, "export", manifest, inputs, report)
    print(f"ensemble ({args.combine}): {len(bases)} models, {sum(params)} parameters, {len(quant_bytes)} bytes, "
          f"latency x{lat['ratio']:.2f} -> {args.out}")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--manifest", type=pathlib.Path,
                   default=pathlib.Path(__file__).resolve().parents[1] / "data" / "manifest.yaml")
    p.add_argument("--device", default="auto")
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("swa", "select"):
        c = sub.add_parser(name)
        c.add_argument("base", type=pathlib.Path)
        c.add_argument("epochs", type=pathlib.Path)
        c.add_argument("out", type=pathlib.Path)
        if name == "swa":
            c.add_argument("--last", type=int, default=5)
            c.add_argument("--seed", type=int, default=train.SEED, help="seed of the batch-normalisation pass")
    c = sub.add_parser("ensemble")
    c.add_argument("out", type=pathlib.Path)
    c.add_argument("bases", type=pathlib.Path, nargs="+")
    c.add_argument("--combine", choices=COMBINES, default="mean",
                   help="mean of the members' probabilities, or the median of their benign probability (#284)")
    args = p.parse_args(argv)
    manifest = Manifest(args.manifest)
    if args.command == "ensemble":
        return ensemble(args, manifest)
    import torch

    if args.command == "swa":
        new_work(args.base, args.out)
        return swa(args, manifest, torch)
    new_work(args.base, args.out)
    return select(args, manifest, torch)


if __name__ == "__main__":
    main()
