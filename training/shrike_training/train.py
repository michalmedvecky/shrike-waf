"""Stage `train` (spec 10.2): trains the tier 1 model with fixed seeds.

Reads `WORK/augment/train.jsonl.gz` (the split's train records and the
augmented attack variants) for training and `WORK/split/validation.jsonl.gz`
for the validation numbers it logs. Writes `WORK/train/`:

- `model.pt`: the PyTorch state dict and the architecture's config;
- `log.jsonl`: one line per epoch (loss, validation loss and window-level
  rates). This is the local experiment tracker of spec 10.2: a file in the
  work directory, so nothing about the data leaves the machine (spec 10.5);
- `stage.json` with the report: data counts, hyperparameters, seed, device,
  library versions and timings.

The model exported is the last epoch's: validation is logged, not used to
pick an epoch, which keeps a first model free of selection bias. Spec 10.4
forbids model selection on test, not on validation: early stopping on
validation loss is allowed and planned, best with a validation split more
independent of training (held-out groups or applications); never on test.
Window labels come from `data.load` (issue #102); `train` fails when rows
that are both attack and benign exceed `data.MAX_CONFLICT_SHARE`.

- `check.npz`: PyTorch's probabilities for 32 validation windows, which
  `export` checks the float graph against.

Batches are drawn per epoch with fixed class proportions: half benign, half
attacks, the attack half shared between the classes in proportion to the
square root of their row counts, so small classes are seen often without
being repeated as often as the largest one.

**Attack requests** (the attack lab, issue #102 point 1) say which request
is an attack, not which field. They train through a multiple-instance loss
(`bag_loss`): each step also draws `bag_batch` requests (classes shared by
the square root of their counts, like the windows; from their own
generator, so the window draws do not depend on the bags) and, for each,
takes the candidate window (`data.load`, `bags=True`: the windows the
engine scores, minus every byte-identical value curated benign traffic
also has) that the model currently finds most attack-like, and trains that
one window towards the request's class. One window is enough for the
engine to flag a request (it takes the highest window score), so this is
the label the request gives; the other candidates are left alone, neither
attack nor benign. A request with no attack in it (a crawl inside a tool's
window) still trains one window as attack: the filter does not detect such
requests, and the label noise is not measured. After the last epoch the
report counts the field each bag's pick comes from (`bag_picks`, kind and
header or cookie name, for train and validation), so a loss that locks onto
a tool fingerprint (a cookie, a path, a header) instead of the payload
shows up. The bag rows go through the network in the same forward pass as
the window batch, so batch normalisation sees one batch.

`bag_batch` (64) and `bag_weight` (1.0) are first values, not tuned: 64
bags of at most 32 candidates keep the extra forward pass within a few
times the 512-window batch, and weight 1 gives one bag loss the same scale
as the window loss it is added to. Tuning them needs a validation set
independent of the training targets (#117).
"""

import json
import os
import platform
import time

import numpy as np

from . import data
from . import model as M
from .stage import fresh_dir, read_stage, sha256_file, write_stage

SEED = 20261210
DEFAULTS = {"epochs": 20, "batch_size": 512, "lr": 2e-3, "weight_decay": 1e-4, "benign_share": 0.5,
            "bag_batch": 64, "bag_weight": 1.0}


def bag_loss(logits, mask, y, torch):
    """Multiple-instance loss of a batch of bags.

    logits [B, L, classes], mask [B, L] (True for a real candidate), y [B].
    For each bag, the candidate with the highest attack score (1 - p_benign)
    is trained towards the bag's class with cross-entropy; the choice itself
    carries no gradient.
    """
    with torch.no_grad():
        score = 1.0 - torch.softmax(logits, dim=2)[:, :, data.BENIGN]
        score = score.masked_fill(~mask, -1.0)
        pick = score.argmax(dim=1)
    chosen = logits[torch.arange(len(y), device=logits.device), pick]
    return torch.nn.functional.cross_entropy(chosen, y)


def _bag_tensors(bags, table, max_len, torch, dev):
    """(bag tokens [U, width], index matrix [B, max_len] into them, mask, labels) on dev."""
    rows = np.unique(np.concatenate([r for r, _c, _k in bags]))
    where = {int(r): i for i, r in enumerate(rows)}
    idx = np.zeros((len(bags), max_len), dtype=np.int64)
    mask = np.zeros((len(bags), max_len), dtype=bool)
    for b, (r, _c, _k) in enumerate(bags):
        idx[b, :len(r)] = [where[int(x)] for x in r]
        mask[b, :len(r)] = True
    y = np.array([c for _r, c, _k in bags], dtype=np.int64)
    return (torch.from_numpy(table[rows].astype(np.int64)).to(dev), torch.from_numpy(idx).to(dev),
            torch.from_numpy(mask).to(dev), torch.from_numpy(y).to(dev))


def _class_probabilities(labels, benign_share):
    """Per-row sampling probabilities: benign_share for benign, the rest by sqrt of class size."""
    counts = np.bincount(labels, minlength=len(data.CLASSES)).astype(np.float64)
    weight = np.sqrt(counts)
    weight[data.BENIGN] = 0.0
    attack_total = weight.sum()
    share = np.zeros_like(counts)
    if attack_total > 0:
        share = (1.0 - benign_share) * weight / attack_total
        share[data.BENIGN] = benign_share if counts[data.BENIGN] else 0.0
    else:
        share[data.BENIGN] = 1.0
    share /= share.sum()
    per_row = np.where(counts > 0, share / np.maximum(counts, 1), 0.0)
    p = per_row[labels]
    return p / p.sum(), {c: float(share[i]) for i, c in enumerate(data.CLASSES)}


WEIGHTS = "last"  # the exported weights: the last epoch's, as every release so far
BN_BATCHES = 100  # batches of training windows that re-estimate batch normalisation after averaging


def parse_weights(text):
    """`last`, `best-val` or `average-N` (N >= 2): which weights the stage exports. Returns (mode, N)."""
    if text in ("last", "best-val"):
        return text, None
    if text.startswith("average-") and text[8:].isdigit() and int(text[8:]) >= 2:
        return "average", int(text[8:])
    raise ValueError(f"weights must be last, best-val or average-N with N >= 2, not {text!r}")


def run(manifest, work, epochs=None, batch_size=None, lr=None, device="auto", log=print, seed=None,
        weights=None):
    """seed: None for SEED, the default every release uses; another value only for experiments (noise floor).

    weights: None for WEIGHTS (`last`). `best-val` exports the epoch with the lowest validation loss;
    `average-N` the mean of the last N epochs' weights, with batch normalisation re-estimated on training
    windows. Both are experiments until evaluated (issue #151).
    """
    import torch

    weights = WEIGHTS if weights is None else weights
    mode, n_avg = parse_weights(weights)

    aug = read_stage(work, "augment", manifest)
    sp = read_stage(work, "split", manifest)
    width = data.sequence_length(aug)
    hp = dict(DEFAULTS)
    hp.update({k: v for k, v in {"epochs": epochs, "batch_size": batch_size, "lr": lr}.items() if v is not None})
    if mode == "average" and n_avg > hp["epochs"]:
        raise ValueError(f"average-{n_avg} needs at least {n_avg} epochs, not {hp['epochs']}")

    t0 = time.monotonic()
    table, labels, train_rep, bags = data.load(work / "augment" / "train.jsonl.gz", width, manifest, bags=True)
    data.check_conflicts(train_rep, "augment/train.jsonl.gz")
    vtable, vlabels, val_rep, vbags = data.load(work / "split" / "validation.jsonl.gz", width, manifest, bags=True)
    rows = np.flatnonzero(labels >= 0)
    if rows.size == 0:
        raise ValueError("no labelled training windows in augment/train.jsonl.gz")
    rlabels = labels[rows].astype(np.int64)
    probs, shares = _class_probabilities(rlabels, hp["benign_share"])
    vrows = np.flatnonzero(vlabels >= 0)
    load_seconds = time.monotonic() - t0

    if device == "auto":
        device = "cuda" if torch.cuda.is_available() else "cpu"
    dev = torch.device(device)
    seed = SEED if seed is None else int(seed)
    torch.manual_seed(seed)
    np_rng = np.random.default_rng(seed)
    bag_rng = np.random.default_rng([seed, 1])  # bags draw apart, so the window draws never depend on them
    if dev.type == "cpu":
        torch.use_deterministic_algorithms(True)
        torch.set_num_threads(min(8, os.cpu_count() or 1))
    else:
        torch.use_deterministic_algorithms(True, warn_only=True)
        os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
        torch.backends.cudnn.benchmark = False

    net = M.torch_model().to(dev)
    n_params = M.parameters(net)
    if n_params > M.MAX_PARAMETERS:
        raise ValueError(f"the model has {n_params} parameters, spec 9.2 allows {M.MAX_PARAMETERS}")
    x_all = torch.from_numpy(table[rows].astype(np.int64)).to(dev)
    y_all = torch.from_numpy(rlabels).to(dev)
    vx = torch.from_numpy(vtable[vrows].astype(np.int64)).to(dev)
    vy = torch.from_numpy(vlabels[vrows].astype(np.int64)).to(dev)
    max_len = max([len(r) for r, _c, _k in bags + vbags], default=1)
    if bags:
        bx_all, b_idx, b_mask, b_y = _bag_tensors(bags, table, max_len, torch, dev)
        bag_probs, bag_shares = _class_probabilities(np.array([c for _r, c, _k in bags]), 0.0)
    else:
        bag_shares = {}
    vbag = _bag_tensors(vbags, vtable, max_len, torch, dev) if vbags else None
    epoch_size = len(rows)
    steps = max(1, epoch_size // hp["batch_size"])
    opt = torch.optim.AdamW(net.parameters(), lr=hp["lr"], weight_decay=hp["weight_decay"])
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=hp["lr"], total_steps=steps * hp["epochs"],
                                                pct_start=0.1)
    loss_fn = torch.nn.CrossEntropyLoss()

    out = fresh_dir(work, "train")
    log_lines = []
    best = avg = None  # (validation loss, epoch, state) for best-val; summed parameters for average-N
    t1 = time.monotonic()
    for epoch in range(hp["epochs"]):
        net.train()
        draw = np_rng.choice(len(rows), size=steps * hp["batch_size"], replace=True, p=probs)
        draw_t = torch.from_numpy(draw).to(dev)
        if bags:
            bdraw_t = torch.from_numpy(bag_rng.choice(len(bags), size=steps * hp["bag_batch"], replace=True,
                                                     p=bag_probs)).to(dev)
        total = total_bag = 0.0
        for s in range(steps):
            idx = draw_t[s * hp["batch_size"]:(s + 1) * hp["batch_size"]]
            if bags:
                bsel = bdraw_t[s * hp["bag_batch"]:(s + 1) * hp["bag_batch"]]
                m = b_mask[bsel]
                width_b = int(m.sum(dim=1).max())
                m = m[:, :width_b]
                bi = b_idx[bsel][:, :width_b]
                # One forward pass for windows and bag candidates (batch normalisation).
                logits = net.logits(torch.cat([x_all[idx], bx_all[bi[m]]]))
                n = len(idx)
                full = logits.new_zeros((len(bsel), width_b, logits.shape[1]))
                full[m] = logits[n:]
                lb = bag_loss(full, m, b_y[bsel], torch)
                loss = loss_fn(logits[:n], y_all[idx]) + hp["bag_weight"] * lb
                total_bag += float(lb.detach())
            else:
                loss = loss_fn(net.logits(x_all[idx]), y_all[idx])
            opt.zero_grad(set_to_none=True)
            loss.backward()
            opt.step()
            sched.step()
            total += float(loss.detach())
        entry = {"epoch": epoch + 1, "loss": total / steps, "lr": sched.get_last_lr()[0],
                 "seconds": round(time.monotonic() - t1, 1)}
        if bags:
            entry["bag_loss"] = total_bag / steps
        entry.update(_validate(net, vx, vy, loss_fn, torch))
        if vbag is not None:
            entry["val_attack_requests_at_0.5"] = _validate_bags(net, vbag, torch)
        log_lines.append(entry)
        if mode == "best-val" and (best is None or entry.get("val_loss", float("inf")) < best[0]):
            best = (entry.get("val_loss", float("inf")), epoch + 1,
                    {k: v.detach().clone() for k, v in net.state_dict().items()})
        if mode == "average" and epoch >= hp["epochs"] - n_avg:
            state = {k: v.detach().double() for k, v in net.state_dict().items() if _averaged(k)}
            avg = state if avg is None else {k: avg[k] + state[k] for k in avg}
        log(f"train: epoch {entry['epoch']}/{hp['epochs']} loss {entry['loss']:.4f} "
            f"val_loss {entry.get('val_loss', float('nan')):.4f}")
    selected = {"weights": weights, "epochs": [hp["epochs"]]}
    if mode == "best-val":
        net.load_state_dict(best[2])
        selected["epochs"] = [best[1]]
    elif mode == "average":
        current = net.state_dict()
        net.load_state_dict({k: (avg[k] / n_avg).to(current[k].dtype) if k in avg else current[k] for k in current})
        _reestimate_bn(net, x_all, bx_all if bags else None, b_idx if bags else None, b_mask if bags else None,
                       np.random.default_rng([seed, 2]), probs, bag_probs if bags else None, hp, steps, torch)
        selected["epochs"] = list(range(hp["epochs"] - n_avg + 1, hp["epochs"] + 1))
    if mode != "last":
        selected["validation"] = _validate(net, vx, vy, loss_fn, torch)
        if vbag is not None:
            selected["validation"]["val_attack_requests_at_0.5"] = _validate_bags(net, vbag, torch)
    train_seconds = time.monotonic() - t1

    net.eval()
    picks = {"train": _bag_picks(net, bags, bx_all, b_idx, b_mask, torch) if bags else {},
             "validation": _bag_picks(net, vbags, *vbag[:3], torch) if vbag is not None else {}}
    state = {k: v.detach().cpu() for k, v in net.state_dict().items()}
    torch.save({"config": M.config(), "state_dict": state}, out / "model.pt")
    # Batch normalisation folded in, as NumPy arrays: what export reads, so
    # the later stages need no PyTorch.
    np.savez(out / "weights.npz", **M.folded_weights(state))
    check_tokens = (vtable[vrows[:32]] if len(vrows) else table[rows[:32]]).astype(np.int64)
    with torch.no_grad():
        check_probs = net.cpu()(torch.from_numpy(check_tokens)).numpy()
    np.savez(out / "check.npz", tokens=check_tokens, probabilities=check_probs)
    (out / "config.json").write_text(data.dumps(M.config()), encoding="utf-8")
    with open(out / "log.jsonl", "w", encoding="utf-8") as f:
        for e in log_lines:
            f.write(json.dumps(e, sort_keys=True) + "\n")

    report = {
        "seed": seed,
        "hyperparameters": hp,
        "architecture": M.config(),
        "parameters": n_params,
        "class_shares": shares,
        "bag_class_shares": bag_shares,
        "bag_picks": picks,
        "steps_per_epoch": steps,
        "train_data": train_rep,
        "validation_data": val_rep,
        "final": log_lines[-1],
        "exported": selected,
        "device": device,
        "device_name": torch.cuda.get_device_name(dev) if dev.type == "cuda" else platform.processor() or platform.machine(),
        "versions": {"torch": torch.__version__, "numpy": np.__version__, "python": platform.python_version()},
        "seconds": {"load": round(load_seconds, 1), "train": round(train_seconds, 1)},
        "line": sp["report"]["line"],
    }
    inputs = {"augment/stage.json": sha256_file(work / "augment" / "stage.json"),
              "split/stage.json": sha256_file(work / "split" / "stage.json")}
    write_stage(work, "train", manifest, inputs, report)
    return report


def _averaged(key):
    """State entries that average-N averages: the parameters; batch normalisation statistics are re-estimated."""
    return not key.endswith(("running_mean", "running_var", "num_batches_tracked"))


def _reestimate_bn(net, x_all, bx_all, b_idx, b_mask, rng, probs, bag_probs, hp, steps, torch):
    """Batch normalisation statistics of averaged weights, from BN_BATCHES training batches shaped as in training
    (windows plus bag candidates), with a cumulative average. Its own generator, so the training draws are unchanged."""
    bns = [m for m in net.modules() if isinstance(m, torch.nn.modules.batchnorm._BatchNorm)]
    saved = [m.momentum for m in bns]
    for m in bns:
        m.reset_running_stats()
        m.momentum = None
    net.train()
    with torch.no_grad():
        for _ in range(min(BN_BATCHES, steps)):
            idx = torch.from_numpy(rng.choice(len(probs), size=hp["batch_size"], replace=True, p=probs)).to(x_all.device)
            x = x_all[idx]
            if bx_all is not None:
                bsel = torch.from_numpy(rng.choice(len(bag_probs), size=hp["bag_batch"], replace=True,
                                                   p=bag_probs)).to(x_all.device)
                m = b_mask[bsel]
                width_b = int(m.sum(dim=1).max())
                m = m[:, :width_b]
                x = torch.cat([x, bx_all[b_idx[bsel][:, :width_b][m]]])
            net.logits(x)
    for m, mom in zip(bns, saved):
        m.momentum = mom
    net.eval()


def _validate(net, vx, vy, loss_fn, torch):
    """Validation loss and window-level rates at 0.5 (for the log only)."""
    if len(vx) == 0:
        return {}
    net.eval()
    losses, scores = [], []
    with torch.no_grad():
        for s in range(0, len(vx), 4096):
            logits = net.logits(vx[s:s + 4096])
            losses.append(float(loss_fn(logits, vy[s:s + 4096])) * len(logits))
            scores.append(1.0 - torch.softmax(logits, dim=1)[:, 0])
    score = torch.cat(scores)
    benign = vy == 0
    out = {"val_loss": sum(losses) / len(vx)}
    if benign.any():
        out["val_benign_windows_at_0.5"] = float((score[benign] >= 0.5).float().mean())
    if (~benign).any():
        out["val_attack_windows_at_0.5"] = float((score[~benign] >= 0.5).float().mean())
    return out


def _bag_picks(net, bags, bx, bi, bm, torch):
    """How many bags pick a candidate of each field key (`data.field_key`) with the final model."""
    net.eval()
    with torch.no_grad():
        score = torch.cat([1.0 - torch.softmax(net.logits(bx[s:s + 4096]), dim=1)[:, data.BENIGN]
                           for s in range(0, len(bx), 4096)])
        pick = score[bi].masked_fill(~bm, -1.0).argmax(dim=1).cpu().numpy()
    counts = {}
    for (_r, _c, keys), j in zip(bags, pick):
        counts[keys[j]] = counts.get(keys[j], 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def _validate_bags(net, vbag, torch):
    """Share of validation attack requests whose best candidate window scores 0.5 or more (log only)."""
    bx, bi, bm, _by = vbag
    net.eval()
    with torch.no_grad():
        score = torch.cat([1.0 - torch.softmax(net.logits(bx[s:s + 4096]), dim=1)[:, data.BENIGN]
                           for s in range(0, len(bx), 4096)])
        best = score[bi].masked_fill(~bm, -1.0).max(dim=1).values
    return float((best >= 0.5).float().mean())


def load_weights(work):
    """The folded float weights of the trained model (export), without PyTorch."""
    config = json.loads((work / "train" / "config.json").read_text(encoding="utf-8"))
    if config != M.config():
        raise ValueError("the train stage ran with another architecture; rerun train")
    with np.load(work / "train" / "weights.npz") as z:
        return {k: z[k] for k in z.files}
