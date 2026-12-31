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

Within the benign half every distinct row is drawn equally often by default
(`benign_weight` `uniform`), so a value most requests carry (`Accept: */*`)
weighs the same as one seen once. `benign_weight` `sqrt` or `log`, an
experiment (issue #275; arm W1 uses `sqrt`), draws each benign row in
proportion to sqrt(n) or log(1 + n), n being how many fields of benign
training records use it (at least 1): common values are seen more often, and
a value seen once is still drawn. The class shares do not change.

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

**Soft targets** (distillation, issue #291, an experiment): with
`soft_targets`, a file `scripts/teacher_targets.py` wrote (a teacher's
probabilities for every row of the training table, with the table's
SHA-256, which must match), the window loss is
`(1 - soft_weight) * cross-entropy to the label + soft_weight *
cross-entropy to the teacher's probabilities`, on the same draws, batch and
forward pass, at temperature 1. Only the rows the window batches draw from
(labelled rows) get the soft term; the bag loss and the validation loss stay
on the labels. Without `soft_targets` training is unchanged.

**Transfer rows** (arm D2, issue #296, an experiment): with `transfer`, one or more pairs of a transfer token
table (`scripts/transfer_tables.py`, built with this work's tokenisation) and the teacher's probabilities of
its rows (`scripts/teacher_targets.py --table`, whose table SHA-256 must match), every step also draws
`TRANSFER_SHARE` (one third) of the batch size in extra windows, uniformly from each table's rows and split
equally between the tables, from their own generator, so the labelled window draws and the bag draws are
exactly those of a run without them (the report's `labelled_draws_sha256` shows it). Their loss is
`transfer_weight` (default 0.5) times the cross-entropy to the teacher's probabilities, at temperature 1,
added to the batch loss; they have no labels. They go through the same forward pass as the window batch
and the bags. With `transfer_weight` 0 nothing is drawn: training is exactly that without transfer (the
D1-W control of #296), and the files are still checked and recorded. Validation is unchanged.

`bag_batch` (64) and `bag_weight` (1.0) are first values, not tuned: 64
bags of at most 32 candidates keep the extra forward pass within a few
times the 512-window batch, and weight 1 gives one bag loss the same scale
as the window loss it is added to. Tuning them needs a validation set
independent of the training targets (#117).
"""

import hashlib
import json
import os
import pathlib
import platform
import time

import numpy as np

from . import data
from . import model as M
from .stage import fresh_dir, read_stage, sha256_file, write_stage

SEED = 20261210
DEFAULTS = {"epochs": 20, "batch_size": 512, "lr": 2e-3, "weight_decay": 1e-4, "benign_share": 0.5,
            "bag_batch": 64, "bag_weight": 1.0, "benign_weight": "uniform"}
BENIGN_WEIGHTS = ("uniform", "sqrt", "log")
# Arm D2 (issue #296): extra transfer windows per step, as a share of the batch size; fixed, not tuned.
TRANSFER_SHARE = 1 / 3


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


def benign_row_weights(uses, form):
    """sqrt(n) or log(1 + n) per row (`benign_weight` `sqrt` or `log`), n the row's benign uses counted at least 1."""
    n = np.maximum(np.asarray(uses, dtype=np.float64), 1.0)
    if form == "sqrt":
        return np.sqrt(n)
    if form == "log":
        return np.log1p(n)
    raise ValueError(f"no benign row weight {form!r}")


def _weight_summary(uses, form):
    """Benign rows, their weights and use counts, for the report of a weighted run."""
    if not len(uses):
        return {"rows": 0}
    w = benign_row_weights(uses, form)
    return {"rows": int(len(uses)), "weight_min": float(w.min()), "weight_max": float(w.max()),
            "weight_mean": float(w.mean()), "weight_of_top_1000": float(np.sort(w)[-1000:].sum() / w.sum()),
            "uses_quantiles": {q: int(np.quantile(uses, float(q))) for q in ("0.5", "0.9", "0.99", "1.0")}}


def _class_probabilities(labels, benign_share, benign_weight=None):
    """Per-row sampling probabilities: benign_share for benign, the rest by sqrt of class size.

    benign_weight: None draws benign rows uniformly; else a weight per row (aligned with labels), and the
    benign share is spread over the benign rows in proportion to it.
    """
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
    if benign_weight is not None:
        is_benign = labels == data.BENIGN
        w = np.asarray(benign_weight, dtype=np.float64)[is_benign]
        if is_benign.any():
            if not (w > 0).all():
                raise ValueError("benign row weights must be positive")
            p[is_benign] = share[data.BENIGN] * w / w.sum()
    return p / p.sum(), {c: float(share[i]) for i, c in enumerate(data.CLASSES)}


def run(manifest, work, epochs=None, batch_size=None, lr=None, device="auto", log=print, seed=None,
        keep_epochs=None, benign_weight=None, model_width=None, soft_targets=None, soft_weight=None,
        transfer=None, transfer_weight=None):
    """seed: None for SEED, the default every release uses; another value only for experiments (noise floor).

    keep_epochs: a directory outside WORK's stage directories, for experiments only (issue #226, seed
    stability): the weights at the end of every epoch go there as `epoch-NN.pt`. Saving them changes nothing
    in training: the exported model is still the last epoch's.

    benign_weight: None or `uniform` (the default every release uses), or `sqrt` or `log` for the experiment
    of issue #275 (module docstring); recorded with the hyperparameters.

    model_width: None for the spec 9.2 baseline, or one of model.WIDTHS (channels and hidden units), for experiments
    only (issue #291); recorded in the architecture.

    soft_targets, soft_weight: the teacher file of `scripts/teacher_targets.py` and the soft term's weight
    (default 0.5), for experiments only (issue #291, module docstring); recorded with the hyperparameters and,
    by SHA-256, with the stage inputs.

    transfer, transfer_weight: a list of (transfer records file, its teacher targets file) and the weight of
    their loss (default 0.5), for experiments only (issue #296, module docstring); recorded with the
    hyperparameters and, by SHA-256, with the stage inputs.
    """
    import torch

    aug = read_stage(work, "augment", manifest)
    sp = read_stage(work, "split", manifest)
    width = data.sequence_length(aug)
    hp = dict(DEFAULTS)
    hp.update({k: v for k, v in {"epochs": epochs, "batch_size": batch_size, "lr": lr,
                                 "benign_weight": benign_weight}.items() if v is not None})
    if soft_weight is not None and soft_targets is None:
        raise ValueError("soft_weight needs soft_targets")
    if soft_targets is not None:
        hp["soft_weight"] = 0.5 if soft_weight is None else float(soft_weight)
        if not 0.0 <= hp["soft_weight"] <= 1.0:
            raise ValueError(f"soft_weight must be from 0 to 1, not {hp['soft_weight']}")
    if transfer_weight is not None and not transfer:
        raise ValueError("transfer_weight needs transfer")
    if transfer:
        hp["transfer_weight"] = 0.5 if transfer_weight is None else float(transfer_weight)
        hp["transfer_share"] = TRANSFER_SHARE
        if not hp["transfer_weight"] >= 0.0:
            raise ValueError(f"transfer_weight must be 0 or more, not {hp['transfer_weight']}")
    if hp["benign_weight"] not in BENIGN_WEIGHTS:
        raise ValueError(f"benign_weight must be one of {BENIGN_WEIGHTS}, not {hp['benign_weight']!r}")

    t0 = time.monotonic()
    table, labels, train_rep, bags, uses = data.load(work / "augment" / "train.jsonl.gz", width, manifest,
                                                     bags=True, benign_uses=True)
    data.check_conflicts(train_rep, "augment/train.jsonl.gz")
    vtable, vlabels, val_rep, vbags = data.load(work / "split" / "validation.jsonl.gz", width, manifest, bags=True)
    rows = np.flatnonzero(labels >= 0)
    if rows.size == 0:
        raise ValueError("no labelled training windows in augment/train.jsonl.gz")
    rlabels = labels[rows].astype(np.int64)
    weighted = hp["benign_weight"] != "uniform"
    weights = benign_row_weights(uses[rows], hp["benign_weight"]) if weighted else None
    probs, shares = _class_probabilities(rlabels, hp["benign_share"], weights)
    if weights is not None:
        train_rep["benign_weights"] = _weight_summary(uses[rows][rlabels == data.BENIGN], hp["benign_weight"])
    vrows = np.flatnonzero(vlabels >= 0)
    soft = None
    if soft_targets is not None:
        soft, train_rep["soft_targets"] = _soft_targets(soft_targets, work, len(table))
    parts = []
    if transfer:
        train_rep["transfer"] = []
        for records_path, targets_path in transfer:
            ttable, tprobs, summary = _transfer_part(records_path, targets_path, work, width)
            parts.append((ttable, tprobs))
            train_rep["transfer"].append(summary)
        # One teacher for every target file (#300 review S1): same members in the same order, same combine.
        teachers = ([("--soft-targets", train_rep["soft_targets"])] if soft_targets is not None else []) + \
            [(f"--transfer-targets {p['table']}", p) for p in train_rep["transfer"]]
        first = teachers[0][1]
        for name, other in teachers[1:]:
            if (other["members"], other["combine"]) != (first["members"], first["combine"]):
                raise ValueError(f"{name} comes from another teacher than {teachers[0][0]}: members "
                                 f"{other['members']} ({other['combine']}) against {first['members']} "
                                 f"({first['combine']}); all targets must come from one teacher")
    load_seconds = time.monotonic() - t0

    if device == "auto":
        device = "cuda" if torch.cuda.is_available() else "cpu"
    dev = torch.device(device)
    seed = SEED if seed is None else int(seed)
    torch.manual_seed(seed)
    np_rng = np.random.default_rng(seed)
    bag_rng = np.random.default_rng([seed, 1])  # bags draw apart, so the window draws never depend on them
    transfer_rng = np.random.default_rng([seed, 2])  # transfer draws apart too
    if dev.type == "cpu":
        torch.use_deterministic_algorithms(True)
        torch.set_num_threads(min(8, os.cpu_count() or 1))
    else:
        torch.use_deterministic_algorithms(True, warn_only=True)
        os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
        torch.backends.cudnn.benchmark = False

    net = M.torch_model(M.config(model_width)).to(dev)
    n_params = M.parameters(net)
    if n_params > M.MAX_PARAMETERS:
        raise ValueError(f"the model has {n_params} parameters, spec 9.2 allows {M.MAX_PARAMETERS}")
    x_all = torch.from_numpy(table[rows].astype(np.int64)).to(dev)
    y_all = torch.from_numpy(rlabels).to(dev)
    q_all = torch.from_numpy(soft[rows]).to(dev) if soft is not None else None
    vx = torch.from_numpy(vtable[vrows].astype(np.int64)).to(dev)
    vy = torch.from_numpy(vlabels[vrows].astype(np.int64)).to(dev)
    max_len = max([len(r) for r, _c, _k in bags + vbags], default=1)
    if bags:
        bx_all, b_idx, b_mask, b_y = _bag_tensors(bags, table, max_len, torch, dev)
        bag_probs, bag_shares = _class_probabilities(np.array([c for _r, c, _k in bags]), 0.0)
    else:
        bag_shares = {}
    vbag = _bag_tensors(vbags, vtable, max_len, torch, dev) if vbags else None
    # Transfer windows per step and table (none at weight 0: training is then exactly that without them).
    per_part = []
    if parts and hp["transfer_weight"] > 0:
        extra = int(hp["batch_size"] * TRANSFER_SHARE)
        per_part = [extra // len(parts) + (i < extra % len(parts)) for i in range(len(parts))]
        if min(per_part) < 1:
            raise ValueError(f"{len(parts)} transfer tables need a batch of at least {len(parts) * 3} windows")
        tx_all = [torch.from_numpy(t.astype(np.int64)).to(dev) for t, _p in parts]
        tq_all = [torch.from_numpy(p).to(dev) for _t, p in parts]
        train_rep["transfer_windows_per_step"] = per_part
    draws_hash = hashlib.sha256()
    epoch_size = len(rows)
    steps = max(1, epoch_size // hp["batch_size"])
    opt = torch.optim.AdamW(net.parameters(), lr=hp["lr"], weight_decay=hp["weight_decay"])
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=hp["lr"], total_steps=steps * hp["epochs"],
                                                pct_start=0.1)
    loss_fn = torch.nn.CrossEntropyLoss()

    out = fresh_dir(work, "train")
    if keep_epochs is not None:
        keep_epochs = pathlib.Path(keep_epochs)
        keep_epochs.mkdir(parents=True, exist_ok=True)
    log_lines = []
    t1 = time.monotonic()
    def window_loss(logits, idx):
        hard = loss_fn(logits, y_all[idx])
        if q_all is None:
            return hard
        w = hp["soft_weight"]
        soft_ce = -(q_all[idx] * torch.log_softmax(logits, dim=1)).sum(dim=1).mean()
        return (1.0 - w) * hard + w * soft_ce

    for epoch in range(hp["epochs"]):
        net.train()
        draw = np_rng.choice(len(rows), size=steps * hp["batch_size"], replace=True, p=probs)
        draws_hash.update(draw.astype("<i8").tobytes())
        draw_t = torch.from_numpy(draw).to(dev)
        if bags:
            bdraw = bag_rng.choice(len(bags), size=steps * hp["bag_batch"], replace=True, p=bag_probs)
            draws_hash.update(bdraw.astype("<i8").tobytes())
            bdraw_t = torch.from_numpy(bdraw).to(dev)
        tdraw_t = [torch.from_numpy(transfer_rng.integers(0, len(t), size=steps * n)).to(dev)
                   for (t, _p), n in zip(parts, per_part)]
        total = total_bag = total_transfer = 0.0
        for s in range(steps):
            idx = draw_t[s * hp["batch_size"]:(s + 1) * hp["batch_size"]]
            tsel = [d[s * n:(s + 1) * n] for d, n in zip(tdraw_t, per_part)]
            tx = [x[i] for x, i in zip(tx_all, tsel)] if per_part else []
            n_t = sum(per_part)
            if bags:
                bsel = bdraw_t[s * hp["bag_batch"]:(s + 1) * hp["bag_batch"]]
                m = b_mask[bsel]
                width_b = int(m.sum(dim=1).max())
                m = m[:, :width_b]
                bi = b_idx[bsel][:, :width_b]
                # One forward pass for windows and bag candidates (batch normalisation).
                logits = net.logits(torch.cat([x_all[idx], *tx, bx_all[bi[m]]]))
                n = len(idx)
                full = logits.new_zeros((len(bsel), width_b, logits.shape[1]))
                full[m] = logits[n + n_t:]
                lb = bag_loss(full, m, b_y[bsel], torch)
                loss = window_loss(logits[:n], idx) + hp["bag_weight"] * lb
                total_bag += float(lb.detach())
            else:
                logits = net.logits(torch.cat([x_all[idx], *tx]))
                n = len(idx)
                loss = window_loss(logits[:n], idx)
            if per_part:
                q = torch.cat([p[i] for p, i in zip(tq_all, tsel)])
                lt = -(q * torch.log_softmax(logits[n:n + n_t], dim=1)).sum(dim=1).mean()
                loss = loss + hp["transfer_weight"] * lt
                total_transfer += float(lt.detach())
            opt.zero_grad(set_to_none=True)
            loss.backward()
            opt.step()
            sched.step()
            total += float(loss.detach())
        entry = {"epoch": epoch + 1, "loss": total / steps, "lr": sched.get_last_lr()[0],
                 "seconds": round(time.monotonic() - t1, 1)}
        if bags:
            entry["bag_loss"] = total_bag / steps
        if per_part:
            entry["transfer_loss"] = total_transfer / steps
        entry.update(_validate(net, vx, vy, loss_fn, torch))
        if vbag is not None:
            entry["val_attack_requests_at_0.5"] = _validate_bags(net, vbag, torch)
        log_lines.append(entry)
        if keep_epochs is not None:
            torch.save({"epoch": epoch + 1, "config": net.config,
                        "state_dict": {k: v.detach().cpu().clone() for k, v in net.state_dict().items()}},
                       keep_epochs / f"epoch-{epoch + 1:02d}.pt")
        log(f"train: epoch {entry['epoch']}/{hp['epochs']} loss {entry['loss']:.4f} "
            f"val_loss {entry.get('val_loss', float('nan')):.4f}")
    train_seconds = time.monotonic() - t1

    net.eval()
    picks = {"train": _bag_picks(net, bags, bx_all, b_idx, b_mask, torch) if bags else {},
             "validation": _bag_picks(net, vbags, *vbag[:3], torch) if vbag is not None else {}}
    check_tokens = (vtable[vrows[:32]] if len(vrows) else table[rows[:32]]).astype(np.int64)
    write_model(out, net, check_tokens, torch)
    with open(out / "log.jsonl", "w", encoding="utf-8") as f:
        for e in log_lines:
            f.write(json.dumps(e, sort_keys=True) + "\n")

    report = {
        "seed": seed,
        "hyperparameters": hp,
        "architecture": net.config,
        "parameters": n_params,
        "class_shares": shares,
        "bag_class_shares": bag_shares,
        "bag_picks": picks,
        "steps_per_epoch": steps,
        "labelled_draws_sha256": draws_hash.hexdigest(),
        "train_data": train_rep,
        "validation_data": val_rep,
        "final": log_lines[-1],
        "device": device,
        "device_name": torch.cuda.get_device_name(dev) if dev.type == "cuda" else platform.processor() or platform.machine(),
        "versions": {"torch": torch.__version__, "numpy": np.__version__, "python": platform.python_version()},
        "seconds": {"load": round(load_seconds, 1), "train": round(train_seconds, 1)},
        "line": sp["report"]["line"],
    }
    inputs = {"augment/stage.json": sha256_file(work / "augment" / "stage.json"),
              "split/stage.json": sha256_file(work / "split" / "stage.json")}
    if soft_targets is not None:
        inputs["soft_targets"] = sha256_file(soft_targets)
    for i, part in enumerate(train_rep.get("transfer", [])):
        inputs[f"transfer/{i}/table"] = part["table_sha256"]
        inputs[f"transfer/{i}/targets"] = part["targets_sha256"]
    write_stage(work, "train", manifest, inputs, report)
    return report


def _soft_targets(path, work, rows):
    """The teacher's probabilities of every training table row, after checking they belong to this table."""
    table_path = data.records_path_table(work / "augment" / "train.jsonl.gz")
    with np.load(path, allow_pickle=False) as z:
        probs = z["probabilities"]
        table_sha = str(z["table_sha256"])
        summary = {"sha256": sha256_file(path), "table_sha256": table_sha, "combine": str(z["combine"]),
                   "members": [str(m) for m in z["members"]]}
    if table_sha != sha256_file(table_path):
        raise ValueError(f"{path}: the soft targets belong to another training table (augment/train.tokens.gz)")
    if probs.shape != (rows, len(M.CLASSES)) or probs.dtype != np.float32 or not np.isfinite(probs).all():
        raise ValueError(f"{path}: expected float32 probabilities of shape {(rows, len(M.CLASSES))}, "
                         f"not {probs.dtype} {probs.shape}")
    if np.abs(probs.sum(axis=1) - 1.0).max() > 1e-3 or (probs < 0).any():
        raise ValueError(f"{path}: the rows are not probability distributions")
    return probs, summary


def _transfer_part(records_path, targets_path, work, width):
    """(token table, teacher probabilities, summary) of one transfer table, after checking they belong together.

    The table must come from scripts/transfer_tables.py with this work's augment stage (its tables.json says so,
    and lists the table's SHA-256) and be a part's kept file, never its held-back file; the targets must be the
    teacher's probabilities of exactly that table. The records' labels are never read: only the targets.
    """
    records_path, targets_path = pathlib.Path(records_path), pathlib.Path(targets_path)
    table_path = data.records_path_table(records_path)
    made = records_path.parent / "tables.json"
    if not made.is_file():
        raise ValueError(f"{made} is missing: a transfer table comes from scripts/transfer_tables.py")
    doc = json.loads(made.read_text(encoding="utf-8"))
    table_sha = sha256_file(table_path)
    entry = doc.get("files", {}).get(records_path.name)
    if doc.get("reference_augment_sha256") != sha256_file(work / "augment" / "stage.json"):
        raise ValueError(f"{table_path} was tokenised for another augment stage than this work's")
    if entry is None or entry.get("table_sha256") != table_sha:
        raise ValueError(f"{table_path} is not the table {made} lists")
    if entry.get("role") != "kept":
        raise ValueError(f"{table_path} is a transfer part's {entry.get('role')} file, not its kept file: the student "
                         "never reads the held-back part (#296)")
    table = data.read_table(table_path, width)
    with np.load(targets_path, allow_pickle=False) as z:
        probs = z["probabilities"]
        summary = {"records": str(records_path), "part": entry.get("part"), "table": table_path.name,
                   "rows": int(len(table)),
                   "table_sha256": table_sha, "targets_sha256": sha256_file(targets_path),
                   "targets_table_sha256": str(z["table_sha256"]), "combine": str(z["combine"]),
                   "members": [str(m) for m in z["members"]]}
    if summary["targets_table_sha256"] != table_sha:
        raise ValueError(f"{targets_path}: the teacher targets belong to another table than {table_path}")
    if probs.shape != (len(table), len(M.CLASSES)) or probs.dtype != np.float32 or not np.isfinite(probs).all():
        raise ValueError(f"{targets_path}: expected float32 probabilities of shape {(len(table), len(M.CLASSES))}, "
                         f"not {probs.dtype} {probs.shape}")
    if np.abs(probs.sum(axis=1) - 1.0).max() > 1e-3 or (probs < 0).any():
        raise ValueError(f"{targets_path}: the rows are not probability distributions")
    if not len(table):
        raise ValueError(f"{table_path} has no rows")
    summary["mean_teacher_benign"] = round(float(probs[:, data.BENIGN].mean()), 6)
    return table, probs, summary


def write_model(out, net, check_tokens, torch):
    """model.pt, weights.npz, config.json and check.npz of a trained network (net ends up on the CPU)."""
    state = {k: v.detach().cpu() for k, v in net.state_dict().items()}
    torch.save({"config": net.config, "state_dict": state}, out / "model.pt")
    # Batch normalisation folded in, as NumPy arrays: what export reads, so
    # the later stages need no PyTorch.
    np.savez(out / "weights.npz", **M.folded_weights(state))
    with torch.no_grad():
        check_probs = net.cpu()(torch.from_numpy(check_tokens)).numpy()
    np.savez(out / "check.npz", tokens=check_tokens, probabilities=check_probs)
    (out / "config.json").write_text(data.dumps(net.config), encoding="utf-8")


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
    try:
        M.check_config(config)
    except ValueError:
        raise ValueError("the train stage ran with another architecture; rerun train") from None
    with np.load(work / "train" / "weights.npz") as z:
        return {k: z[k] for k in z.files}
