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

Fixed seeds make a CPU run repeat exactly (`torch.use_deterministic_algorithms`);
on a GPU some kernels are not bit-reproducible, which is why the bundle is
reproducible only from the `bundle` stage on (C6, "Digest").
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
DEFAULTS = {"epochs": 20, "batch_size": 512, "lr": 2e-3, "weight_decay": 1e-4, "benign_share": 0.5}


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


def run(manifest, work, epochs=None, batch_size=None, lr=None, device="auto", log=print):
    import torch

    aug = read_stage(work, "augment", manifest)
    sp = read_stage(work, "split", manifest)
    width = data.sequence_length(aug)
    hp = dict(DEFAULTS)
    hp.update({k: v for k, v in {"epochs": epochs, "batch_size": batch_size, "lr": lr}.items() if v is not None})

    t0 = time.monotonic()
    table, labels, train_rep = data.load(work / "augment" / "train.jsonl.gz", width, manifest)
    data.check_conflicts(train_rep, "augment/train.jsonl.gz")
    vtable, vlabels, val_rep = data.load(work / "split" / "validation.jsonl.gz", width, manifest)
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
    torch.manual_seed(SEED)
    np_rng = np.random.default_rng(SEED)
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
    epoch_size = len(rows)
    steps = max(1, epoch_size // hp["batch_size"])
    opt = torch.optim.AdamW(net.parameters(), lr=hp["lr"], weight_decay=hp["weight_decay"])
    sched = torch.optim.lr_scheduler.OneCycleLR(opt, max_lr=hp["lr"], total_steps=steps * hp["epochs"],
                                                pct_start=0.1)
    loss_fn = torch.nn.CrossEntropyLoss()

    out = fresh_dir(work, "train")
    log_lines = []
    t1 = time.monotonic()
    for epoch in range(hp["epochs"]):
        net.train()
        draw = np_rng.choice(len(rows), size=steps * hp["batch_size"], replace=True, p=probs)
        draw_t = torch.from_numpy(draw).to(dev)
        total = 0.0
        for s in range(steps):
            idx = draw_t[s * hp["batch_size"]:(s + 1) * hp["batch_size"]]
            loss = loss_fn(net.logits(x_all[idx]), y_all[idx])
            opt.zero_grad(set_to_none=True)
            loss.backward()
            opt.step()
            sched.step()
            total += float(loss.detach())
        entry = {"epoch": epoch + 1, "loss": total / steps, "lr": sched.get_last_lr()[0],
                 "seconds": round(time.monotonic() - t1, 1)}
        entry.update(_validate(net, vx, vy, loss_fn, torch))
        log_lines.append(entry)
        log(f"train: epoch {entry['epoch']}/{hp['epochs']} loss {entry['loss']:.4f} "
            f"val_loss {entry.get('val_loss', float('nan')):.4f}")
    train_seconds = time.monotonic() - t1

    net.eval()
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
        "seed": SEED,
        "hyperparameters": hp,
        "architecture": M.config(),
        "parameters": n_params,
        "class_shares": shares,
        "steps_per_epoch": steps,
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
    write_stage(work, "train", manifest, inputs, report)
    return report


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


def load_weights(work):
    """The folded float weights of the trained model (export), without PyTorch."""
    config = json.loads((work / "train" / "config.json").read_text(encoding="utf-8"))
    if config != M.config():
        raise ValueError("the train stage ran with another architecture; rerun train")
    with np.load(work / "train" / "weights.npz") as z:
        return {k: z[k] for k in z.files}
