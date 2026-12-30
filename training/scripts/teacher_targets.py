#!/usr/bin/env python3
"""Soft targets of a teacher ensemble on a finished WORK's training table, for `train --soft-targets`.

For experiments only (issue #291, distillation); nothing here runs in the release pipeline.

Usage (from the repository root, with the training virtual environment and shrike_core importable, as for
`train`; not `-I`, which would drop PYTHONPATH):
    python3 training/scripts/teacher_targets.py WORK OUT.npz MEMBER [MEMBER ...] [--combine median|mean]

Each MEMBER is a finished WORK after `export`. The teacher is one graph of the members' quantised models
(`export/model.onnx`, what export ships), combined as `scripts/stability.py ensemble` combines them: `median`
(default; an odd number of members, issue #284) or `mean`. It scores every row of WORK's training table
(`augment/train.tokens.gz`) in an ONNX Runtime session as the engine builds one, and writes OUT.npz:

    probabilities   float32 [rows, classes], the teacher's probabilities of each table row, in table order
    table_sha256    SHA-256 of `augment/train.tokens.gz`, which `train --soft-targets` checks
    members         the members' `export/model.onnx` SHA-256 values, in the order given
    combine         `median` or `mean`

Only the training table is read: no validation or test row. Every MEMBER must share WORK's augment stage
(the same training table), so the teacher's members never saw rows other than the student's. Prints a JSON
summary, including OUT.npz's SHA-256.
"""

import argparse
import json
import pathlib
import sys

import numpy as np

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from shrike_training import data  # noqa: E402
from shrike_training import model as M  # noqa: E402
from shrike_training.manifest import Manifest  # noqa: E402
from shrike_training.stage import read_stage, sha256_file  # noqa: E402

BATCH = 8192


def build(manifest, work, out, members, combine="median"):
    """Writes OUT.npz; returns the summary."""
    import onnx

    import stability
    from shrike_training import bundlecheck

    work, out = pathlib.Path(work), pathlib.Path(out)
    members = [pathlib.Path(m) for m in members]
    if not members:
        raise SystemExit("at least one member is needed")
    if combine == "median" and len(members) % 2 == 0:
        raise SystemExit(f"a median teacher needs an odd number of members, not {len(members)}")
    aug = read_stage(work, "augment", manifest)
    for m in members:
        read_stage(m, "export", manifest)
        if sha256_file(m / "augment" / "stage.json") != sha256_file(work / "augment" / "stage.json"):
            raise SystemExit(f"{m} has another augment stage than {work}: its training table differs")
    path = data.records_path_table(work / "augment" / "train.jsonl.gz")
    table = data.read_table(path, data.sequence_length(aug))
    teacher = stability.merge([onnx.load(str(m / "export" / "model.onnx")) for m in members], onnx, combine)
    sess = bundlecheck.session(teacher.SerializeToString())
    name = sess.get_inputs()[0].name
    probs = np.concatenate([sess.run(["probabilities"], {name: table[i:i + BATCH].astype(np.int64)})[0]
                            for i in range(0, len(table), BATCH)]).astype(np.float32)
    if probs.shape != (len(table), len(M.CLASSES)) or not np.isfinite(probs).all():
        raise SystemExit(f"the teacher gave {probs.shape} probabilities for {len(table)} rows")
    table_sha = sha256_file(path)
    member_sha = [sha256_file(m / "export" / "model.onnx") for m in members]
    with open(out, "wb") as f:
        np.savez(f, probabilities=probs, table_sha256=np.array(table_sha), members=np.array(member_sha),
                 combine=np.array(combine))
    return {"rows": len(table), "classes": len(M.CLASSES), "combine": combine, "members": len(members),
            "table_sha256": table_sha, "out_sha256": sha256_file(out),
            "mean_benign_probability": round(float(probs[:, data.BENIGN].mean()), 6)}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--manifest", type=pathlib.Path, default=HERE.parent / "data" / "manifest.yaml")
    p.add_argument("--combine", choices=("median", "mean"), default="median")
    p.add_argument("work", type=pathlib.Path)
    p.add_argument("out", type=pathlib.Path)
    p.add_argument("members", type=pathlib.Path, nargs="+")
    args = p.parse_args(argv)
    print(json.dumps(build(Manifest(args.manifest), args.work, args.out, args.members, args.combine), indent=1))


if __name__ == "__main__":
    main()
