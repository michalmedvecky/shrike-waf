"""Command line: one command per stage (spec 10.2).

Usage (from training/, or with training/ on PYTHONPATH):

    python3 -m shrike_training ingest  --raw RAW --work WORK [--source NAME ...]
    python3 -m shrike_training extract --work WORK [--prefilter-version 1|2]
    python3 -m shrike_training split   --work WORK [--line public|private]
    python3 -m shrike_training check-split --work WORK
    python3 -m shrike_training augment --work WORK
    python3 -m shrike_training check-augment --work WORK
    python3 -m shrike_training run     --raw RAW --work WORK [--prefilter-version 1|2]   (the four in order)
    python3 -m shrike_training train   --work WORK [--epochs N] [--batch-size N] [--lr X] [--device auto|cpu|cuda]
                                       [--seed N] [--keep-epochs DIR] [--benign-weight uniform|sqrt|log]
                                       [--width 64|80|96|112|128] [--soft-targets FILE [--soft-weight X]]
                                       [--transfer RECORDS --transfer-targets NPZ ... [--transfer-weight X]]
    python3 -m shrike_training export  --work WORK
    python3 -m shrike_training verify-vectors --work WORK  (golden check on this machine's architecture)
    python3 -m shrike_training calibrate --work WORK [--workers N]
    python3 -m shrike_training evaluate  --work WORK [--workers N]
    python3 -m shrike_training bundle    --work WORK [--name general] [--version 0.1.0]
    python3 -m shrike_training model     --work WORK   (train, export, calibrate, evaluate, bundle)

Every command takes --manifest (default training/data/manifest.yaml).
Exit codes: 0 success, 1 failure, 2 usage error.
"""

import argparse
import json
import pathlib
import sys

from . import adapters, augment, bundlecheck, extract, ingest, split
from .manifest import DEFAULT_MANIFEST, Manifest, ManifestError
from .stage import StageError


def _prefilter_option(c):
    import shrike_core

    c.add_argument("--prefilter-version", type=int, choices=shrike_core.PREFILTER_VERSIONS,
                   default=shrike_core.PREFILTER_VERSION,
                   help="prefilter version of the run (contract C6; default the newest, "
                        f"{shrike_core.PREFILTER_VERSION}); later stages inherit it from extract's report")


def _parser():
    p = argparse.ArgumentParser(prog="python3 -m shrike_training", description="Shrike training data pipeline.")
    sub = p.add_subparsers(dest="command", required=True)

    def cmd(name, help, raw=False, split=False):
        c = sub.add_parser(name, help=help)
        c.add_argument("--manifest", type=pathlib.Path, default=DEFAULT_MANIFEST)
        c.add_argument("--work", type=pathlib.Path, required=True, help="work directory; each stage writes WORK/<stage>/")
        if raw:
            c.add_argument("--raw", type=pathlib.Path, required=True,
                           help="local copy of the data: recordings/benign/<run>/ and sources/<name>/")
            c.add_argument("--source", action="append", dest="sources", metavar="NAME",
                           help="ingest only this source (repeatable); default every source that can be read")
        if split:
            c.add_argument("--line", choices=("public", "private"), default="public",
                           help="model line: public trains only on public_model sources (default)")
        return c

    cmd("ingest", "read manifest sources into common records", raw=True)
    c = cmd("extract", "normalise records with shrike_core and deduplicate")
    _prefilter_option(c)
    cmd("split", "assign train, validation and test by source", split=True)
    cmd("check-split", "verify a finished split again, for example after copying WORK (spec 10.4)")
    c = cmd("augment", "variants of training attacks, and the test evasion subset")
    c.add_argument("--recorded-cmdi", action="store_true",
                   help="arm A: also place the recorded cmdi values of train in templates of benign train requests")
    cmd("check-augment", "verify a finished augment stage again (spec 10.4, transform lists)")
    _prefilter_option(cmd("run", "ingest, extract, split and augment", raw=True, split=True))
    c = cmd("train", "train the model with fixed seeds")
    c.add_argument("--epochs", type=int)
    c.add_argument("--batch-size", type=int)
    c.add_argument("--lr", type=float)
    c.add_argument("--device", default="auto", help="auto (CUDA if available, else CPU), cpu or cuda")
    c.add_argument("--seed", type=int, help="training seed, for experiments only (default train.SEED, recorded "
                                            "in stage.json)")
    c.add_argument("--keep-epochs", type=pathlib.Path, metavar="DIR",
                   help="also save the weights after every epoch to DIR, for experiments only (issue #226)")
    c.add_argument("--benign-weight", choices=("uniform", "sqrt", "log"),
                   help="benign row sampling: uniform (default), or sqrt or log of the row's benign uses, for "
                        "experiments only (issue #275)")
    c.add_argument("--width", type=int, choices=(64, 80, 96, 112, 128),
                   help="channels and hidden units (default: the spec 9.2 baseline, 128), for experiments only "
                        "(issue #291)")
    c.add_argument("--soft-targets", type=pathlib.Path, metavar="FILE",
                   help="a teacher's probabilities of the training rows (scripts/teacher_targets.py), mixed into "
                        "the window loss, for experiments only (issue #291)")
    c.add_argument("--soft-weight", type=float, help="weight of the soft term, 0 to 1 (default 0.5)")
    c.add_argument("--transfer", type=pathlib.Path, action="append", metavar="RECORDS",
                   help="a transfer table's records file (scripts/transfer_tables.py); repeat for each table, each "
                        "with its --transfer-targets, for experiments only (issue #296)")
    c.add_argument("--transfer-targets", type=pathlib.Path, action="append", metavar="NPZ",
                   help="the teacher's probabilities of the matching --transfer table (teacher_targets.py --table)")
    c.add_argument("--transfer-weight", type=float, help="weight of the transfer loss (default 0.5)")
    cmd("export", "ONNX export, int8 quantisation and its check, golden vectors")
    cmd("verify-vectors", "run the golden check of the exported model on this machine (C6, both architectures)")
    for name, help in (("calibrate", "fit the six thresholds on benign validation requests through the engine"),
                       ("evaluate", "evaluation report on the test set through the engine (spec 11.3)")):
        c = cmd(name, help)
        c.add_argument("--workers", type=int, help="engine inference workers (default: half the CPUs, at most 8)")
    for name, help in (("bundle", "build the .swm bundle and its model card (C6)"),
                       ("model", "train, export, calibrate, evaluate and bundle, after run")):
        c = cmd(name, help)
        c.add_argument("--name", default="general")
        c.add_argument("--version", default="0.1.0")
        if name == "model":
            c.add_argument("--epochs", type=int)
            c.add_argument("--device", default="auto")
            c.add_argument("--workers", type=int)
    return p


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        manifest = Manifest(args.manifest)
        work = args.work
        if args.command in ("ingest", "run"):
            doc = ingest.run(manifest, args.raw, work, args.sources)
            _summary("ingest", {n: r["records"] for n, r in doc["report"]["sources"].items()})
        if args.command in ("extract", "run"):
            doc = extract.run(manifest, work, args.prefilter_version)
            _summary("extract", {n: r["written"] for n, r in doc["report"]["sources"].items()})
            _summary("extract windows", {n: r["windows"] for n, r in doc["report"]["sources"].items()})
        if args.command in ("split", "run"):
            rep = split.run(manifest, work, args.line)
            _summary(f"split ({rep['line']} line)", {s: r["records"] for s, r in rep["splits"].items()})
        if args.command in ("augment", "run"):
            rep = augment.run(manifest, work, getattr(args, "recorded_cmdi", False))
            _summary("augment", {"train": rep["train"]["records"], "train_variants": rep["train"]["variants"],
                                 "test-evasion": rep["test_evasion"]["records"]})
        if args.command in ("train", "model"):
            from . import train

            tables, targets = getattr(args, "transfer", None) or [], getattr(args, "transfer_targets", None) or []
            if len(tables) != len(targets):
                raise ValueError(f"{len(tables)} --transfer but {len(targets)} --transfer-targets: give one each")
            rep = train.run(manifest, work, args.epochs, getattr(args, "batch_size", None), getattr(args, "lr", None),
                            args.device, seed=getattr(args, "seed", None),
                            keep_epochs=getattr(args, "keep_epochs", None),
                            benign_weight=getattr(args, "benign_weight", None),
                            model_width=getattr(args, "width", None),
                            soft_targets=getattr(args, "soft_targets", None),
                            soft_weight=getattr(args, "soft_weight", None),
                            transfer=list(zip(tables, targets)) or None,
                            transfer_weight=getattr(args, "transfer_weight", None))
            _summary("train", {"parameters": rep["parameters"], "device": rep["device"],
                               "seconds": rep["seconds"]["train"], "final": rep["final"]})
        if args.command in ("export", "model"):
            from . import export

            rep = export.run(manifest, work)
            _summary("export", {"model_bytes": rep["model_bytes"], "quantisation_loss": rep["quantisation"]["loss"],
                                "vectors": rep["vectors"]["records"], "arch": rep["golden_check"]["arch"]})
        if args.command == "verify-vectors":
            from . import export

            rep = export.verify_run(manifest, work)
            _summary("verify-vectors", {k: rep[k] for k in ("arch", "passed", "largest_difference", "cpu_flags")})
            if not rep["passed"]:
                print(rep["error"], file=sys.stderr)
                return 1
        if args.command in ("calibrate", "model"):
            from . import calibrate

            rep = calibrate.run(manifest, work, args.workers)
            _summary("calibrate", {"benign_requests": rep["benign_requests"], "thresholds": rep["thresholds"]})
        if args.command in ("evaluate", "model"):
            from . import evaluate

            rep = evaluate.run(manifest, work, args.workers)
            e = rep["evaluation"]
            _summary("evaluate", {k: e[k] for k in ("benign_requests", "false_positive_rate", "attack_requests",
                                                    "detection_rate", "evasion_requests", "gates_passed")})
        if args.command in ("bundle", "model"):
            from . import bundle

            rep = bundle.run(manifest, work, args.name, args.version)
            _summary("bundle", rep)
        if args.command in ("check-split", "check-augment"):
            name = args.command.split("-")[1]
            errors = (split if name == "split" else augment).check(manifest, work)
            for e in errors:
                print(e, file=sys.stderr)
            if errors:
                return 1
            print(f"{name}: check passed")
    except (ManifestError, StageError, ingest.IngestError, adapters.SourceError, bundlecheck.BundleError, OSError,
            ValueError) as e:
        print(f"{args.command} failed: {e}", file=sys.stderr)
        return 1
    return 0


def _summary(stage, counts):
    print(f"{stage}: " + json.dumps(counts, sort_keys=True))
