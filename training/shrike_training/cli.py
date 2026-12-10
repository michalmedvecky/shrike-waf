"""Command line: one command per stage (spec 10.2).

Usage (from training/, or with training/ on PYTHONPATH):

    python3 -m shrike_training stages
    python3 -m shrike_training ingest  --raw RAW --work WORK [--source NAME ...]
    python3 -m shrike_training extract --work WORK
    python3 -m shrike_training split   --work WORK [--line public|private] [--validation-percent N]
    python3 -m shrike_training check-split --work WORK
    python3 -m shrike_training run     --raw RAW --work WORK   (the three in order)

Every command takes --manifest (default training/data/manifest.yaml).
Exit codes: 0 success, 1 failure, 2 usage error.
"""

import argparse
import json
import pathlib
import sys

from .manifest import DEFAULT_MANIFEST, Manifest, ManifestError
from .stage import STAGES, StageError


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
            c.add_argument("--validation-percent", type=int, default=10, metavar="N")
        return c

    sub.add_parser("stages", help="show each stage's inputs and outputs")
    cmd("ingest", "read manifest sources into common records", raw=True)
    cmd("extract", "normalise records with shrike_core and deduplicate")
    cmd("split", "assign train, validation and test by source", split=True)
    cmd("check-split", "verify a written split (spec 10.4)")
    cmd("run", "ingest, extract and split", raw=True, split=True)
    return p


def main(argv=None):
    args = _parser().parse_args(argv)
    if args.command == "stages":
        for name, (ins, outs) in STAGES.items():
            print(f"{name}\n  reads:  {', '.join(ins)}\n  writes: {', '.join(outs)}")
        return 0
    # Imported here so `stages` works without the shrike_core module.
    from . import adapters, extract, ingest, split

    try:
        manifest = Manifest(args.manifest)
        work = args.work
        if args.command in ("ingest", "run"):
            doc = ingest.run(manifest, args.raw, work, args.sources)
            _summary("ingest", {n: r["records"] for n, r in doc["report"]["sources"].items()})
        if args.command in ("extract", "run"):
            doc = extract.run(manifest, work)
            _summary("extract", {n: r["written"] for n, r in doc["report"]["sources"].items()})
            print(f"extract: {doc['report']['gap']}")
        if args.command in ("split", "run"):
            rep = split.run(manifest, work, args.line, args.validation_percent)
            _summary(f"split ({rep['line']} line)", {s: r["records"] for s, r in rep["splits"].items()})
        if args.command == "check-split":
            errors = split.check(manifest, work)
            for e in errors:
                print(e, file=sys.stderr)
            if errors:
                return 1
            print("split: check passed")
    except (ManifestError, StageError, ingest.IngestError, adapters.SourceError, OSError, ValueError) as e:
        print(f"{args.command} failed: {e}", file=sys.stderr)
        return 1
    return 0


def _summary(stage, counts):
    print(f"{stage}: " + json.dumps(counts, sort_keys=True))
