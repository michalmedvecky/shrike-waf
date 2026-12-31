#!/usr/bin/env python3
"""Token tables of transfer record files, built as the reference work's training table was (issue #296, section 4).

For experiments only (arm D2); nothing here runs in the release pipeline.

Usage (from the repository root, with shrike_core importable, as for `extract`; on the training host):

    python3 training/scripts/transfer_tables.py OUT REFERENCE_WORK RECORDS [RECORDS ...]

Each RECORDS is a file that `transfer_split.py` wrote (`NAME.jsonl.gz`, `NAME-held.jsonl.gz`): common request
records of the transfer set. Its `transfer.json` must sit beside it and list it, by name and SHA-256, as a
part's kept file or its held-back file; `tables.json` records which (`role`: `kept` or `held`, with the part's
name and `transfer.json`'s SHA-256), so `train --transfer` can refuse a held-back table: the student never
reads the held-back part (#296, section 3). Each becomes `OUT/<same name>` as extracted records (the extract stage's format:
normalised fields with their window references) and its token table `OUT/<name>.tokens.gz` beside it
(training/README.md, "Token tables"). The fields come from the Rust normaliser and the windows from
`shrike_core.tokens`, exactly as `extract` makes them. The prefilter version is the one the reference
work's augment stage recorded, and this shrike_core module must be the one that stage ran with
(`windows.check_versions`): same normaliser, prefilter, window and token layout, and module build. So a
transfer row is tokenised as the student's training rows were.

Nothing is deduplicated or dropped here (`transfer_split.py` did that): one extracted record per record,
in order. Writes `OUT/tables.json` with, for each file, its input SHA-256, records, rows, window counts and
the SHA-256 of both outputs; `scripts/teacher_targets.py --table OUT/NAME.jsonl.gz` then scores the table.
Prints the report.
"""

import argparse
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shrike_training import extract, records, windows  # noqa: E402
from shrike_training.stage import sha256_file  # noqa: E402


class TablesError(ValueError):
    """The inputs or the module do not allow a table that matches the reference."""


def reference_augment(work):
    """The reference work's augment stage.json, after checking this shrike_core matches it."""
    path = pathlib.Path(work) / "augment" / "stage.json"
    if not path.is_file():
        raise TablesError(f"{path} is missing: the reference must be a work after augment")
    doc = json.loads(path.read_text(encoding="utf-8"))
    try:
        windows.check_versions(doc, "augment")
    except windows.StageError as e:
        raise TablesError(str(e)) from None
    return doc


def split_role(path):
    """(part name, role `kept` or `held`, transfer.json's SHA-256) of a file transfer_split.py wrote."""
    path = pathlib.Path(path)
    made = path.parent / "transfer.json"
    if not made.is_file():
        raise TablesError(f"{made} is missing: a transfer table is built from transfer_split.py's output")
    doc = json.loads(made.read_text(encoding="utf-8"))
    digest = sha256_file(path)
    for name, part in doc.get("parts", {}).items():
        for role in ("kept", "held"):
            if part.get(f"{role}_file") == path.name:
                if part.get(f"{role}_sha256") != digest:
                    raise TablesError(f"{path} does not match its hash in {made}")
                return name, role, sha256_file(made)
    raise TablesError(f"{made} does not list {path.name}")


def build(out, reference, inputs):
    """Writes OUT/<name> and its token table for each input, and OUT/tables.json; returns the report."""
    out = pathlib.Path(out)
    if out.exists() and any(out.iterdir()):
        raise TablesError(f"{out} is not empty")
    names = [pathlib.Path(p).name for p in inputs]
    for p in inputs:
        split_role(p)
    if not inputs or len(set(names)) != len(names) or not all(n.endswith(".jsonl.gz") for n in names):
        raise TablesError(f"inputs must be records files (*.jsonl.gz) with distinct names, not {names}")
    aug = reference_augment(reference)
    prefilter = windows.recorded_prefilter_version(aug)
    out.mkdir(parents=True, exist_ok=True)
    report = {"reference": str(reference), "reference_augment_sha256": sha256_file(pathlib.Path(reference) /
                                                                                   "augment" / "stage.json"),
              "shrike_core": windows.versions(prefilter), "files": {}}
    for path in map(pathlib.Path, inputs):
        part, role, made = split_role(path)
        rep = {"input": str(path), "input_sha256": sha256_file(path), "part": part, "role": role,
               "transfer_json_sha256": made}
        dest = out / path.name

        def extracted(table):
            for rec in records.read_jsonl_gz(path):
                if rec.get("label") != "benign" or "request" not in rec:
                    raise TablesError(f"{path}: record {rec.get('id')} is not a benign request record")
                fields, partial, payload = extract.fields_of(rec)
                yield extract.extracted(rec, fields, partial, payload, table)

        with windows.TokenTable(windows.table_path(dest), prefilter) as table:
            rep["records"] = records.write_jsonl_gz(dest, extracted(table))
        rep |= table.stats
        rep["records_sha256"] = sha256_file(dest)
        rep["table"] = windows.table_path(dest).name
        rep["table_sha256"] = sha256_file(windows.table_path(dest))
        errors = windows.check_file(dest)
        if errors:
            raise TablesError(f"{dest}: " + "; ".join(errors))
        report["files"][path.name] = rep
    (out / "tables.json").write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("out", type=pathlib.Path)
    p.add_argument("reference", type=pathlib.Path, help="the WORK whose augment stage fixes the tokenisation")
    p.add_argument("inputs", type=pathlib.Path, nargs="+")
    a = p.parse_args(argv)
    try:
        rep = build(a.out, a.reference, a.inputs)
    except TablesError as e:
        print(f"transfer_tables: {e}", file=sys.stderr)
        return 1
    print(json.dumps(rep, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
