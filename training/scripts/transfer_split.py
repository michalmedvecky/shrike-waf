#!/usr/bin/env python3
"""The transfer split of an unlabelled benign transfer set (issue #296, section 3).

For experiments only (arm D2); nothing here runs in the release pipeline.

Usage (from the repository root, with shrike_core importable, as for `extract`; on the training host):

    python3 training/scripts/transfer_split.py OUT REFERENCE_WORK \\
        --part NAME RECORDS KEY [--part NAME RECORDS KEY ...] \\
        [--salt d2-holdout-20261230] [--modulus 10] [--floor 2000] [--manifest PATH]

Each part is one records file of common request records (training/README.md, "Record formats"): an
`ingest` output such as `WORK/ingest/benign-lab-storage.jsonl.gz` (the lab capture), or a file that
`transfer_select.py` wrote (open-appsec). Parts are read in the order given. Nothing here depends on
which source a part comes from; the manifest decides what may enter:

- every record's source is in the manifest with split `transfer`; a source with `hosts` must hold the
  record's host (`adapters.host_of`), so no other application (Nextcloud, `cloud.lab.test`) slips in;
- records are deduplicated on the extract stage's key (`dedup.key` over the Rust normaliser's fields):
  the first record of a key is kept, across all parts;
- a record whose key is in the reference work's split (train, validation or test) is dropped. The split
  files must match the hashes the reference's `split/stage.json` lists, and this shrike_core must be the one
  the reference's extract stage wrote its keys with (normaliser version and module build,
  `reference_normaliser`): with another normaliser no key would match, and the drop would remove nothing
  while looking clean.

Part order matters: a record whose key an earlier part already holds counts as a duplicate of the later
part, against its floor. Give the lab capture first (`--part lab ... group --part oa ... dedup`), so
the floor of #296 is counted on all of the lab part.

The held-back part: a record is held back when `int(SHA-256(SALT + key), 16) mod MODULUS == 0`. KEY says
what `key` is: `group` (the record's group; for a lab capture the persona `<run>/p<n>` that ingest
assigns, so one persona's requests stay on one side) or `dedup` (the dedup key, for a source without
persona groups). Held-back records go to their own file: the student never trains on them, they are
scored only for the agreement line.

Size floor: a part with fewer than FLOOR records left after the held-back part is removed is refused, and
nothing is written but the report. It is never padded and never sampled: every other record is used.

A part keyed by `dedup` holds records back one by one, so one group (an open-appsec browsing session) can
have records on both sides; `groups_on_both_sides` is then not 0, by design.

Writes into OUT (which must be empty or missing), for each part NAME:

    NAME.jsonl.gz       the records the student may train on, in input order
    NAME-held.jsonl.gz  the held-back records, in input order
    transfer.json       counts, rules, the code commit, the manifest's and the reference's hashes, the
                        normaliser check, and every file's SHA-256

The token table and the teacher targets are built from NAME.jsonl.gz afterwards. Prints the report.
"""

import argparse
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from shrike_training import adapters, dedup, extract, records, windows  # noqa: E402
from shrike_training.manifest import DEFAULT_MANIFEST, Manifest  # noqa: E402
from shrike_training.stage import code_state, sha256_file  # noqa: E402

SALT = "d2-holdout-20261230"
MODULUS = 10
FLOOR = 2000
KEYS = ("group", "dedup")
SPLITS = ("train", "validation", "test")


class TransferError(ValueError):
    """A part may not enter the transfer set, or the reference does not match its stage."""


def held_back(key, salt=SALT, modulus=MODULUS):
    """Whether a record with this holdout key is held back."""
    return int(hashlib.sha256((salt + key).encode()).hexdigest(), 16) % modulus == 0


def reference_normaliser(work):
    """{reference, current}: the shrike_core of the reference's extract stage and this one, after refusing a mismatch.

    The reference's dedup keys were computed by its extract stage; keys computed here match them only with
    the same normaliser. Both the normaliser version and the module build (`module_sha256`) must match.
    """
    path = pathlib.Path(work) / "extract" / "stage.json"
    if not path.is_file():
        raise TransferError(f"{path} is missing: the reference's dedup keys cannot be checked against this module")
    recorded = json.loads(path.read_text(encoding="utf-8"))["report"].get("shrike_core") or {}
    current = windows.versions(recorded.get("prefilter_version"))
    pick = ("normaliser_version", "module_sha256")
    ref, cur = {k: recorded.get(k) for k in pick}, {k: current[k] for k in pick}
    if ref["normaliser_version"] != cur["normaliser_version"]:
        raise TransferError(f"the reference's keys come from normaliser {ref['normaliser_version']}, this "
                            f"shrike_core is normaliser {cur['normaliser_version']}: no key would match")
    if ref["module_sha256"] != cur["module_sha256"]:
        raise TransferError(f"the reference's keys come from shrike_core module {ref['module_sha256']}, this "
                            f"one is {cur['module_sha256']}: use the reference's build")
    return {"reference": ref, "current": cur}


def reference_keys(work):
    """(dedup keys of the reference split, the SHA-256 of each split file) after checking them against split/stage.json."""
    work = pathlib.Path(work)
    stage = json.loads((work / "split" / "stage.json").read_text(encoding="utf-8"))
    keys, hashes = set(), {}
    for s in SPLITS:
        name = f"{s}.jsonl.gz"
        got = sha256_file(work / "split" / name)
        if stage["outputs"].get(name) != got:
            raise TransferError(f"{work / 'split' / name} does not match its hash in split/stage.json")
        hashes[name] = got
        keys |= {r["dedup_key"] for r in records.read_jsonl_gz(work / "split" / name)}
    return keys, hashes


def _allowed(manifest, rec, where):
    src = manifest.sources.get(rec["source"])
    if src is None:
        raise TransferError(f"{where}: source {rec['source']} is not in {manifest.path}")
    if src["split"] != "transfer":
        raise TransferError(f"{where}: source {src['name']} has split {src['split']}, not transfer")
    if "request" not in rec:
        raise TransferError(f"{where}: not a request record; a transfer set holds whole requests")
    if src.get("hosts"):
        _method, target, headers, _body, _state = records.request_parts(rec)
        host = adapters.host_of(target, headers)
        if host not in src["hosts"]:
            raise TransferError(f"{where}: host {host} is not one of source {src['name']}'s hosts")


def build(out, reference, parts, salt=SALT, modulus=MODULUS, floor=FLOOR, manifest=None):
    """parts: [(name, records path, key kind)]. Writes OUT and returns the report."""
    manifest = manifest or Manifest(DEFAULT_MANIFEST)
    out = pathlib.Path(out)
    if out.exists() and any(out.iterdir()):
        raise TransferError(f"{out} is not empty")
    names = [n for n, _p, _k in parts]
    if len(set(names)) != len(names) or not parts:
        raise TransferError(f"part names must be given and unique, not {names}")
    for name, _path, kind in parts:
        if kind not in KEYS:
            raise TransferError(f"part {name}: key must be one of {', '.join(KEYS)}, not {kind}")
        if not name.replace("-", "").isalnum() or name.endswith("-held"):
            raise TransferError(f"part name {name!r}: letters, digits and dashes, not ending in -held")
    normaliser = reference_normaliser(reference)
    ref, ref_hashes = reference_keys(reference)
    seen = set()
    plan, report = [], {
        "rules": {"salt": salt, "modulus": modulus, "floor": floor, "held_back_when": "int(sha256(salt + key), 16) "
                  "mod modulus == 0", "dedup": "dedup.key, first record of a key kept across parts in order"},
        "manifest": str(manifest.path), "manifest_sha256": manifest.sha256, "code": code_state(),
        "normaliser": normaliser,
        "reference": str(reference), "reference_split_sha256": ref_hashes, "parts": {}}
    for name, path, kind in parts:
        path = pathlib.Path(path)
        rep = {"input": str(path), "input_sha256": sha256_file(path), "key": kind, "records": 0, "duplicates": 0,
               "in_reference": 0, "kept": 0, "held": 0, "sources": {}}
        groups = {"kept": set(), "held": set()}
        fate = []
        for i, rec in enumerate(records.read_jsonl_gz(path)):
            rep["records"] += 1
            _allowed(manifest, rec, f"{path}: record {rec.get('id', i)}")
            rep["sources"][rec["source"]] = rep["sources"].get(rec["source"], 0) + 1
            fields, _partial, _payload = extract.fields_of(rec)
            k = dedup.key(fields)
            if k in seen:
                rep["duplicates"] += 1
                fate.append(None)
                continue
            seen.add(k)
            if k in ref:
                rep["in_reference"] += 1
                fate.append(None)
                continue
            side = "held" if held_back(rec["group"] if kind == "group" else k, salt, modulus) else "kept"
            rep[side] += 1
            groups[side].add(rec["group"])
            fate.append(side)
        rep["groups_kept"], rep["groups_held"] = len(groups["kept"]), len(groups["held"])
        rep["groups_on_both_sides"] = len(groups["kept"] & groups["held"])
        report["parts"][name] = rep
        plan.append((name, path, fate))
    short = {n: r["kept"] for n, r in report["parts"].items() if r["kept"] < floor}
    out.mkdir(parents=True, exist_ok=True)
    if short:
        report["below_floor"] = short
        (out / "transfer.json").write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        raise TransferError(f"below the floor of {floor} records after the held-back part: {short}; "
                            "nothing written but transfer.json")
    for name, path, fate in plan:
        rep = report["parts"][name]
        for side, file in (("kept", f"{name}.jsonl.gz"), ("held", f"{name}-held.jsonl.gz")):
            n = records.write_jsonl_gz(out / file, (rec for rec, f in zip(records.read_jsonl_gz(path), fate)
                                                    if f == side))
            if n != rep[side]:
                raise TransferError(f"{path} changed while it was read")
            rep[f"{side}_file"] = file
            rep[f"{side}_sha256"] = sha256_file(out / file)
    (out / "transfer.json").write_text(json.dumps(report, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("out", type=pathlib.Path)
    p.add_argument("reference", type=pathlib.Path, help="the reference WORK whose split the set must not repeat")
    p.add_argument("--part", nargs=3, action="append", required=True, metavar=("NAME", "RECORDS", "KEY"),
                   help=f"a part: its name, its records file and its holdout key ({' or '.join(KEYS)})")
    p.add_argument("--salt", default=SALT)
    p.add_argument("--modulus", type=int, default=MODULUS)
    p.add_argument("--floor", type=int, default=FLOOR)
    p.add_argument("--manifest", type=pathlib.Path, default=DEFAULT_MANIFEST)
    a = p.parse_args(argv)
    try:
        rep = build(a.out, a.reference, a.part, a.salt, a.modulus, a.floor, Manifest(a.manifest))
    except TransferError as e:
        print(f"transfer_split: {e}", file=sys.stderr)
        return 1
    print(json.dumps(rep, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
