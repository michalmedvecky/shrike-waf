"""Stage extract: common records to normalised fields and token windows, deduplicated.

Requests go through the Rust normaliser (`shrike_core.normalise`, contract
C5), never a Python parser, so training sees exactly the fields the daemon
inspects (spec 10.1). A value record becomes one field of its location,
decoded by `shrike_core.decode`; a value without a location is treated as
a query parameter value, the most common place for an attack payload.

Each field then goes through the prefilter and the windowing of spec 9.1
steps 2 and 4 with `shrike_core.tokens`, the engine's own code (issue
#88); its token sequences go to the token table beside the records file
(windows.py). Neither is written in Python, because a second
implementation is exactly the drift spec 10.1 forbids. The stage report
records the shrike_core versions, so later stages refuse a rebuilt module
that would normalise or window differently.

`--bundle-format 2` writes format-2 rows (windows.py) and needs the run's
name pool (`--name-pool FILE`, names.py), which is copied to
`extract/name-pool.json` for the later stages.

Duplicates within a source are dropped, keeping the first record
(dedup.key); duplicates across sources are resolved by split.
"""

import shrike_core

from . import dedup, names, records
from .ingest import refusal
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage
from .windows import TokenTable, bundle_format, prefilter_version, table_path, versions

DEFAULT_LOCATION = "query"


def fields_of(rec):
    """(fields, partial_parse, payload_fields) of a common record; fields are (kind, name, decoded).

    payload_fields lists the indices of the fields that carry the record's
    label: the one field of a value record; None for a request, whose label
    belongs to the request as a whole (training/README.md, "Record formats").
    """
    if "request" in rec:
        method, target, headers, body, state = records.request_parts(rec)
        fields, partial = shrike_core.normalise(method, target, headers, body, state)
        return [(k, n, d) for k, n, _raw, d in fields], partial, None
    kind = rec["value"]["location"] or DEFAULT_LOCATION
    return [(kind, b"", shrike_core.decode(kind, records.get_bytes(rec["value"], "bytes")))], False, [0]


def extracted(rec, fields, partial, payload, table, key=None):
    """The extracted record of a common record's fields, its windows written to table."""
    entries, total = table.fields(fields, rec | {"payload_fields": payload})
    return {
        "id": rec["id"],
        "source": rec["source"],
        "licence": rec["licence"],
        "label": rec["label"],
        "group": rec["group"],
        "partial_parse": partial,
        "dedup_key": key or dedup.key(fields),
        "fields": entries,
        "payload_fields": payload,
        "windows": total,
    }


def _extract(path, rep, table):
    first_label = {}
    for rec in records.read_jsonl_gz(path):
        rep["records"] += 1
        fields, partial, payload = fields_of(rec)
        k = dedup.key(fields)
        if k in first_label:
            rep["duplicates"] += 1
            if first_label[k] != rec["label"]:
                rep["label_conflicts"] += 1
            continue
        first_label[k] = rec["label"]
        rep["written"] += 1
        rep["partial_parse"] += partial
        yield extracted(rec, fields, partial, payload, table, k)


def run(manifest, work, prefilter=None, fmt=None, name_pool=None):
    """`prefilter`: the prefilter version of this run (default shrike_core's newest); later stages inherit it.

    `fmt`: the bundle format (default 1); format 2 needs `name_pool`, the path of a name pool file."""
    prefilter = prefilter_version(prefilter)
    fmt = bundle_format(fmt)
    if (fmt == 1) != (name_pool is None):
        raise StageError("a name pool is needed with bundle format 2, and only then")
    pool = names.read(name_pool) if name_pool is not None else None
    ing = read_stage(work, "ingest", manifest)
    out = fresh_dir(work, "extract")
    report = {"shrike_core": versions(prefilter, fmt), "sources": {}}
    if pool is not None:
        names.write(out / names.FILE_NAME, pool)
        report["name_pool_sha256"] = sha256_file(out / names.FILE_NAME)
    for name in sorted(ing["report"]["sources"]):
        why = refusal(manifest.source(name))
        if why:
            raise records.RecordError(f"ingest output holds source {name}, which is not read: {why}")
        rep = dict.fromkeys(("records", "written", "duplicates", "label_conflicts", "partial_parse"), 0)
        path = out / f"{name}.jsonl.gz"
        with TokenTable(table_path(path), prefilter, fmt, pool) as table:
            records.write_jsonl_gz(path, _extract(work / "ingest" / f"{name}.jsonl.gz", rep, table))
        report["sources"][name] = rep | table.stats
    inputs = {"ingest/stage.json": sha256_file(work / "ingest" / "stage.json")}
    return write_stage(work, "extract", manifest, inputs, report)
