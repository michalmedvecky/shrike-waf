"""Stage ingest: sources listed in the manifest to common records.

Reads only sources the manifest lists, through the adapter registered for
each name (adapters.ADAPTERS), and never a source in split `none`. Sources in
split `transfer` are read like the others; `split` leaves them out of train,
validation and test (issue #296). Live
traffic sources are refused in this version: their import (spec 10.5:
redaction check, encrypted storage, retention, review queue) runs only on
the Spark and is not built yet.
"""

from . import adapters, records
from .stage import fresh_dir, write_stage


def refusal(source):
    """Why ingest will not read a source, or None."""
    if source["split"] == "none":
        return "split none: never read"
    if source["live_traffic"]:
        return "live traffic: imported only on the Spark under spec 10.5, not supported yet"
    if source["name"] not in adapters.ADAPTERS:
        return "no adapter yet"
    return None


class IngestError(Exception):
    """A requested source may not or cannot be read."""


def run(manifest, raw, work, names=None):
    out = fresh_dir(work, "ingest")
    if names:
        chosen = []
        for n in names:
            why = refusal(manifest.source(n))
            if why:
                raise IngestError(f"source {n} is not read: {why}")
            chosen.append(n)
    else:
        chosen = [n for n, s in sorted(manifest.sources.items()) if refusal(s) is None]
    report = {
        "sources": {},
        "not_read": {n: refusal(s) for n, s in sorted(manifest.sources.items()) if n not in chosen},
    }
    # What was read, by content: each export's data hash and identity, each
    # Git source's commit. Local sources have no hash in the manifest, so
    # this is what ties the outputs to the exact captures.
    inputs = {"manifest_sha256": manifest.sha256, "raw": str(raw), "exports": {}, "commits": {}}
    for name in sorted(chosen):
        source = manifest.source(name)
        rep = {}
        try:
            count = records.write_jsonl_gz(
                out / f"{name}.jsonl.gz", adapters.ADAPTERS[name].read(source, raw, manifest, rep)
            )
        except adapters.SourceError:
            (out / f"{name}.jsonl.gz").unlink(missing_ok=True)
            raise
        rep["records"] = count
        report["sources"][name] = rep
        inputs["exports"].update(rep.get("exports", {}))
        if "commit" in rep:
            inputs["commits"][name] = rep["commit"]
    return write_stage(work, "ingest", manifest, inputs, report)
