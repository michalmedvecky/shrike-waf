"""Stage split: train, validation and test, by source name (spec 10.4).

- A source in split `test` goes to test, whole. Nothing else goes to test.
- A source in split `auto` goes to train or validation by its records'
  groups, never by row: a group (a run and persona of a lab capture, one
  file of a payload list) lands on one side, chosen by a hash of its name.
- For the public model line, only sources with `public_model: true` reach
  train or validation (spec 10.5.6). Calibrating the public model on live
  traffic (product owner, 2026-12-07) is left to the calibrate stage.
- Records whose deduplication key occurs in train are dropped from
  validation, and records whose key occurs in train or validation are
  dropped from test (training/data/README.md). Within one split, a key
  seen again in a later source is dropped too.

`check` verifies all of this on the written files; split runs it before it
finishes, and `python3 -m shrike_training check-split` runs it alone.
"""

import hashlib

from . import records
from .ingest import refusal
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage

SPLITS = ("train", "validation", "test")
LINES = ("public", "private")


def side(group, validation_percent):
    """train or validation for a group of an auto source."""
    h = int(hashlib.sha256(group.encode("utf-8")).hexdigest()[:8], 16)
    return "validation" if h % 100 < validation_percent else "train"


def destination(source, group, line, validation_percent):
    """The split a record goes to, or None when this model line may not use it."""
    if refusal(source) is not None:
        # ingest never reads such a source; split refuses it if it shows up.
        raise StageError(f"source {source['name']} is not read: {refusal(source)}")
    if source["split"] == "test":
        return "test"
    if line == "public" and not (source["public_model"] and not source["live_traffic"]):
        return None
    return side(group, validation_percent)


def _sources(work, ext):
    return [(n, work / "extract" / f"{n}.jsonl.gz") for n in sorted(ext["report"]["sources"])]


def run(manifest, work, line="public", validation_percent=10):
    if line not in LINES:
        raise ValueError(f"line must be one of {', '.join(LINES)}")
    if not 0 < validation_percent < 100:
        raise ValueError("validation_percent must be between 1 and 99")
    ext = read_stage(work, "extract", manifest)
    inputs = _sources(work, ext)

    # Pass 1: where each record goes, and the keys of train and validation.
    keys = {"train": set(), "validation": set()}
    excluded = {}
    for name, path in inputs:
        src = manifest.source(name)
        for rec in records.read_jsonl_gz(path):
            dest = destination(src, rec["group"], line, validation_percent)
            if dest in keys:
                keys[dest].add(rec["dedup_key"])
            elif dest is None:
                excluded[name] = excluded.get(name, 0) + 1

    # Pass 2, once per split: write, dropping overlaps.
    out = fresh_dir(work, "split")
    report = {"line": line, "validation_percent": validation_percent, "excluded_by_line": excluded, "splits": {}}
    for split in SPLITS:
        blocked = set() if split == "train" else keys["train"] | (keys["validation"] if split == "test" else set())
        rep = {"sources": {}, "dropped_overlap": 0, "dropped_duplicate": 0}

        def records_for(split=split, blocked=blocked, rep=rep):
            seen = set()
            for name, path in inputs:
                src = manifest.source(name)
                for rec in records.read_jsonl_gz(path):
                    dest = destination(src, rec["group"], line, validation_percent)
                    if dest != split:
                        continue
                    k = rec["dedup_key"]
                    if k in blocked:
                        rep["dropped_overlap"] += 1
                        continue
                    if k in seen:
                        rep["dropped_duplicate"] += 1
                        continue
                    seen.add(k)
                    counts = rep["sources"].setdefault(name, {})
                    counts[rec["label"]] = counts.get(rec["label"], 0) + 1
                    yield rec

        rep["records"] = records.write_jsonl_gz(out / f"{split}.jsonl.gz", records_for())
        report["splits"][split] = rep
    write_stage(work, "split", manifest, {"extract/stage.json": sha256_file(work / "extract" / "stage.json")}, report)
    errors = check(manifest, work)
    if errors:
        raise StageError("split check failed:\n" + "\n".join(errors))
    return report


def check(manifest, work):
    """Errors in the written split; empty means spec 10.4 holds."""
    doc = read_stage(work, "split", manifest)
    line = doc["report"]["line"]
    errors = []
    keys = {s: set() for s in SPLITS}
    groups = {s: set() for s in SPLITS}
    for split in SPLITS:
        for rec in records.read_jsonl_gz(work / "split" / f"{split}.jsonl.gz"):
            where = f"{split}: record {rec['id']}"
            src = manifest.sources.get(rec["source"])
            if src is None:
                errors.append(f"{where}: source {rec['source']} is not in the manifest")
                continue
            why = refusal(src)
            if why:
                errors.append(f"{where}: source {src['name']} is not read ({why})")
            if split == "test" and src["split"] != "test":
                errors.append(f"{where}: source {src['name']} has split {src['split']}, only split test sources go to test")
            if split != "test" and src["split"] != "auto":
                errors.append(f"{where}: source {src['name']} has split {src['split']}; test data must never reach {split} (spec 10.4)")
            if split != "test" and line == "public" and (not src["public_model"] or src["live_traffic"]):
                errors.append(f"{where}: source {src['name']} may not train or select the public model (spec 10.5.6)")
            if rec["dedup_key"] in keys[split]:
                errors.append(f"{where}: duplicate of another {split} record")
            keys[split].add(rec["dedup_key"])
            groups[split].add(rec["group"])
    for k in sorted(keys["test"] & (keys["train"] | keys["validation"]))[:20]:
        errors.append(f"test: dedup key {k} also occurs in train or validation")
    for k in sorted(keys["validation"] & keys["train"])[:20]:
        errors.append(f"validation: dedup key {k} also occurs in train")
    for g in sorted(groups["validation"] & groups["train"])[:20]:
        errors.append(f"group {g} is in both train and validation; groups are never split")
    return errors
