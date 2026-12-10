"""Stage split: train, validation and test, by source name (spec 10.4).

- A source in split `test` goes to test, whole. Nothing else goes to test.
- A source in split `auto` goes to train or validation by its records'
  groups, never by row: a group (a run and persona of a lab capture, one
  file of a payload list) lands on one side, chosen by a hash of its name,
  with VALIDATION_PERCENT of the hash range going to validation.
- Every class found in two or more groups gets at least one validation
  group: if the hash gave it none, its group with the lowest hash moves to
  validation. A class with a single group stays in train and is listed in
  the report (`classes_without_validation`).
- For the public model line, only sources with `public_model: true` reach
  train or validation (spec 10.5.6). Calibrating the public model on live
  traffic (product owner, 2026-12-07) is left to the calibrate stage.
- Records whose deduplication key occurs in train are dropped from
  validation, and records whose key occurs in train or validation are
  dropped from test (training/data/README.md). Within one split, a key
  seen again in a later source is dropped too; when it carries another
  label, the report counts it under `label_conflicts`.

`check` verifies spec 10.4 on the written files before `stage.json` is
written, so a split that fails it is never marked finished. `check-split`
runs the same check again on a finished split, for example after WORK was
copied to another machine.
"""

import hashlib

from . import records, windows
from .ingest import refusal
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage

SPLITS = ("train", "validation", "test")
LINES = ("public", "private")
# Fixed until calibration (W11) shows the validation set needs another size.
VALIDATION_PERCENT = 10


def _hash(group):
    return int(hashlib.sha256(group.encode("utf-8")).hexdigest()[:8], 16)


def side(group, validation_percent=VALIDATION_PERCENT):
    """train or validation for a group of an auto source, by hash alone."""
    return "validation" if _hash(group) % 100 < validation_percent else "train"


def destination(source, line):
    """test, auto (train or validation by group) or None (this line may not use it)."""
    why = refusal(source)
    if why is not None:
        # ingest never reads such a source; split refuses it if it shows up.
        raise StageError(f"source {source['name']} is not read: {why}")
    if source["split"] == "test":
        return "test"
    if line == "public" and not (source["public_model"] and not source["live_traffic"]):
        return None
    return "auto"


def assign_groups(group_labels, validation_percent=VALIDATION_PERCENT):
    """Group -> side, with at least one validation group per class that has two or more.

    Returns (sides, moved, classes_without_validation).
    """
    sides = {g: side(g, validation_percent) for g in sorted(group_labels)}
    by_class = {}
    for g, labels in group_labels.items():
        for label in labels:
            by_class.setdefault(label, []).append(g)
    moved, single = [], []
    for label in sorted(by_class):
        groups = sorted(by_class[label], key=lambda g: (_hash(g), g))
        if any(sides[g] == "validation" for g in groups):
            continue
        if len(groups) < 2:
            single.append(label)
            continue
        sides[groups[0]] = "validation"
        moved.append(groups[0])
    return sides, moved, single


def _sources(work, ext):
    return [(n, work / "extract" / f"{n}.jsonl.gz") for n in sorted(ext["report"]["sources"])]


def run(manifest, work, line="public", validation_percent=VALIDATION_PERCENT):
    if line not in LINES:
        raise ValueError(f"line must be one of {', '.join(LINES)}")
    ext = read_stage(work, "extract", manifest)
    windows.check_versions(ext, "extract")
    inputs = _sources(work, ext)

    # Pass 1: the groups of auto sources and their classes, then their sides.
    group_labels, excluded = {}, {}
    for name, path in inputs:
        dest = destination(manifest.source(name), line)
        if dest == "test":
            continue
        for rec in records.read_jsonl_gz(path):
            if dest is None:
                excluded[name] = excluded.get(name, 0) + 1
            else:
                group_labels.setdefault(rec["group"], set()).add(rec["label"])
    sides, moved, single = assign_groups(group_labels, validation_percent)

    def split_of(dest, rec):
        return sides[rec["group"]] if dest == "auto" else dest

    # Pass 2: the keys of train and validation.
    keys = {"train": set(), "validation": set()}
    for name, path in inputs:
        dest = destination(manifest.source(name), line)
        if dest == "auto":
            for rec in records.read_jsonl_gz(path):
                keys[sides[rec["group"]]].add(rec["dedup_key"])

    # Pass 3, once per split: write, dropping overlaps.
    out = fresh_dir(work, "split")
    report = {
        "line": line,
        "validation_percent": validation_percent,
        "excluded_by_line": excluded,
        "moved_to_validation": moved,
        "classes_without_validation": single,
        "shrike_core": windows.versions(),
        "splits": {},
    }
    for split in SPLITS:
        blocked = set() if split == "train" else keys["train"] | (keys["validation"] if split == "test" else set())
        rep = {"sources": {}, "dropped_overlap": 0, "dropped_duplicate": 0, "label_conflicts": 0}

        def records_for(table, split=split, blocked=blocked, rep=rep):
            first_label = {}
            for name, path in inputs:
                dest = destination(manifest.source(name), line)
                if dest is None:
                    continue
                for rec in records.read_jsonl_gz(path):
                    if split_of(dest, rec) != split:
                        continue
                    k = rec["dedup_key"]
                    if k in blocked:
                        rep["dropped_overlap"] += 1
                        continue
                    if k in first_label:
                        rep["dropped_duplicate"] += 1
                        rep["label_conflicts"] += first_label[k] != rec["label"]
                        continue
                    first_label[k] = rec["label"]
                    counts = rep["sources"].setdefault(name, {})
                    counts[rec["label"]] = counts.get(rec["label"], 0) + 1
                    # The windows again, into this split's own table (same module, checked above).
                    rec["fields"], rec["windows"] = table.fields(windows.fields_of_record(rec))
                    yield rec

        path = out / f"{split}.jsonl.gz"
        with windows.TokenTable(windows.table_path(path)) as table:
            rep["records"] = records.write_jsonl_gz(path, records_for(table))
        rep["windows"] = table.stats
        report["splits"][split] = rep

    errors = check_files(manifest, out, line)
    if errors:
        # No stage.json: later stages refuse this split.
        raise StageError("split check failed, split/stage.json not written:\n" + "\n".join(errors))
    write_stage(work, "split", manifest, {"extract/stage.json": sha256_file(work / "extract" / "stage.json")}, report)
    return report


def check(manifest, work):
    """Errors in a finished split (its stage.json verified first); empty means spec 10.4 holds."""
    doc = read_stage(work, "split", manifest)
    return check_files(manifest, work / "split", doc["report"]["line"])


def check_files(manifest, directory, line):
    """Errors in the split files of directory for model line `line`."""
    errors = []
    keys = {s: set() for s in SPLITS}
    groups = {s: set() for s in SPLITS}
    for split in SPLITS:
        for rec in records.read_jsonl_gz(directory / f"{split}.jsonl.gz"):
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
        errors.extend(windows.check_file(directory / f"{split}.jsonl.gz"))
    for k in sorted(keys["test"] & (keys["train"] | keys["validation"]))[:20]:
        errors.append(f"test: dedup key {k} also occurs in train or validation")
    for k in sorted(keys["validation"] & keys["train"])[:20]:
        errors.append(f"validation: dedup key {k} also occurs in train")
    for g in sorted(groups["validation"] & groups["train"])[:20]:
        errors.append(f"group {g} is in both train and validation; groups are never split")
    return errors
