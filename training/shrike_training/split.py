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
- **Attack requests with no prefilter-flagged field** (an attack-labelled
  request, `payload_fields` null, whose every field the prefilter cleared:
  a crawl, a plain first request, a neutral probe inside a tool's window)
  are neither benign nor attack. They are left out of train and
  validation and counted per source and tool (`unflagged_attack_requests`);
  test keeps them, and `evaluate` reports them on their own (issue #110).
- **Per-(tool, class) cap** (issue #110): train keeps at most
  TOOL_CLASS_CAP records of one (tool, class) pair, the ones with the
  lowest SHA-256 of their id, so one tool's volume cannot dominate a class.
  The tool comes from the record id of the attack-lab sources
  (`<source>/<run>/<tool>/<event>`, `adapters.AttackLabExport`); records of
  other sources have no tool and are not capped (payload lists are capped
  by their curation, the benign captures by their personas). The cap and
  the records kept and dropped per pair are in the report
  (`tool_class_cap`). Validation and test are never capped.
- The dedup keys of train records dropped by the cap or the unflagged rule
  stay train keys, so their duplicates are dropped from validation and
  test too (the safe direction; `dropped_overlap` counts them).

`check` verifies spec 10.4 on the written files before `stage.json` is
written, so a split that fails it is never marked finished. `check-split`
runs the same check again on a finished split, for example after WORK was
copied to another machine.
"""

import hashlib

from . import adapters, records, windows
from .ingest import refusal
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage

SPLITS = ("train", "validation", "test")
LINES = ("public", "private")
# Fixed until calibration (W11) shows the validation set needs another size.
VALIDATION_PERCENT = 10
# At most this many training records per (tool, class) of the attack lab
# (issue #110). In run 20261211T115127Z ghauri sent most of attack-lab's
# distinct records (about 4,000 SQL injection requests), against 764 sqli
# values of the payload lists; 1,000 keeps it the largest sqli source
# without drowning the others. Recorded in split/stage.json. Set from one
# run: revisit once the driver is rebalanced (#108).
TOOL_CLASS_CAP = 1000


def tool_of(rec):
    """The tool of an attack-lab record (from its id), or None for a source without tools."""
    if not isinstance(adapters.ADAPTERS.get(rec["source"]), adapters.AttackLabExport):
        return None
    parts = rec["id"].split("/")
    if len(parts) != 4 or parts[0] != rec["source"]:
        raise StageError(f"record {rec['id']}: an attack-lab id is <source>/<run>/<tool>/<event>")
    return parts[2]


def unflagged(rec):
    """True for an attack request none of whose fields the prefilter flagged (issue #110)."""
    return rec["label"] != "benign" and rec.get("payload_fields") is None and rec["windows"] == 0


def cap_selection(candidates, cap):
    """(dropped ids, per-pair counts) of a cap over {(tool, class): [record ids]}."""
    dropped, pairs = set(), {}
    for (tool, label) in sorted(candidates):
        ids = sorted(candidates[(tool, label)], key=lambda i: (hashlib.sha256(i.encode("utf-8")).hexdigest(), i))
        dropped.update(ids[cap:])
        pairs[f"{tool}/{label}"] = {"records": len(ids), "kept": min(cap, len(ids)),
                                    "dropped": max(0, len(ids) - cap)}
    return dropped, pairs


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


def run(manifest, work, line="public", validation_percent=VALIDATION_PERCENT, tool_class_cap=TOOL_CLASS_CAP):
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

    # Pass 2: the keys of train and validation, and the training records of
    # each (tool, class) pair as pass 3 will meet them (first of their key,
    # not unflagged), for the cap.
    keys = {"train": set(), "validation": set()}
    candidates = {}
    for name, path in inputs:
        dest = destination(manifest.source(name), line)
        if dest == "auto":
            for rec in records.read_jsonl_gz(path):
                side_ = sides[rec["group"]]
                if side_ == "train" and rec["dedup_key"] not in keys["train"] and not unflagged(rec):
                    tool = tool_of(rec)
                    if tool is not None:
                        candidates.setdefault((tool, rec["label"]), []).append(rec["id"])
                keys[side_].add(rec["dedup_key"])
    capped, pairs = cap_selection(candidates, tool_class_cap)

    # Pass 3, once per split: write, dropping overlaps.
    out = fresh_dir(work, "split")
    report = {
        "line": line,
        "validation_percent": validation_percent,
        "excluded_by_line": excluded,
        "moved_to_validation": moved,
        "classes_without_validation": single,
        "shrike_core": windows.versions(),
        "tool_class_cap": {"cap": tool_class_cap, "pairs": pairs,
                           "uncapped": "records of sources without a tool in their id (every source but the "
                                       "attack-lab ones) are not capped"},
        "splits": {},
    }
    for split in SPLITS:
        blocked = set() if split == "train" else keys["train"] | (keys["validation"] if split == "test" else set())
        rep = {"sources": {}, "dropped_overlap": 0, "dropped_duplicate": 0, "label_conflicts": 0,
               "unflagged_attack_requests": {}, "dropped_by_cap": 0}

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
                    if split != "test" and unflagged(rec):
                        u = rep["unflagged_attack_requests"].setdefault(name, {})
                        tool = tool_of(rec) or "(none)"
                        u[tool] = u.get(tool, 0) + 1
                        continue
                    if split == "train" and rec["id"] in capped:
                        rep["dropped_by_cap"] += 1
                        continue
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

    errors = check_files(manifest, out, line, tool_class_cap)
    if errors:
        # No stage.json: later stages refuse this split.
        raise StageError("split check failed, split/stage.json not written:\n" + "\n".join(errors))
    write_stage(work, "split", manifest, {"extract/stage.json": sha256_file(work / "extract" / "stage.json")}, report)
    return report


def check(manifest, work):
    """Errors in a finished split (its stage.json verified first); empty means spec 10.4 holds."""
    doc = read_stage(work, "split", manifest)
    rep = doc["report"]
    return check_files(manifest, work / "split", rep["line"], rep.get("tool_class_cap", {}).get("cap"))


def check_files(manifest, directory, line, tool_class_cap=None):
    """Errors in the split files of directory for model line `line`.

    With tool_class_cap, also that train holds at most that many records of
    one (tool, class) pair. Train and validation never hold an attack
    request with no prefilter-flagged field.
    """
    errors = []
    per_pair = {}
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
            if split != "test" and unflagged(rec):
                errors.append(f"{where}: an attack request with no prefilter-flagged field is never trained "
                              "or validated on (issue #110)")
            if split == "train":
                try:
                    tool = tool_of(rec)
                except StageError as e:
                    errors.append(f"{where}: {e}")
                    tool = None
                if tool is not None:
                    per_pair[(tool, rec["label"])] = per_pair.get((tool, rec["label"]), 0) + 1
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
    if tool_class_cap is not None:
        for (tool, label), n in sorted(per_pair.items()):
            if n > tool_class_cap:
                errors.append(f"train: {n} records of tool {tool}, class {label}; the cap is {tool_class_cap}")
    return errors
