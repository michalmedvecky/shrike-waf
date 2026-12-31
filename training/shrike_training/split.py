"""Stage split: train, validation and test, by source name (spec 10.4).

- A source in split `test` goes to test, whole. Nothing else goes to test.
- A source in split `auto` goes to train or validation by its records'
  groups, never by row: a group (a run and persona of a lab capture, one
  file of a payload list) lands on one side, chosen by a hash of its name,
  with VALIDATION_PERCENT of the hash range going to validation.
- **Attack-lab groups** (issue #117): the adapter's group `<run>/<target>`
  gave one recording only four training groups, so whole tools and classes
  fell on one side. split groups an attack-lab attack record instead by
  `<source>/<tool>/<class>/b<bucket>`, the bucket being the SHA-256 of its
  deduplication key modulo GROUP_BUCKETS (`split_group`). Equal requests
  share a key, so they share a bucket and a side: a deterministic tool that
  sends the same probes in every round does not lose its validation records
  to the overlap rule. Neither the run nor the target is in the key: the
  target hold-out is by source (test targets are separate `test` sources),
  and a request a tool sends to two targets or in two runs stays on one
  side. The record's own `group` is kept, for later stages. Validation then
  holds requests of the training tools that train does not hold, which
  differ from train's by more than the values deduplication folds (#93);
  requests one tool generates resemble each other more than that, so
  validation within a tool is optimistic: the same payload on another
  parameter, or a tool's short random values, get other keys and fall
  into other buckets. Calibration fits thresholds on benign validation
  only, so this does not move them; but validation loss on attacks is
  optimistic, so it must not drive early stopping or model selection
  until near duplicates are grouped. Generalisation to unseen tools and
  applications is measured on test (held-out tools and targets).
  The benign baseline of the attack lab (`attack-lab-benign`, one tool
  and one class) keeps its `<run>/<target>` group, so its near duplicates
  (one page with other query values) do not sit on both sides of the
  benign calibration set.
- Every class, and every (tool, class) of attack-lab attack records, found
  in two or more groups gets at least one validation group and keeps at
  least one train group: if the hash gave it no validation group, its
  group with the lowest hash moves to validation; if it left it no train
  group, its validation group with the highest hash moves back. Unflagged
  attack requests (below) count for no class or pair, since they are
  never written to train or validation. The report lists the classes and
  pairs that the *written* files leave without a side
  (`classes_without_validation`, `tool_classes_without_validation`,
  `tool_classes_without_train`): one with a single group, one whose
  records were all dropped as overlap, duplicates or by a cap.
- For the public model line, only sources with `public_model: true` reach
  train or validation (spec 10.5.6). Calibrating the public model on live
  traffic (product owner, 2026-12-07) is left to the calibrate stage.
- Records whose deduplication key occurs in train are dropped from
  validation, and records whose key occurs in train or validation are
  dropped from test (training/data/README.md). Within one split, a key
  seen again in a later source is dropped too; when it carries another
  label, the report counts it under `label_conflicts`.
- **A later lab run never changes the test set.** The attack lab's test
  sources list their own `runs`. A record of a run that only the training
  sources list gives way to the test set: when its key occurs in a test
  source, and no other training record had already removed it from test,
  the training record is left out instead of the test record
  (`left_out_for_test`, per source and tool). Such keys are mostly
  nikto's random paths, which deduplication folds to the same value.
- **A source added after the test set never changes it** (issue #262 memo): a record of a source in
  ADDED_SOURCES (an `auto` source added once the test set was fixed) is left out, not the test record, when
  its dedup key occurs in a test source, or when a field that carries its payload (`labels.payload`) equals,
  after dedup's folding, any field of a test attack (`added_source_left_out`, per source and reason, with
  the first ids). Only exact matches: a near duplicate (the same probe with another marker) is kept.
  check_files proves both rules again on the written files.
- **Attack requests with no prefilter-flagged field** (an attack-labelled
  request, `payload_fields` null, whose every field the prefilter cleared:
  a crawl, a plain first request, a neutral probe inside a tool's window)
  are neither benign nor attack. They are left out of train and
  validation and counted per source and tool (`unflagged_attack_requests`);
  test keeps them, and `evaluate` reports them on their own (issue #110).
  In train and validation such a record does not claim its dedup key: a
  benign copy of the same request (the baseline's `GET /` beside nikto's)
  is still written, in the same split or the other one. Its key still
  blocks test.
- **Recon** (issue #157): a request of a scanner (nikto, ZAP) that
  carries no payload (`labels.recon`: payload-free scanner probes)
  is class `recon`, not an attack. It is left out of train and validation
  like an unflagged request, claims no key there, and is counted per
  source and tool (`recon_requests`); test keeps it, and `evaluate`
  reports its detection apart, never in a gate.
- **Per-(tool, class) cap** (issue #110): train keeps at most
  TOOL_CLASS_CAP records of one (tool, class) pair, the ones with the
  lowest SHA-256 of their id, so one tool's volume cannot dominate a class.
  The tool comes from the record id of the attack-lab sources
  (`<source>/<run>/<tool>/<event>`, `adapters.AttackLabExport`); records of
  other sources have no tool and are not capped (payload lists are capped
  by their curation, the benign captures by their personas). The cap and
  the records kept and dropped per pair are in the report
  (`tool_class_cap`). Validation keeps at most the validation cap per pair,
  the train cap times the validation share (`validation_cap`: TOOL_CLASS_CAP
  x VALIDATION_PERCENT / (100 - VALIDATION_PERCENT), rounded down, 111 by
  default), chosen in the same hash order, so validation's mix of tools
  within a class matches train's and thresholds do not lean on the
  highest-volume tools. Test is never capped.
- The dedup keys of train and validation records dropped by a cap stay
  train or validation keys, so their duplicates are dropped from
  validation and test too (the safe direction; `dropped_overlap` counts
  them).

`check` verifies spec 10.4 on the written files before `stage.json` is
written, so a split that fails it is never marked finished. `check-split`
runs the same check again on a finished split, for example after WORK was
copied to another machine.
"""

import hashlib

from . import adapters, dedup, labels, records, windows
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
# Buckets per (tool, class) of an attack-lab source (issue #117): enough that
# VALIDATION_PERCENT of the hash range gives each pair about its share of
# validation, few enough that a pair with a few dozen distinct requests
# still fills two buckets. Recorded in split/stage.json.
GROUP_BUCKETS = 20
# Sources added after the test set was fixed: their records give way to test (added_source_overlap). Each
# entry has a reason: crs-regression-tests, the CRS rule family 932 tests (issue #262 memo).
ADDED_SOURCES = frozenset({"crs-regression-tests"})


def tool_of(rec):
    """The tool of an attack-lab record (from its id), or None for a source without tools."""
    if not isinstance(adapters.ADAPTERS.get(rec["source"]), adapters.AttackLabExport):
        return None
    parts = rec["id"].split("/")
    if len(parts) != 4 or parts[0] != rec["source"]:
        raise StageError(f"record {rec['id']}: an attack-lab id is <source>/<run>/<tool>/<event>")
    return parts[2]


def split_group(rec, buckets=GROUP_BUCKETS):
    """The group split assigns a record by: `<source>/<tool>/<class>/b<bucket>` for an
    attack-lab attack record (bucket from its dedup key, issue #117), else the record's
    own group (benign attack-lab records keep `<run>/<target>`)."""
    tool = tool_of(rec)
    if tool is None or rec["label"] == "benign":
        return rec["group"]
    bucket = int(hashlib.sha256(rec["dedup_key"].encode("utf-8")).hexdigest(), 16) % buckets
    return f"{rec['source']}/{tool}/{rec['label']}/b{bucket:02d}"


def unflagged(rec):
    """True for an attack request none of whose fields the prefilter flagged (issue #110)."""
    return rec["label"] != "benign" and rec.get("payload_fields") is None and rec["windows"] == 0


def recon(rec):
    """True for a scanner's request that carries no payload (labels.recon, issue #157): class recon, not an attack."""
    return rec["label"] != "benign" and labels.recon(rec, tool_of(rec))


def left_out(rec):
    """True for an attack request that is never trained or validated on: unflagged, or recon."""
    return unflagged(rec) or recon(rec)


def cap_selection(candidates, cap):
    """(dropped ids, per-pair counts) of a cap over {(tool, class): [record ids]}."""
    dropped, pairs = set(), {}
    for (tool, label) in sorted(candidates):
        ids = sorted(candidates[(tool, label)], key=lambda i: (hashlib.sha256(i.encode("utf-8")).hexdigest(), i))
        dropped.update(ids[cap:])
        pairs[f"{tool}/{label}"] = {"records": len(ids), "kept": min(cap, len(ids)),
                                    "dropped": max(0, len(ids) - cap)}
    return dropped, pairs


def validation_cap(cap, validation_percent):
    """The per-(tool, class) cap of validation: the train cap times the validation share."""
    if validation_percent >= 100:
        return cap
    return cap * validation_percent // (100 - validation_percent)


def _hash(group):
    return int(hashlib.sha256(group.encode("utf-8")).hexdigest()[:8], 16)


def side(group, validation_percent=VALIDATION_PERCENT):
    """train or validation for a group of an auto source, by hash alone."""
    return "validation" if _hash(group) % 100 < validation_percent else "train"


def destination(source, line):
    """test, auto (train or validation by group) or None (this line may not use it, or a transfer source).

    A source in split `transfer` (issue #296) is never train, validation or test: only
    scripts/transfer_split.py takes it, for a teacher's targets.
    """
    why = refusal(source)
    if why is not None:
        # ingest never reads such a source; split refuses it if it shows up.
        raise StageError(f"source {source['name']} is not read: {why}")
    if source["split"] == "transfer":
        return None
    if source["split"] == "test":
        return "test"
    if line == "public" and not (source["public_model"] and not source["live_traffic"]):
        return None
    return "auto"


def assign_groups(group_labels, validation_percent=VALIDATION_PERCENT, group_tools=None):
    """Group -> side, so that every class (group_labels: group -> classes) and every
    (tool, class) (group_tools: group -> "tool/class") found in two or more groups has a
    validation group and a train group.

    Returns (sides, moved, missing): moved lists the groups moved to validation and back to
    train, missing the classes and pairs left without a side, by kind. One pass each way,
    no fixpoint: a move back to train that empties another stratum's validation shows up
    in missing (and in the report, which split computes from the written files).
    """
    sides = {g: side(g, validation_percent) for g in sorted(group_labels)}
    strata = {}
    for kind, table in (("class", group_labels), ("tool_class", group_tools or {})):
        for g, keys in table.items():
            for k in keys:
                strata.setdefault((kind, k), []).append(g)
    order = {s: sorted(gs, key=lambda g: (_hash(g), g)) for s, gs in strata.items()}
    moved = {"to_validation": [], "to_train": []}
    for s in sorted(order):
        groups = order[s]
        if len(groups) >= 2 and not any(sides[g] == "validation" for g in groups):
            sides[groups[0]] = "validation"
            moved["to_validation"].append(groups[0])
    for s in sorted(order):
        groups = order[s]
        if len(groups) >= 2 and not any(sides[g] == "train" for g in groups):
            sides[groups[-1]] = "train"
            moved["to_train"].append(groups[-1])
    missing = {"classes_without_validation": [], "tool_classes_without_validation": [],
               "tool_classes_without_train": []}
    for (kind, k), groups in sorted(order.items()):
        got = {sides[g] for g in groups}
        if "validation" not in got:
            missing[f"{'classes' if kind == 'class' else 'tool_classes'}_without_validation"].append(k)
        if kind == "tool_class" and "train" not in got:
            missing["tool_classes_without_train"].append(k)
    return sides, moved, missing


def _run(rec):
    """The recorded run of an attack-lab record (from its id), or None for a source without runs."""
    return rec["id"].split("/")[1] if tool_of(rec) is not None else None


def later_run_overlap(manifest, inputs, line):
    """{record id: (source, tool)} of the training records of later lab runs that would remove a test record.

    A later run is one no test source lists. Its record is left out when its key occurs in a
    test source and in no training record of another run or source (that key blocks test
    already), so a new run leaves the test file byte-identical.
    """
    dests = {name: destination(manifest.source(name), line) for name, _ in inputs}
    pinned = {r["run"] for name, d in dests.items() if d == "test" for r in manifest.source(name).get("runs") or []}
    later = {r["run"] for name, d in dests.items() if d == "auto"
             for r in manifest.source(name).get("runs") or []} - pinned
    if not pinned or not later:
        return {}
    test_keys, other_keys, candidates = set(), set(), []
    for name, path in inputs:
        if dests[name] is None:
            continue
        for rec in records.read_jsonl_gz(path):
            if dests[name] == "test":
                test_keys.add(rec["dedup_key"])
            elif _run(rec) in later:
                candidates.append((rec["id"], rec["dedup_key"], name, tool_of(rec)))
            else:
                other_keys.add(rec["dedup_key"])
    return {i: (name, tool) for i, k, name, tool in candidates if k in test_keys and k not in other_keys}


def fold_hash(decoded):
    """A value's identity for the leak rules: dedup's folding, as augment.payload_hash."""
    return hashlib.sha256(dedup.fold(decoded)).hexdigest()[:32]


def payload_values(rec):
    """The decoded values of the fields of a request record that carry its payload (labels.payload)."""
    out, name = [], None
    for f in rec["fields"]:
        if labels.payload(f, name):
            out.append(records.get_bytes(f, "decoded"))
        name = records.get_bytes(f, "decoded") if f["kind"].endswith("_name") else None
    return out


def test_sets(manifest, inputs, line):
    """(dedup keys of test records, folded hashes of every field of test attacks)."""
    keys, attack = set(), set()
    for name, path in inputs:
        if destination(manifest.source(name), line) != "test":
            continue
        for rec in records.read_jsonl_gz(path):
            keys.add(rec["dedup_key"])
            if rec["label"] != "benign":
                attack.update(fold_hash(d) for _k, _n, d in windows.fields_of_record(rec))
    return keys, attack


def added_source_overlap(manifest, inputs, line):
    """{record id: (source, reason)} of the records of ADDED_SOURCES that would remove a test record or carry a
    test attack's payload; reason is `test_key` or `test_payload`."""
    added = [(n, p) for n, p in inputs if n in ADDED_SOURCES and destination(manifest.source(n), line) == "auto"]
    if not added:
        return {}
    test_keys, test_payloads = test_sets(manifest, inputs, line)
    out = {}
    for name, path in added:
        for rec in records.read_jsonl_gz(path):
            if rec["dedup_key"] in test_keys:
                out[rec["id"]] = (name, "test_key")
            elif any(fold_hash(v) in test_payloads for v in payload_values(rec)):
                out[rec["id"]] = (name, "test_payload")
    return out


def _sources(work, ext):
    return [(n, work / "extract" / f"{n}.jsonl.gz") for n in sorted(ext["report"]["sources"])]


def run(manifest, work, line="public", validation_percent=VALIDATION_PERCENT, tool_class_cap=TOOL_CLASS_CAP,
        group_buckets=GROUP_BUCKETS):
    if line not in LINES:
        raise ValueError(f"line must be one of {', '.join(LINES)}")
    ext = read_stage(work, "extract", manifest)
    windows.check_versions(ext, "extract")
    prefilter = windows.recorded_prefilter_version(ext)
    inputs = _sources(work, ext)
    give_way = later_run_overlap(manifest, inputs, line)
    left_out_for_test = {}
    for name, tool in give_way.values():
        counts = left_out_for_test.setdefault(name, {})
        counts[tool] = counts.get(tool, 0) + 1
    added = added_source_overlap(manifest, inputs, line)
    added_left_out = {}
    for rid, (name, why) in sorted(added.items()):
        a = added_left_out.setdefault(name, {"test_key": 0, "test_payload": 0, "first_ids": []})
        a[why] += 1
        if len(a["first_ids"]) < 50:
            a["first_ids"].append(rid)
    give_way = give_way | {rid: (name, None) for rid, (name, _why) in added.items()}

    def read(path):
        return (rec for rec in records.read_jsonl_gz(path) if rec["id"] not in give_way)

    # Pass 1: the groups of auto sources and their classes, then their sides.
    group_labels, group_tools, excluded, transfer = {}, {}, {}, {}
    for name, path in inputs:
        dest = destination(manifest.source(name), line)
        if dest == "test":
            continue
        left = transfer if manifest.source(name)["split"] == "transfer" else excluded
        for rec in read(path):
            if dest is None:
                left[name] = left.get(name, 0) + 1
                continue
            g = split_group(rec, group_buckets)
            labels = group_labels.setdefault(g, set())
            if left_out(rec):
                continue  # never written to train or validation: counts for no class or pair
            labels.add(rec["label"])
            tool = tool_of(rec)
            if tool is not None and rec["label"] != "benign":
                group_tools.setdefault(g, set()).add(f"{tool}/{rec['label']}")
    sides, moved, _ = assign_groups(group_labels, validation_percent, group_tools)
    wanted = {"class": {lb for ls in group_labels.values() for lb in ls},
              "tool_class": {p for ps in group_tools.values() for p in ps}}

    def split_of(dest, rec):
        return sides[split_group(rec, group_buckets)] if dest == "auto" else dest

    # Pass 2: the keys of train and validation, and the records of each
    # (tool, class) pair as pass 3 will meet them (first of their key in
    # their split, not unflagged; in validation, not a key of train), for
    # the caps.
    # Unflagged records claim no key in train or validation; their keys
    # block test only.
    keys = {"train": set(), "validation": set()}
    unflagged_keys = set()
    candidates = {"train": {}, "validation": {}}
    for name, path in inputs:
        dest = destination(manifest.source(name), line)
        if dest == "auto":
            for rec in read(path):
                side_ = sides[split_group(rec, group_buckets)]
                if left_out(rec):
                    unflagged_keys.add(rec["dedup_key"])
                    continue
                if rec["dedup_key"] not in keys[side_]:
                    tool = tool_of(rec)
                    if tool is not None:
                        candidates[side_].setdefault((tool, rec["label"]), []).append((rec["id"], rec["dedup_key"]))
                keys[side_].add(rec["dedup_key"])
    capped, pairs = cap_selection({p: [i for i, _ in c] for p, c in candidates["train"].items()}, tool_class_cap)
    val_cap = validation_cap(tool_class_cap, validation_percent)
    val_candidates = {}
    for p, c in candidates["validation"].items():
        ids = [i for i, k in c if k not in keys["train"]]
        if ids:
            val_candidates[p] = ids
    val_capped, val_pairs = cap_selection(val_candidates, val_cap)

    # Pass 3, once per split: write, dropping overlaps.
    out = fresh_dir(work, "split")
    report = {
        "line": line,
        "validation_percent": validation_percent,
        "excluded_by_line": excluded,
        "transfer_not_split": transfer,
        "left_out_for_test": left_out_for_test,
        "added_source_left_out": added_left_out,
        "groups": {"attack_lab": "<source>/<tool>/<class>/b<bucket>, bucket = SHA-256 of the dedup key "
                                 "modulo group_buckets (issue #117); other sources: the record's group",
                   "group_buckets": group_buckets},
        "moved_to_validation": moved["to_validation"],
        "moved_to_train": moved["to_train"],
        "shrike_core": windows.versions(prefilter),
        "tool_class_cap": {"cap": tool_class_cap, "pairs": pairs,
                           "validation_cap": val_cap, "validation_pairs": val_pairs,
                           "uncapped": "records of sources without a tool in their id (every source but the "
                                       "attack-lab ones) are not capped"},
        "splits": {},
    }
    written = {s: {"class": set(), "tool_class": set()} for s in ("train", "validation")}
    for split in SPLITS:
        blocked = (set() if split == "train" else
                   keys["train"] | (keys["validation"] | unflagged_keys if split == "test" else set()))
        rep = {"sources": {}, "dropped_overlap": 0, "dropped_duplicate": 0, "label_conflicts": 0,
               "unflagged_attack_requests": {}, "recon_requests": {}, "dropped_by_cap": 0}

        def records_for(table, split=split, blocked=blocked, rep=rep):
            first_label, unflagged_seen = {}, set()
            for name, path in inputs:
                dest = destination(manifest.source(name), line)
                if dest is None:
                    continue
                for rec in read(path):
                    if split_of(dest, rec) != split:
                        continue
                    k = rec["dedup_key"]
                    if k in blocked:
                        rep["dropped_overlap"] += 1
                        continue
                    if split != "test" and left_out(rec):
                        # Claims no key: a later benign copy is still written.
                        if k in first_label or k in unflagged_seen:
                            rep["dropped_duplicate"] += 1
                            continue
                        unflagged_seen.add(k)
                        why = "unflagged_attack_requests" if unflagged(rec) else "recon_requests"
                        u = rep[why].setdefault(name, {})
                        tool = tool_of(rec) or "(none)"
                        u[tool] = u.get(tool, 0) + 1
                        continue
                    if k in first_label:
                        rep["dropped_duplicate"] += 1
                        rep["label_conflicts"] += first_label[k] != rec["label"]
                        continue
                    first_label[k] = rec["label"]
                    if (split == "train" and rec["id"] in capped) or (split == "validation" and rec["id"] in val_capped):
                        rep["dropped_by_cap"] += 1
                        continue
                    if split != "test":
                        written[split]["class"].add(rec["label"])
                        tool = tool_of(rec)
                        if tool is not None and rec["label"] != "benign":
                            written[split]["tool_class"].add(f"{tool}/{rec['label']}")
                    counts = rep["sources"].setdefault(name, {})
                    counts[rec["label"]] = counts.get(rec["label"], 0) + 1
                    # The windows again, into this split's own table (same module, checked above).
                    rec["fields"], rec["windows"] = table.fields(windows.fields_of_record(rec))
                    yield rec

        path = out / f"{split}.jsonl.gz"
        with windows.TokenTable(windows.table_path(path), prefilter) as table:
            rep["records"] = records.write_jsonl_gz(path, records_for(table))
        rep["windows"] = table.stats
        report["splits"][split] = rep

    # What the written files leave without a side (not what the groups promised).
    report["classes_without_validation"] = sorted(wanted["class"] - written["validation"]["class"])
    report["tool_classes_without_validation"] = sorted(wanted["tool_class"] - written["validation"]["tool_class"])
    report["tool_classes_without_train"] = sorted(wanted["tool_class"] - written["train"]["tool_class"])
    errors = check_files(manifest, out, line, tool_class_cap, group_buckets, val_cap)
    if errors:
        # No stage.json: later stages refuse this split.
        raise StageError("split check failed, split/stage.json not written:\n" + "\n".join(errors))
    write_stage(work, "split", manifest, {"extract/stage.json": sha256_file(work / "extract" / "stage.json")}, report)
    return report


def check(manifest, work):
    """Errors in a finished split (its stage.json verified first); empty means spec 10.4 holds."""
    doc = read_stage(work, "split", manifest)
    rep = doc["report"]
    cap = rep.get("tool_class_cap", {})
    return check_files(manifest, work / "split", rep["line"], cap.get("cap"),
                       rep.get("groups", {}).get("group_buckets", GROUP_BUCKETS), cap.get("validation_cap"))


def check_files(manifest, directory, line, tool_class_cap=None, group_buckets=GROUP_BUCKETS,
                validation_cap_=None):
    """Errors in the split files of directory for model line `line`.

    With tool_class_cap, also that train holds at most that many records of
    one (tool, class) pair; with validation_cap_, the same for validation. Train and validation never hold an attack
    request with no prefilter-flagged field, nor a recon request.
    """
    errors = []
    per_pair = {}
    keys = {s: set() for s in SPLITS}
    groups = {s: set() for s in SPLITS}
    # Test first: the added-source rules need its attack payloads.
    test_payloads = set()
    for rec in records.read_jsonl_gz(directory / "test.jsonl.gz"):
        if rec["label"] != "benign":
            test_payloads.update(fold_hash(d) for _k, _n, d in windows.fields_of_record(rec))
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
            try:
                scan = split != "test" and recon(rec)
            except StageError:
                scan = False  # a malformed id: reported below
            if scan:
                errors.append(f"{where}: a scanner's request with no payload (recon) is never trained or validated "
                              "on (issue #157)")
            try:
                tool, group = tool_of(rec), split_group(rec, group_buckets)
            except StageError as e:
                errors.append(f"{where}: {e}")
                tool, group = None, rec["group"]
            if split != "test" and tool is not None:
                k = (split, tool, rec["label"])
                per_pair[k] = per_pair.get(k, 0) + 1
            if split != "test" and rec["source"] in ADDED_SOURCES and \
                    any(fold_hash(v) in test_payloads for v in payload_values(rec)):
                errors.append(f"{where}: a source added after the test set carries a test attack's payload")
            if rec["dedup_key"] in keys[split]:
                errors.append(f"{where}: duplicate of another {split} record")
            keys[split].add(rec["dedup_key"])
            groups[split].add(group)
        errors.extend(windows.check_file(directory / f"{split}.jsonl.gz"))
    for k in sorted(keys["test"] & (keys["train"] | keys["validation"]))[:20]:
        errors.append(f"test: dedup key {k} also occurs in train or validation")
    for k in sorted(keys["validation"] & keys["train"])[:20]:
        errors.append(f"validation: dedup key {k} also occurs in train")
    for g in sorted(groups["validation"] & groups["train"])[:20]:
        errors.append(f"group {g} is in both train and validation; groups are never split")
    for (split, tool, label), n in sorted(per_pair.items()):
        cap = tool_class_cap if split == "train" else validation_cap_
        if cap is not None and n > cap:
            errors.append(f"{split}: {n} records of tool {tool}, class {label}; the cap is {cap}")
    return errors
