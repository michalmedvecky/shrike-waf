"""Stage augment: variants of training attacks, and the test evasion subset (spec 10.2, 10.4).

Reads the split and, for the raw payload bytes, the ingest output. Writes

- `train.jsonl.gz`: every train record of the split, each followed by its
  variants. A variant is an attack value record (a payload-list line)
  placed into a full request at one of the placements of placement.py,
  optionally after one transform of `transforms.TRAINING`, and sent
  through the Rust normaliser and windowing like any request. Per record:
  the payload as it is at every placement, then each training transform
  that applies to its class, once, at a placement drawn by the seeded
  generator. Benign records and attack requests are copied, never varied.
- `test-evasion.jsonl.gz`: the evasion subset. Each attack value record of
  the test split, once per transform of `transforms.EVASION`, at a drawn
  placement. Nothing of the training list is applied to test data, and
  nothing of the evasion list to train or validation.

Validation and test are not copied: later stages read them from split/.
The variants are deterministic: one fixed SEED, and the generator of each
variant is seeded from SEED, the record id and the transform, so a variant
never depends on the order or number of the others.

Leaks are closed by construction and checked on the written files before
stage.json is written (`check_files`):
- a train variant whose dedup key occurs in validation or test, or whose
  payload field, case folded as by dedup, equals any field of a
  validation or test attack, is dropped;
- an evasion record whose dedup key, or payload field, occurs in train
  (variants included) or validation is dropped;
- duplicates within each output are dropped (a URL-encoded payload
  usually decodes to the plain one: the normaliser decodes up to three
  rounds, C5);
- the training and evasion lists are disjoint (`transforms.check_lists`).
"""

import hashlib
import random

import shrike_core

from . import dedup, records, windows
from .extract import extracted
from .ingest import refusal
from .placement import PLACEMENTS, place
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage
from .transforms import EVASION, TRAINING, check_lists

# Fixed for reproducibility (spec 10.2: deterministic). Changing it changes
# every variant, so it is recorded in the report.
SEED = 20261210
OUTPUTS = ("train", "test-evasion")


def _rng(record_id, purpose):
    digest = hashlib.sha256(f"{SEED}\0{record_id}\0{purpose}".encode()).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def payload_hash(decoded):
    """A payload field's identity for the leak checks: dedup's case and token folding."""
    return hashlib.sha256(dedup.fold(decoded)).hexdigest()[:32]


def placements_for(location):
    """Where a value record may be placed: everywhere without a location, else only there."""
    if location is None:
        return PLACEMENTS
    return (location,) if location in PLACEMENTS else ()


def variant(rec, payload, transform, kind, table):
    """The extracted record of rec's payload, transformed, at placement kind; None if not placeable."""
    tag = transform.name if transform else "plain"
    data = transform(payload, _rng(rec["id"], tag + "/transform")) if transform else payload
    method, target, headers, body, state, (fkind, fname) = place(kind, data, _rng(rec["id"], f"{tag}/{kind}/place"))
    fields, partial = shrike_core.normalise(method, target, headers, body, state)
    fields = [(k, n, d) for k, n, _raw, d in fields]
    hits = [i for i, (k, n, _d) in enumerate(fields) if k == fkind and n == fname]
    if len(hits) != 1:
        return None
    out = extracted(dict(rec, id=f"{rec['id']}#{tag}@{kind}"), fields, partial, hits, table)
    out["augment"] = {"of": rec["id"], "transform": tag, "placement": kind}
    return out


def _payload_of(rec):
    """The decoded payload field of a value record or a variant."""
    return records.get_bytes(rec["fields"][rec["payload_fields"][0]], "decoded")


def _is_attack_value(rec):
    return rec["label"] != "benign" and rec.get("payload_fields") == [0] and "augment" not in rec


def _raw_values(work, sources):
    """id -> (bytes, location) of the attack value records of the ingest output."""
    out = {}
    for name in sorted(sources):
        for rec in records.read_jsonl_gz(work / "ingest" / f"{name}.jsonl.gz"):
            if "value" in rec and rec["label"] != "benign":
                out[rec["id"]] = (records.get_bytes(rec["value"], "bytes"), rec["value"]["location"])
    return out


def _eval_sets(work):
    """Dedup keys and attack payload hashes of a split's validation and test records."""
    keys, payloads = set(), set()
    for split in ("validation", "test"):
        for rec in records.read_jsonl_gz(work / "split" / f"{split}.jsonl.gz"):
            keys.add(rec["dedup_key"])
            if rec["label"] != "benign":
                payloads.update(payload_hash(d) for _k, _n, d in windows.fields_of_record(rec))
    return keys, payloads


def _counter():
    return {"variants": 0, "no_op": 0, "placement_failed": 0, "dropped_duplicate": 0, "dropped_overlap": 0,
            "dropped_payload_overlap": 0, "by_transform": {}, "by_placement": {}}


def _emit(v, rep, seen, blocked_keys, blocked_payloads):
    """Whether variant v is kept; counts why not."""
    if v is None:
        rep["placement_failed"] += 1
        return False
    if v["dedup_key"] in blocked_keys:
        rep["dropped_overlap"] += 1
        return False
    if payload_hash(_payload_of(v)) in blocked_payloads:
        rep["dropped_payload_overlap"] += 1
        return False
    if v["dedup_key"] in seen:
        rep["dropped_duplicate"] += 1
        return False
    seen.add(v["dedup_key"])
    a = v["augment"]
    rep["variants"] += 1
    rep["by_transform"][a["transform"]] = rep["by_transform"].get(a["transform"], 0) + 1
    rep["by_placement"][a["placement"]] = rep["by_placement"].get(a["placement"], 0) + 1
    return True


def _train_records(work, raw, rep, table, blocked_keys, blocked_payloads, train_payloads):
    path = work / "split" / "train.jsonl.gz"
    seen = {rec["dedup_key"] for rec in records.read_jsonl_gz(path)}
    for rec in records.read_jsonl_gz(path):
        rec["fields"], rec["windows"] = table.fields(windows.fields_of_record(rec))
        rep["copied"] += 1
        yield rec
        if rec["label"] == "benign":
            continue
        if not _is_attack_value(rec) or rec["id"] not in raw:
            rep["not_varied_requests"] += 1
            continue
        train_payloads.add(payload_hash(_payload_of(rec)))
        payload, location = raw[rec["id"]]
        kinds = placements_for(location)
        if not kinds:
            rep["not_placeable"] += 1
            continue
        plan = [(None, k) for k in kinds]
        for t in TRAINING:
            if not t.applies(rec["label"]):
                continue
            data = t(payload, _rng(rec["id"], t.name + "/transform"))
            if data == payload:
                rep["no_op"] += 1
                continue
            if shrike_core.decode("query", data) == shrike_core.decode("query", payload):
                # Kept (new context), but the model sees the plain payload again.
                rep["decodes_to_plain"][t.name] = rep["decodes_to_plain"].get(t.name, 0) + 1
            plan.append((t, _rng(rec["id"], t.name + "/placement").choice(kinds)))
        for t, kind in plan:
            v = variant(rec, payload, t, kind, table)
            if _emit(v, rep, seen, blocked_keys, blocked_payloads):
                train_payloads.add(payload_hash(_payload_of(v)))
                yield v


def _evasion_records(work, raw, rep, table, blocked_keys, blocked_payloads):
    seen = set()
    for rec in records.read_jsonl_gz(work / "split" / "test.jsonl.gz"):
        if rec["label"] == "benign":
            continue
        if not _is_attack_value(rec) or rec["id"] not in raw:
            rep["not_varied_requests"] += 1
            continue
        payload, location = raw[rec["id"]]
        kinds = placements_for(location)
        if not kinds:
            rep["not_placeable"] += 1
            continue
        rep["attacks"] += 1
        for t in EVASION:
            if not t.applies(rec["label"]):
                continue
            if t(payload, _rng(rec["id"], t.name + "/transform")) == payload:
                rep["no_op"] += 1
                continue
            v = variant(rec, payload, t, _rng(rec["id"], t.name + "/placement").choice(kinds), table)
            if _emit(v, rep, seen, blocked_keys, blocked_payloads):
                yield v


def run(manifest, work):
    errors = check_lists()
    if errors:
        raise StageError("the training and evasion transform lists overlap:\n" + "\n".join(errors))
    sp = read_stage(work, "split", manifest)
    read_stage(work, "extract", manifest)  # verifies that ingest is the one split was built from
    ing = read_stage(work, "ingest", manifest)
    windows.check_versions(sp, "split")
    raw = _raw_values(work, ing["report"]["sources"])
    eval_keys, eval_payloads = _eval_sets(work)

    out = fresh_dir(work, "augment")
    report = {
        "seed": SEED,
        "line": sp["report"]["line"],
        "shrike_core": windows.versions(),
        "placements": list(PLACEMENTS),
        "training_transforms": {t.name: t.describe() for t in TRAINING},
        "evasion_transforms": {t.name: t.describe() for t in EVASION},
    }

    train_payloads = set()
    rep = _counter() | {"copied": 0, "not_varied_requests": 0, "not_placeable": 0, "decodes_to_plain": {}}
    path = out / "train.jsonl.gz"
    with windows.TokenTable(windows.table_path(path)) as table:
        rep["records"] = records.write_jsonl_gz(
            path, _train_records(work, raw, rep, table, eval_keys, eval_payloads, train_payloads))
    rep["windows"] = table.stats
    report["train"] = rep

    train_keys = {r["dedup_key"] for r in records.read_jsonl_gz(path)}
    val_keys, val_payloads = set(), set()
    for rec in records.read_jsonl_gz(work / "split" / "validation.jsonl.gz"):
        val_keys.add(rec["dedup_key"])
        if rec["label"] != "benign":
            val_payloads.update(payload_hash(d) for _k, _n, d in windows.fields_of_record(rec))
    rep = _counter() | {"attacks": 0, "not_varied_requests": 0, "not_placeable": 0}
    path = out / "test-evasion.jsonl.gz"
    with windows.TokenTable(windows.table_path(path)) as table:
        rep["records"] = records.write_jsonl_gz(
            path, _evasion_records(work, raw, rep, table, train_keys | val_keys, train_payloads | val_payloads))
    rep["windows"] = table.stats
    report["test_evasion"] = rep

    errors = check_files(manifest, work, sp["report"]["line"])
    if errors:
        raise StageError("augment check failed, augment/stage.json not written:\n" + "\n".join(errors))
    inputs = {"split/stage.json": sha256_file(work / "split" / "stage.json"),
              "ingest/stage.json": sha256_file(work / "ingest" / "stage.json")}
    write_stage(work, "augment", manifest, inputs, report)
    return report


def check(manifest, work):
    """Errors in a finished augment stage (its stage.json and the split's verified first)."""
    doc = read_stage(work, "augment", manifest)
    read_stage(work, "split", manifest)
    return check_files(manifest, work, doc["report"]["line"])


def check_files(manifest, work, line):
    """Errors in augment/ against split/: spec 10.4 and the two transform lists."""
    errors = list(check_lists())
    training = {t.name for t in TRAINING} | {"plain"}
    evasion = {t.name for t in EVASION}
    d = work / "augment"

    split_train = {r["dedup_key"] for r in records.read_jsonl_gz(work / "split" / "train.jsonl.gz")}
    split_keys = {s: set() for s in ("validation", "test")}
    eval_payloads = set()
    for s in split_keys:
        for rec in records.read_jsonl_gz(work / "split" / f"{s}.jsonl.gz"):
            split_keys[s].add(rec["dedup_key"])
            if rec["label"] != "benign":
                eval_payloads.update(payload_hash(x) for _k, _n, x in windows.fields_of_record(rec))

    train_keys, train_payloads = set(), set()
    for rec in records.read_jsonl_gz(d / "train.jsonl.gz"):
        where = f"train: record {rec['id']}"
        src = manifest.sources.get(rec["source"])
        if src is None or refusal(src) or src["split"] != "auto":
            errors.append(f"{where}: source {rec['source']} may not reach train (spec 10.4)")
        elif line == "public" and (not src["public_model"] or src["live_traffic"]):
            errors.append(f"{where}: source {src['name']} may not train the public model (spec 10.5.6)")
        if rec["dedup_key"] in train_keys:
            errors.append(f"{where}: duplicate of another train record")
        train_keys.add(rec["dedup_key"])
        a = rec.get("augment")
        if a is None:
            if rec["dedup_key"] not in split_train:
                errors.append(f"{where}: neither a split train record nor a variant")
            continue
        if a["transform"] not in training:
            errors.append(f"{where}: transform {a['transform']} is not in the training list")
        if a["placement"] not in PLACEMENTS:
            errors.append(f"{where}: placement {a['placement']} is not one of {', '.join(PLACEMENTS)}")
        h = payload_hash(_payload_of(rec))
        train_payloads.add(h)
        if h in eval_payloads:
            errors.append(f"{where}: its payload occurs in a validation or test attack")
    for k in sorted(train_keys & (split_keys["validation"] | split_keys["test"]))[:20]:
        errors.append(f"train: dedup key {k} also occurs in validation or test")

    evasion_keys, seen_keys = set(), train_keys | split_keys["validation"]
    for rec in records.read_jsonl_gz(d / "test-evasion.jsonl.gz"):
        where = f"test-evasion: record {rec['id']}"
        src = manifest.sources.get(rec["source"])
        if src is None or src["split"] != "test":
            errors.append(f"{where}: source {rec['source']} is not a test source")
        a = rec.get("augment") or {}
        if a.get("transform") not in evasion:
            errors.append(f"{where}: transform {a.get('transform')} is not in the evasion list")
        if rec["dedup_key"] in evasion_keys:
            errors.append(f"{where}: duplicate of another test-evasion record")
        evasion_keys.add(rec["dedup_key"])
        if rec["dedup_key"] in seen_keys:
            errors.append(f"{where}: dedup key also occurs in train or validation")
        if a and payload_hash(_payload_of(rec)) in train_payloads:
            errors.append(f"{where}: its payload occurs in a train variant")
    for name in OUTPUTS:
        errors.extend(windows.check_file(d / f"{name}.jsonl.gz"))
    return errors
