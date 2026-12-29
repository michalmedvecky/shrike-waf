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
  Last come training payloads inside generated binary files (`bodies.py`,
  issue #217).
  With `--recorded-cmdi` (arm A, issue #262), the recorded cmdi values of
  train follow, placed in templates of benign train requests: see
  "Arm A" below, and its leakage guard in check_files.
- `body-probes.jsonl.gz`: whole requests with payloads training does not
  hold inside such files, and clean twins: reported, never a gate.
- `test-evasion.jsonl.gz`: the evasion subset. Each attack value record of
  the test split, once per transform of `transforms.EVASION`, at a drawn
  placement. A recorded attack request whose attack field is known
  (`attackfield.py`, issue #218) gives variants too: the field's value is
  transformed and placed in the same location, at most RECORDED_CAP
  different values per (tool, class), drawn by hash. Nothing of the
  training list is applied to test data, and nothing of the evasion list
  to train or validation.

Validation and test are not copied: later stages read them from split/.
The variants are deterministic: one fixed SEED, and the generator of each
variant is seeded from SEED, the record id and the transform, so a variant
never depends on the order or number of the others.

Leaks are closed by construction and checked on the written files before
stage.json is written (`check_files`). A payload is compared by its
payload hash (the decoded payload, case and token folded as by dedup;
for a path variant, without the path prefix):
- a train attack value record, or a train variant, whose payload equals
  any field of a validation or test attack is dropped (split compares
  whole records only, so the same payload in another location passes it);
- a train variant whose dedup key occurs in validation or test is dropped;
- an evasion record whose dedup key or payload occurs in train or
  validation is dropped;
- duplicates within each output are dropped;
- the training and evasion lists are disjoint (`transforms.check_lists`).
"""

import collections
import hashlib
import random

import shrike_core

from . import attackfield, bodies, dedup, labels, records, split, windows
from .extract import extracted
from .ingest import refusal
from .placement import PLACEMENTS, TEMPLATE_KINDS, TEMPLATE_NAME, TEMPLATE_PATH, canonical, place, place_template
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage
from .transforms import EVASION, TRAINING, check_lists

# Fixed for reproducibility (spec 10.2: deterministic). Changing it changes
# every variant, so it is recorded in the report.
SEED = 20261210
OUTPUTS = ("train", "test-evasion")
# Recorded attack values per (tool, class) in the evasion subset: one tool sends thousands of near-equal payloads.
RECORDED_CAP = 500


def _rng(record_id, purpose):
    digest = hashlib.sha256(f"{SEED}\0{record_id}\0{purpose}".encode()).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def payload_hash(decoded):
    """A payload's identity for the leak checks: dedup's case and token folding."""
    return hashlib.sha256(dedup.fold(decoded)).hexdigest()[:32]


def placements_for(location):
    """Where a value record may be placed: everywhere without a location, else only there."""
    if location is None:
        return PLACEMENTS
    return (location,) if location in PLACEMENTS else ()


def literal(data):
    """Bytes that decode to data in every placement: a recorded value is decoded already (C5), so its `%` and `+`
    mean themselves, where those of a payload list are the attacker's encoding."""
    return data.replace(b"%", b"%25").replace(b"+", b"%2B")


def variant(rec, payload, transform, kind, table, recorded=False):
    """The extracted record of rec's payload, transformed, at placement kind; None if not placeable.

    recorded: the payload is the decoded value of a recorded request's field; the record then carries it, because
    the ingest output holds the whole request only."""
    tag = transform.name if transform else "plain"
    data = transform(payload, _rng(rec["id"], tag + "/transform")) if transform else payload
    data = literal(data) if recorded else data
    method, target, headers, body, state, (fkind, fname, offset) = place(
        kind, data, _rng(rec["id"], f"{tag}/{kind}/place"))
    fields, partial = shrike_core.normalise(method, target, headers, body, state)
    fields = [(k, n, d) for k, n, _raw, d in fields]
    hits = [i for i, (k, n, _d) in enumerate(fields) if k == fkind and n == fname]
    if len(hits) != 1:
        return None
    out = extracted(dict(rec, id=variant_id(rec["id"], tag, kind)), fields, partial, hits, table)
    out["augment"] = {"of": rec["id"], "transform": tag, "placement": kind, "payload_offset": offset}
    if recorded:
        records.put_bytes(out["augment"], "recorded", payload)
    return out


def variant_id(of, transform, kind):
    return f"{of}#{transform}@{kind}"


def payload_of(rec):
    """The decoded payload of an attack value record or a variant (without a path prefix)."""
    value = records.get_bytes(rec["fields"][rec["payload_fields"][0]], "decoded")
    a = rec.get("augment", {})
    start = a.get("payload_offset", 0)
    return value[start:start + a["payload_length"]] if "payload_length" in a else value[start:]


def is_attack_value(rec):
    """An attack value record of extract (not a variant): its one field is the payload."""
    return rec["label"] != "benign" and rec.get("payload_fields") == [0] and "augment" not in rec


def attack_payloads(rec):
    """Payload hashes of an attack record: its payload, or every field of an attack request."""
    if rec["label"] == "benign":
        return set()
    if rec.get("payload_fields") is not None:
        return {payload_hash(payload_of(rec))}
    return {payload_hash(d) for _k, _n, d in windows.fields_of_record(rec)}


def _raw_values(work, sources):
    """id -> (canonical bytes, location) of the attack value records of the ingest output."""
    out = {}
    for name in sorted(sources):
        for rec in records.read_jsonl_gz(work / "ingest" / f"{name}.jsonl.gz"):
            if "value" in rec and rec["label"] != "benign":
                out[rec["id"]] = (canonical(records.get_bytes(rec["value"], "bytes")), rec["value"]["location"])
    return out


def _listed_bytes(work, sources):
    """id -> the bytes of the attack value records of the ingest output, exactly as their list has them."""
    return {rec["id"]: records.get_bytes(rec["value"], "bytes") for name in sorted(sources)
            for rec in records.read_jsonl_gz(work / "ingest" / f"{name}.jsonl.gz")
            if "value" in rec and rec["label"] != "benign"}


def _split_sets(work, splits):
    """Dedup keys and attack payload hashes (every field of an attack) of split files."""
    keys, payloads = set(), set()
    for split in splits:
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
    if payload_hash(payload_of(v)) in blocked_payloads:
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


# --- Arm A (issue #253 options memo): recorded cmdi values of train in more contexts -----------------------------
#
# A recorded cmdi request of train (a tool's request, not a payload-list line) whose one payload field is a query,
# form, json, header, cookie or path value gives its decoded value; one value per folded payload and tool. Each
# value is placed, plain, at every TEMPLATE_KINDS placement, and once per training transform that applies, at a
# placement drawn by the seeded generator: the payload-list plan. The path and parameter name come from a template:
# a (path, name) pair of a query, form or json field of a benign train request, never one that occurs in any
# validation or test record (`blocked_routes`). The leak checks of every variant apply, and check_files proves the
# template rule again on the written file; a failure stops the stage (fail closed).
RECORDED_SOURCE = "recorded-train"
RECORDED_LABEL = "cmdi"
_ROUTE_KINDS = ("query", "form", "json", "multipart")


def _path(rec):
    return next((records.get_bytes(f, "decoded") for f in rec["fields"] if f["kind"] == "path"), b"")


def _routes(rec):
    """The (path, name) pairs of a record's named value fields; for json also with the last key of the path."""
    path, out = _path(rec), set()
    for f in rec["fields"]:
        if f["kind"] in _ROUTE_KINDS:
            name = records.get_bytes(f, "name")
            out.add((path, name))
            if f["kind"] == "json":
                out.add((path, name.rsplit(b".", 1)[-1].split(b"[", 1)[0]))
    return out


def blocked_routes(work):
    """Every (path, name) pair of every validation and test record, attack or benign, and as (path, None) the path
    of every validation and test attack request (a template path is never a value of an evaluation attack)."""
    out = set()
    for name in ("validation", "test"):
        for rec in records.read_jsonl_gz(work / "split" / f"{name}.jsonl.gz"):
            out |= _routes(rec)
            if rec["label"] != "benign":
                out.add((_path(rec), None))
    return out


def templates(work, blocked):
    """{kind: sorted [(path, name)]}: the template pairs of benign train requests, and how many were blocked."""
    found = {k: set() for k in TEMPLATE_KINDS}
    for rec in records.read_jsonl_gz(work / "split" / "train.jsonl.gz"):
        if rec["label"] != "benign" or rec.get("payload_fields") is not None:
            continue
        path = _path(rec)
        if not TEMPLATE_PATH.fullmatch(path):
            continue
        for f in rec["fields"]:
            name = records.get_bytes(f, "name")
            if f["kind"] in found and TEMPLATE_NAME.fullmatch(name):
                found[f["kind"]].add((path, name))
    out = {k: sorted(t for t in v if t not in blocked and (t[0], None) not in blocked) for k, v in found.items()}
    return out, {k: len(found[k]) - len(out[k]) for k in found}


def payload_field(rec):
    """The index of the one payload field (labels.payload) of a recorded request at a placement, or None."""
    hits, name = [], None
    for i, f in enumerate(rec["fields"]):
        if f["kind"] in PLACEMENTS and labels.payload(f, name if f["kind"] in ("query", "form", "json") else None):
            hits.append(i)
        name = records.get_bytes(f, "decoded") if f["kind"].endswith("_name") else None
    return hits[0] if len(hits) == 1 else None


def recorded_train_values(work, rep, blocked_payloads=frozenset()):
    """[(record, decoded value)]: one per (tool, folded value) of the recorded cmdi requests of train.

    A value whose payload, before any transform, is that of a validation or test attack (blocked_payloads) is
    left out, so none of its variants is made: the rule for payload-list originals (issue #262 amendment).
    """
    kept, why, leaked = {}, {}, collections.Counter()
    for rec in records.read_jsonl_gz(work / "split" / "train.jsonl.gz"):
        if rec["label"] != RECORDED_LABEL or rec.get("payload_fields") is not None:
            continue
        tool = split.tool_of(rec) or rec["source"]
        _l, reason = labels.evaluation_label(rec, split.tool_of(rec))
        i = None if reason else payload_field(rec)
        counts = why.setdefault(tool, {})
        key = reason or ("one payload field" if i is not None else "not one payload field")
        counts[key] = counts.get(key, 0) + 1
        if i is None:
            continue
        value = records.get_bytes(rec["fields"][i], "decoded")
        order = hashlib.sha256(rec["id"].encode()).hexdigest()
        k = (tool, payload_hash(value))
        if k[1] in blocked_payloads:
            leaked[k] += 1
            continue
        if k not in kept or order < kept[k][0]:
            kept[k] = (order, rec, value)
    rep["requests"] = {t: dict(sorted(c.items())) for t, c in sorted(why.items())}
    rep["values"] = dict(sorted(collections.Counter(t for t, _h in kept).items()))
    rep["dropped_values_payload_overlap"] = dict(sorted(collections.Counter(t for t, _h in leaked).items()))
    return [(rec, value) for _o, rec, value in sorted(kept.values(), key=lambda t: t[0])]


def template_variant(rec, payload, transform, kind, template, table):
    """The extracted record of a recorded value, transformed, at kind with template (path, name); None if not
    placeable."""
    tag = transform.name if transform else "plain"
    data = literal(transform(payload, _rng(rec["id"], tag + "/transform")) if transform else payload)
    method, target, headers, body, state, (fkind, fname, offset) = place_template(kind, data, *template)
    fields, partial = shrike_core.normalise(method, target, headers, body, state)
    fields = [(k, n, d) for k, n, _raw, d in fields]
    hits = [i for i, (k, n, _d) in enumerate(fields) if k == fkind and n == fname]
    if len(hits) != 1:
        return None
    out = extracted(dict(rec, id=variant_id(rec["id"], tag, kind)), fields, partial, hits, table)
    out["augment"] = {"of": rec["id"], "transform": tag, "placement": kind, "payload_offset": offset,
                      "source": RECORDED_SOURCE}
    records.put_bytes(out["augment"], "template_path", template[0])
    records.put_bytes(out["augment"], "template_name", template[1])
    return out


def _recorded_train_records(work, rep, table, seen, blocked_keys, blocked_payloads, train_payloads):
    blocked = blocked_routes(work)
    tpl, rep["templates_blocked"] = templates(work, blocked)
    rep["templates"] = {k: len(v) for k, v in tpl.items()}
    rep |= _counter()
    if not all(tpl.values()):
        raise StageError(f"arm A: a placement has no template left: {rep['templates']}")
    for rec, payload in recorded_train_values(work, rep, blocked_payloads):
        plan = [(None, k) for k in TEMPLATE_KINDS]
        for t in TRAINING:
            if t.applies(rec["label"]) and t(payload, _rng(rec["id"], t.name + "/transform")) != payload:
                plan.append((t, _rng(rec["id"], t.name + "/placement").choice(TEMPLATE_KINDS)))
        for t, kind in plan:
            tag = t.name if t else "plain"
            choices = tpl[kind]
            template = choices[int.from_bytes(_rng(rec["id"], f"{tag}/{kind}/template").randbytes(8), "big") % len(choices)]
            v = template_variant(rec, payload, t, kind, template, table)
            if _emit(v, rep, seen, blocked_keys, blocked_payloads):
                train_payloads.add(payload_hash(payload_of(v)))
                yield v


def _train_records(work, raw, listed, rep, table, blocked_keys, blocked_payloads, train_payloads, recorded=False):
    path = work / "split" / "train.jsonl.gz"
    in_files = []
    seen = {rec["dedup_key"] for rec in records.read_jsonl_gz(path)}
    for rec in records.read_jsonl_gz(path):
        attack_value = is_attack_value(rec)
        if attack_value and payload_hash(payload_of(rec)) in blocked_payloads:
            # The same payload is a validation or test attack elsewhere.
            rep["dropped_originals_payload_overlap"] += 1
            continue
        rec["fields"], rec["windows"] = table.fields(windows.fields_of_record(rec))
        rep["copied"] += 1
        train_payloads.update(attack_payloads(rec))
        yield rec
        if rec["label"] == "benign":
            continue
        if not attack_value or rec["id"] not in raw:
            rep["not_varied_requests"] += 1
            continue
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
            # The payload is canonical (no `+`), so query decoding is the decoding of every placement.
            if shrike_core.decode("query", data) == shrike_core.decode("query", payload):
                # Kept (new context), but the model sees the plain payload again.
                rep["decodes_to_plain"][t.name] = rep["decodes_to_plain"].get(t.name, 0) + 1
            plan.append((t, _rng(rec["id"], t.name + "/placement").choice(kinds)))
        for t, kind in plan:
            v = variant(rec, payload, t, kind, table)
            if _emit(v, rep, seen, blocked_keys, blocked_payloads):
                train_payloads.add(payload_hash(payload_of(v)))
                yield v
        in_files.append(({k: v for k, v in rec.items() if k != "fields"}, listed[rec["id"]]))
    # After every other record, so those keep their rows: the same payloads inside generated files (issue #217).
    for v in bodies.training_records(in_files, table):
        if _emit(v, rep, seen, blocked_keys, blocked_payloads):
            c = rep["in_files"].setdefault(v["label"], {"records": 0, "payloads": set()})
            c["records"] += 1
            c["payloads"].add(v["augment"]["of"])
            train_payloads.add(payload_hash(payload_of(v)))
            yield v
    for c in rep["in_files"].values():
        c["payloads"] = len(c["payloads"])
    if recorded:
        # Last, so every other record keeps its rows (arm A).
        rep["recorded_cmdi"] = {}
        yield from _recorded_train_records(work, rep["recorded_cmdi"], table, seen, blocked_keys, blocked_payloads,
                                           train_payloads)


def _body_probes(work, listed, train_payloads, rep):
    """The reported-only probe set (bodies.py): payloads that training does not hold."""
    found = bodies.test_payloads(work / "split" / "test.jsonl.gz", train_payloads)
    validation = {}
    for rec in records.read_jsonl_gz(work / "split" / "validation.jsonl.gz"):
        if not is_attack_value(rec) or rec["id"] not in listed:
            continue
        value = listed[rec["id"]]
        if not bodies.usable(value) or len(value) > bodies.PROBE_MAX_PAYLOAD or payload_hash(payload_of(rec)) in train_payloads:
            continue
        # xxe has almost no test payloads: half of validation's go to the probe, the other half stay.
        to_probe = rec["label"] == "xxe" and int(hashlib.sha256(rec["id"].encode()).hexdigest(), 16) % 2
        (found if to_probe else validation).setdefault(rec["label"], []).append((rec["id"], rec["source"], value))
    sets = {"probe": found, "validation": validation}
    rep["payloads"] = {s: {c: len(v) for c, v in sorted(d.items())} for s, d in sets.items()}
    rep["requests"], rep["not_placed"] = 0, 0
    for r in bodies.probe_records(sets):
        rep["requests" if r else "not_placed"] += 1
        if r:
            yield r


def _recorded_values(work, rep):
    """id -> (decoded value, location) of the recorded test attacks the evasion subset transforms."""
    values, why = {}, {}
    for rec in records.read_jsonl_gz(work / "split" / "test.jsonl.gz"):
        tool = split.tool_of(rec)
        if rec["label"] == "benign" or rec.get("payload_fields") is not None or tool is None:
            continue
        index, reason = attackfield.attack_field(rec, tool)
        if index is not None and rec["fields"][index]["kind"] not in PLACEMENTS:
            index, reason = None, "location without a placement"
        counts = why.setdefault(tool, {})
        counts[reason or "found"] = counts.get(reason or "found", 0) + 1
        if index is None:
            continue
        f = rec["fields"][index]
        value = records.get_bytes(f, "decoded")
        # One request per folded value: the tools repeat a payload with other numbers.
        order = hashlib.sha256(rec["id"].encode()).hexdigest()
        kept = values.setdefault((tool, rec["label"]), {})
        key = (f["kind"], payload_hash(value))
        if key not in kept or order < kept[key][0]:
            kept[key] = (order, rec["id"], value, f["kind"])
    rep["recorded_fields"] = {t: dict(sorted(c.items())) for t, c in sorted(why.items())}
    rep["recorded_values"] = {f"{t}/{c}": {"distinct": len(k), "used": min(len(k), RECORDED_CAP)}
                              for (t, c), k in sorted(values.items())}
    return {i: (v, kind) for kept in values.values() for _o, i, v, kind in sorted(kept.values())[:RECORDED_CAP]}


def _evasion_records(work, raw, rep, table, blocked_keys, blocked_payloads):
    seen = set()
    recorded = _recorded_values(work, rep)
    for rec in records.read_jsonl_gz(work / "split" / "test.jsonl.gz"):
        if rec["label"] == "benign":
            continue
        from_request = rec["id"] in recorded
        if not from_request and (not is_attack_value(rec) or rec["id"] not in raw):
            rep["not_varied_requests"] += 1
            continue
        payload, location = recorded[rec["id"]] if from_request else raw[rec["id"]]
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
            v = variant(rec, payload, t, _rng(rec["id"], t.name + "/placement").choice(kinds), table,
                        recorded=from_request)
            if _emit(v, rep, seen, blocked_keys, blocked_payloads):
                yield v


def run(manifest, work, recorded_cmdi=False):
    """recorded_cmdi: arm A, the recorded cmdi values of train in more contexts (RECORDED_SOURCE)."""
    errors = check_lists()
    if errors:
        raise StageError("the training and evasion transform lists overlap:\n" + "\n".join(errors))
    sp = read_stage(work, "split", manifest)
    read_stage(work, "extract", manifest)  # verifies that ingest is the one split was built from
    ing = read_stage(work, "ingest", manifest)
    windows.check_versions(sp, "split")
    prefilter = windows.recorded_prefilter_version(sp)
    raw = _raw_values(work, ing["report"]["sources"])
    eval_keys, eval_payloads = _split_sets(work, ("validation", "test"))

    out = fresh_dir(work, "augment")
    report = {
        "seed": SEED,
        "recorded_cmdi": bool(recorded_cmdi),
        "line": sp["report"]["line"],
        "shrike_core": windows.versions(prefilter),
        "placements": list(PLACEMENTS),
        "training_transforms": {t.name: t.describe() for t in TRAINING},
        "evasion_transforms": {t.name: t.describe() for t in EVASION},
    }

    listed = _listed_bytes(work, ing["report"]["sources"])
    train_payloads = set()
    rep = _counter() | {"copied": 0, "dropped_originals_payload_overlap": 0, "not_varied_requests": 0,
                        "not_placeable": 0, "decodes_to_plain": {}, "in_files": {}}
    path = out / "train.jsonl.gz"
    with windows.TokenTable(windows.table_path(path), prefilter) as table:
        rep["records"] = records.write_jsonl_gz(
            path, _train_records(work, raw, listed, rep, table, eval_keys, eval_payloads, train_payloads,
                                 recorded_cmdi))
    rep["windows"] = table.stats
    report["train"] = rep

    train_keys = {r["dedup_key"] for r in records.read_jsonl_gz(path)}
    val_keys, val_payloads = _split_sets(work, ("validation",))
    rep = _counter() | {"attacks": 0, "not_varied_requests": 0, "not_placeable": 0}
    path = out / "test-evasion.jsonl.gz"
    with windows.TokenTable(windows.table_path(path), prefilter) as table:
        rep["records"] = records.write_jsonl_gz(
            path, _evasion_records(work, raw, rep, table, train_keys | val_keys, train_payloads | val_payloads))
    rep["windows"] = table.stats
    report["test_evasion"] = rep
    rep = report["body_probes"] = {}
    records.write_jsonl_gz(out / bodies.PROBE_FILE, _body_probes(work, listed, train_payloads, rep))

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


def _attack_values(work, name, requests=False):
    """id -> (source, label, group) of the attack value records of a split file, and of its recorded attack
    requests when requests is set."""
    return {r["id"]: (r["source"], r["label"], r["group"])
            for r in records.read_jsonl_gz(work / "split" / f"{name}.jsonl.gz")
            if is_attack_value(r) or (requests and r["label"] != "benign" and r.get("payload_fields") is None)}


def _provenance(rec, originals, allowed, list_name, where):
    """Errors if a variant does not come from one of `originals` by an allowed transform."""
    a = rec.get("augment")
    if not isinstance(a, dict):
        return [f"{where}: no augment provenance"]
    errors = []
    if a.get("transform") not in allowed:
        errors.append(f"{where}: transform {a.get('transform')} is not in the {list_name} list")
    in_file = a.get("placement") == bodies.PLACEMENT and list_name == "training"
    if a.get("placement") not in PLACEMENTS and not in_file:
        errors.append(f"{where}: placement {a.get('placement')} is not one of {', '.join(PLACEMENTS)}")
    orig = originals.get(a.get("of"))
    if orig is None:
        errors.append(f"{where}: made from {a.get('of')}, which is not an attack value record of this split")
    elif orig != (rec["source"], rec["label"], rec["group"]):
        errors.append(f"{where}: source, label or group differ from those of {a['of']}")
    if rec["id"] != (bodies.variant_id(a.get("of"), a.get("copy")) if in_file
                     else variant_id(a.get("of"), a.get("transform"), a.get("placement"))):
        errors.append(f"{where}: id does not match its provenance")
    return errors


def _recorded_provenance(rec, originals, allowed, allowed_templates, blocked, eval_payloads, where):
    """Errors of an arm A variant: provenance, and the template rule (fail closed)."""
    a = rec["augment"]
    errors = []
    if a.get("transform") not in allowed:
        errors.append(f"{where}: transform {a.get('transform')} is not in the training list")
    kind = a.get("placement")
    if kind not in TEMPLATE_KINDS:
        errors.append(f"{where}: placement {kind} is not a template placement")
    orig = originals.get(a.get("of"))
    if orig is None:
        errors.append(f"{where}: made from {a.get('of')}, which is not a recorded cmdi request of train")
    else:
        if orig[:3] != (rec["source"], rec["label"], rec["group"]):
            errors.append(f"{where}: source, label or group differ from those of {a['of']}")
        if orig[3] in eval_payloads:
            errors.append(f"{where}: the value it is made from occurs in a validation or test attack")
    if rec["id"] != variant_id(a.get("of"), a.get("transform"), kind):
        errors.append(f"{where}: id does not match its provenance")
    try:
        template = (records.get_bytes(a, "template_path"), records.get_bytes(a, "template_name"))
    except (KeyError, records.RecordError):
        return errors + [f"{where}: no template recorded"]
    if template not in allowed_templates.get(kind, ()):
        errors.append(f"{where}: its template is not a (path, name) pair of a benign train request")
    # What the written record holds, not what it says: its routes, its path and its payload. The other fields are
    # the fixed Host and Content-Type of every placed variant (placement.py).
    if _routes(rec) & blocked or (_path(rec), None) in blocked:
        errors.append(f"{where}: a (path, name) pair or the path of the request occurs in validation or test")
    if (_path(rec), records.get_bytes(rec["fields"][rec["payload_fields"][0]], "name")) != template:
        errors.append(f"{where}: the request's path and name are not those of its template")
    if payload_hash(payload_of(rec)) in eval_payloads:
        errors.append(f"{where}: its payload occurs in a validation or test attack")
    return errors


def check_files(manifest, work, line):
    """Errors in augment/ against split/: spec 10.4, provenance and the two transform lists."""
    errors = list(check_lists())
    training = {t.name for t in TRAINING} | {"plain"}
    evasion = {t.name for t in EVASION}
    d = work / "augment"

    split_train = {r["dedup_key"] for r in records.read_jsonl_gz(work / "split" / "train.jsonl.gz")}
    split_keys = {s: _split_sets(work, (s,))[0] for s in ("validation", "test")}
    _, eval_payloads = _split_sets(work, ("validation", "test"))
    train_originals = _attack_values(work, "train")
    test_originals = _attack_values(work, "test", requests=True)
    # Arm A: what a recorded-train variant may come from, and the template rule, recomputed from split/.
    # Not filtered here, so a variant of a value of validation or test is reported, not just unknown.
    recorded_originals = {r["id"]: (r["source"], r["label"], r["group"], payload_hash(v))
                          for r, v in recorded_train_values(work, {})}
    blocked = blocked_routes(work)
    allowed_templates, _ = templates(work, blocked)
    allowed_templates = {k: set(v) for k, v in allowed_templates.items()}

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
        if rec.get("augment", {}).get("source") == RECORDED_SOURCE:
            errors.extend(_recorded_provenance(rec, recorded_originals, training, allowed_templates, blocked,
                                               eval_payloads, where))
        elif "augment" in rec:
            errors.extend(_provenance(rec, train_originals, training, "training", where))
        elif rec["dedup_key"] not in split_train:
            errors.append(f"{where}: neither a split train record nor a variant")
        if "augment" in rec or is_attack_value(rec):
            h = payload_hash(payload_of(rec))
            if h in eval_payloads:
                errors.append(f"{where}: its payload occurs in a validation or test attack")
        train_payloads.update(attack_payloads(rec))
    for k in sorted(train_keys & (split_keys["validation"] | split_keys["test"]))[:20]:
        errors.append(f"train: dedup key {k} also occurs in validation or test")

    evasion_keys, seen_keys = set(), train_keys | split_keys["validation"]
    recorded = _recorded_values(work, {})
    for rec in records.read_jsonl_gz(d / "test-evasion.jsonl.gz"):
        where = f"test-evasion: record {rec['id']}"
        a = rec.get("augment", {})
        if a.get("of") in recorded or "recorded" in a or "recorded_base64" in a:
            value, kind = recorded.get(a.get("of"), (None, None))
            stored = records.get_bytes(a, "recorded") if "recorded" in a or "recorded_base64" in a else None
            if value is None or kind != a.get("placement") or stored != value:
                errors.append(f"{where}: its recorded value or location is not that of {a.get('of')}")
        src = manifest.sources.get(rec["source"])
        if src is None or src["split"] != "test":
            errors.append(f"{where}: source {rec['source']} is not a test source")
        errors.extend(_provenance(rec, test_originals, evasion, "evasion", where))
        if rec["dedup_key"] in evasion_keys:
            errors.append(f"{where}: duplicate of another test-evasion record")
        evasion_keys.add(rec["dedup_key"])
        if rec["dedup_key"] in seen_keys:
            errors.append(f"{where}: dedup key also occurs in train or validation")
        if "augment" in rec and payload_hash(payload_of(rec)) in train_payloads:
            errors.append(f"{where}: its payload occurs in train")
    for rec in records.read_jsonl_gz(d / bodies.PROBE_FILE):
        if rec["probe"]["twin"] == "attack" and payload_hash(bodies.probe_payload(rec)) in train_payloads:
            errors.append(f"body-probes: the payload of {rec['id']} occurs in train")
    for name in OUTPUTS:
        errors.extend(windows.check_file(d / f"{name}.jsonl.gz"))
    return errors
