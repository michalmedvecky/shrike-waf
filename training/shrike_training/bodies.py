"""Attack payloads inside generated binary files (issue #217): training records and a reported-only probe set.

Training had no attack in a binary body, so benign uploads alone (the
`uploads` family of hardneg.py) taught the model that a binary body is
harmless. augment therefore places training payloads, byte for byte, in the
files that family builds. `hardneg.file_with_text` picks the file and the
place, and the benign family `upload_text` puts harmless text of similar
length there through the same function, so neither the file nor the place
tells an attack from a harmless text.

**What the engine reads of a body.** A decoded `body_raw` of up to 1,600
bytes is scored whole. Of a longer one only the first 832 bytes and the last
577 to 832 are (C6: the first and last four windows), and a body is cut at
131,072 bytes before that. The content of a multipart file part is not a
field at all (spec 3.2). An attack elsewhere is missed whatever the model
does, so training never places one there: a window without the payload would
get an attack label. The probe set has both places, to show it.

**Training records** name the windows that hold the payload
(`payload_windows`); the other windows of the body are benign (data.py).

**The probe set** (`augment/body-probes.jsonl.gz`) holds whole requests, not
training records; evaluate replays and reports it, and no gate reads it.
Every attack has a clean request beside it, built the same way with harmless
text of the same length. Set `probe` takes payloads from the recorded test
attacks of the per-template basis whose payload is in exactly one parameter,
form, JSON or text part, without commix (98.9% of its test payloads are in
training, decision 0017) and without any payload that training holds. `xxe`
has too few of those and takes half of the validation values. Set
`validation` takes the validation payload lists. The rows of the two sets
say nothing about requests as tools send them.
"""

import hashlib
import re

import shrike_core

from . import augment, hardneg, labels, records, split, windows
from .extract import extracted

PLACEMENT = "file"
PER_CLASS = 400       # training records per class
COPIES = 4            # at most this many files per payload
MIN_PAYLOAD = 8       # `'` or `id` in a picture is no attack
# Attacks only where an application uses them: a web address, host or file name (a redirect or include parameter), a
# word with one quote or semicolon (a probe for an error), and an application's own error text. All are ordinary in a file.
ORDINARY = re.compile(
    rb"^\s*(?:(?:https?|ftp):)?[/\\@]*[\w-]+(?:\.[\w-]+)+(?::\d+)?(?:[/?](?!.*\.\.)[^\s'\"<>(){}`$|;\\]*)?\s*$"
    rb"|^['\"]?[\w .-]*['\";)]?$|<b>Warning</b>:", re.I)

PROBE_FILE = "body-probes.jsonl.gz"
PROBE_PAYLOADS = 100  # payloads per class and set
PROBE_PER_CELL = {"probe": 50, "validation": 15}
PROBE_MAX_PAYLOAD = 300
SMALL, MEDIUM, LARGE = "up to 1.6 KB", "1.7 to 16 KB", "16 to 64 KB"
# (size, place) -> (lowest, highest file size, place asked of hardneg.file_with_text)
CELLS = {(SMALL, "anywhere"): (0, 1280, None)} | {
    (size, place): (low, high, place) for size, low, high in ((MEDIUM, 1700, 16000), (LARGE, 16000, 64000))
    for place in ("head", "tail", "middle")}
TEXT_PART, FILE_PART = ("multipart", "text part"), ("multipart", "file part")
NOT_INSPECTED = {(MEDIUM, "middle"), (LARGE, "middle"), FILE_PART}


def usable(payload):
    return len(payload) >= MIN_PAYLOAD and not ORDINARY.search(payload)


def _request(rng, payload, part):
    """(request parts, kind of the field that holds the payload, how) or None."""
    if part:
        kind, data = hardneg.binary_file(rng)
        return hardneg.send_file(rng, kind, data, True, payload), "multipart", "text part"
    made = hardneg.file_with_text(rng, payload)
    if made is None:
        return None
    kind, body, _at, how = made
    return hardneg.send_file(rng, kind, body, False), "body_raw", how


def record(rec, payload, copy, table):
    """The training record of rec's payload in a generated file; None when no scored window can hold it."""
    rng = augment._rng(rec["id"], f"file{copy}")
    made = _request(rng, payload, rng.random() < 0.2)  # as many text parts as upload_text has
    if made is None:
        return None
    (method, target, headers, body, state), kind, how = made
    fields, partial = shrike_core.normalise(method.encode(), target.encode(),
                                            [(k.encode(), v.encode()) for k, v in headers], body, state)
    fields = [(k, n, d) for k, n, _raw, d in fields]
    want = shrike_core.decode(kind, payload)
    hits = [i for i, (k, _n, d) in enumerate(fields) if k == kind and want in d]
    if len(hits) != 1:
        return None
    decoded = fields[hits[0]][2]
    at = decoded.index(want)
    holding, touching = windows.payload_windows(len(decoded), at, len(want))
    out = extracted(dict(rec, id=variant_id(rec["id"], copy)), fields, partial, hits, table)
    if not holding or not out["fields"][hits[0]]["windows"][1]:
        return None
    out["payload_windows"] = {"holding": holding, "touching": touching}
    out["augment"] = {"of": rec["id"], "transform": "plain", "placement": PLACEMENT, "copy": copy, "how": how,
                      "payload_offset": at, "payload_length": len(want)}
    return out


def variant_id(of, copy):
    return f"{of}#{PLACEMENT}{copy}"


def _order(ident):
    return hashlib.sha256(ident.encode()).hexdigest()


def training_records(values, table):
    """(record or None) per placement of values: [(extracted value record, payload bytes)] of the train split."""
    per_class = {}
    for rec, payload in values:
        if usable(payload):
            per_class.setdefault(rec["label"], []).append((rec, payload))
    for label in sorted(per_class):
        chosen = sorted(per_class[label], key=lambda v: _order(v[0]["id"]))
        plan = [(r, p, c) for c in range(COPIES) for r, p in chosen][:PER_CLASS]
        for rec, payload, copy in plan:
            yield record(rec, payload, copy, table)


def test_payloads(path, train_payloads):
    """class -> [(id, tool, payload)] of recorded test attacks that hold their payload in exactly one value."""
    out, seen = {}, set()
    for rec in records.read_jsonl_gz(path):
        if rec["label"] == "benign" or rec.get("payload_fields") is not None:
            continue
        tool = split.tool_of(rec)
        label, why = labels.evaluation_label(rec, tool)
        if why or tool in ("commix", None):
            continue
        hits, name = [], None
        for f in rec["fields"]:
            value = records.get_bytes(f, "decoded")
            # A Referer names the lab's own page; any other header with a payload makes the request ambiguous.
            lab = f["kind"] == "header" and re.match(rb"https?://[^/]*\.lab\.test(?:[:/?#]|$)", value)
            if not lab and labels.payload(f, name):
                hits.append((f["kind"], value))
            name = value if f["kind"].endswith("_name") else None
        if len(hits) != 1 or hits[0][0] not in ("query", "form", "json", "multipart"):
            continue
        value, h = hits[0][1], augment.payload_hash(hits[0][1])
        if h in train_payloads or h in seen or not usable(value) or len(value) > PROBE_MAX_PAYLOAD:
            continue
        if shrike_core.decode("body_raw", value) != value:
            continue  # it would decode once more in a body
        seen.add(h)
        out.setdefault(label, []).append((rec["id"], tool, value))
    return out


def _balanced(values, n):
    """n values, taking the tools in turn, each in hash order."""
    per_tool = {}
    for v in sorted(values, key=lambda v: _order(v[0])):
        per_tool.setdefault(v[1], []).append(v)
    queues, out = [per_tool[t] for t in sorted(per_tool)], []
    while len(out) < n and any(queues):
        for q in queues:
            if q and len(out) < n:
                out.append(q.pop(0))
    return out


def probe_records(sets):
    """The probe requests of sets: {set name: {class: [(id, tool, payload)]}}; each attack and its clean twin."""
    for name, classes in sets.items():
        for label in sorted(classes):
            values = _balanced(classes[label], PROBE_PAYLOADS)
            for c, cell in enumerate([*CELLS, TEXT_PART, FILE_PART]):
                for i in range(PROBE_PER_CELL[name]):
                    of, _tool, payload = values[(c * PROBE_PER_CELL[name] + i) % len(values)]
                    ident = f"{name}/{label}/{'-'.join(cell)}/{i}"
                    clean = hardneg.harmless_text(augment._rng(ident, "clean"), len(payload),
                                                  markup=cell not in (TEXT_PART,))
                    for twin, text in (("attack", payload), ("clean", clean)):
                        yield _probe(f"{ident}/{twin}", augment._rng(ident, "file"), cell, text, name, label, of, twin)


def _probe(ident, rng, cell, text, name, label, of, twin):
    if cell == TEXT_PART:
        kind, data = hardneg.binary_file(rng)
        parts, at, size, how = hardneg.send_file(rng, kind, data, True, text), 0, len(text), "text part"
    else:
        low, high, place = CELLS.get(cell, (0, 64000, None))
        made = hardneg.file_with_text(rng, text, low, high, place)
        if made is None:
            return None
        kind, body, at, how = made
        size = len(shrike_core.decode("body_raw", body))
        parts = hardneg.send_file(rng, kind, body, cell == FILE_PART)
    method, target, headers, body, state = parts
    out = records.request_record(
        id=ident, source="body-probes", licence="own", label=label if twin == "attack" else "benign", group=name,
        method=method.encode(), target=target.encode(), headers=[(k.encode(), v.encode()) for k, v in headers],
        body=body, body_state=state)
    out["probe"] = {"set": name, "class": label, "size": cell[0], "place": cell[1], "twin": twin, "of": of,
                    "file": kind, "how": how, "offset": at, "length": len(shrike_core.decode("body_raw", text)), "value_length": size,
                    "inspected": cell not in NOT_INSPECTED}
    return out


def probe_payload(rec):
    """The decoded text a probe request holds, read back from its body."""
    p, body = rec["probe"], records.request_parts(rec)[3]
    if p["place"] != "text part":
        if p["place"] == "file part":
            body = body[body.index(b"\r\n\r\n", body.index(b"; filename=")) + 4:body.rindex(b"\r\n--")]
        return shrike_core.decode("body_raw", body)[p["offset"]:p["offset"] + p["length"]]
    heads = [f'name="{n}"\r\n\r\n'.encode() for n in hardneg.TEXT_PART_NAMES]
    (at,) = [body.index(h) + len(h) for h in heads if h in body]
    return shrike_core.decode("body_raw", body[at:at + p["value_length"]])


def offset_group(p):
    """Where the payload starts, for the report: from the start in the head, from the end in the tail."""
    if not p["inspected"]:
        return "not inspected"
    if p["place"] == "text part":
        return "text part"
    if p["value_length"] <= hardneg.INSPECTED or p["offset"] < 832:
        return "bytes 0 to 255" if p["offset"] < 256 else "bytes 256 to 831" if p["offset"] < 832 else "bytes 832 to 1599"
    left = p["value_length"] - p["offset"] - p["length"]
    return "ends in the last 256 bytes" if left < 256 else "ends 256 bytes or more before the end"


def summary(probes, hit):
    """Blocked attacks and clean twins per set, over the inspected places, and per class, size, place and offset."""
    out = {}
    for p, h in zip(probes, hit):
        s = out.setdefault(p["set"], {})
        keys = [("size and place", f"{p['size']}, {p['place']}")]
        if p["inspected"]:
            keys += [("all", "all inspected"), ("class", p["class"]), ("payload offset", offset_group(p)),
                     ("how", p["how"])]
        for table, key in keys:
            row = s.setdefault(table, {}).setdefault(key, {"attacks": 0, "blocked": 0, "clean": 0, "clean_blocked": 0})
            row["attacks" if p["twin"] == "attack" else "clean"] += 1
            if h:
                row["blocked" if p["twin"] == "attack" else "clean_blocked"] += 1
    return out
