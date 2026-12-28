"""The name pool of a bundle format 2 run, and the names it gives (dev-docs/ml/field-aware-input.md).

In format 2 the model sees a field's name beside its value. Recorded
requests and placed values carry their own names. A bare payload-list
record (one field, an empty name) has none, so in the train and validation
token tables it gets one, drawn from its record id by sha256 out of the
`POOL_SIZE` most frequent names of benign values of the same kind in
train. The records themselves never change: only the table rows do.
`export` draws the golden vectors' names from the same pool.

The pool is a file (`write`, `read`): `extract --name-pool FILE` copies it
into `WORK/extract/name-pool.json`, and `split` checks that it is exactly
the pool of the train split it writes, so a run can only use the pool of
its own train data. `python3 -m shrike_training name-pool` builds the file
from a finished split, whose train records do not depend on the bundle
format.

This module needs the standard library only.
"""

import base64
import bisect
import collections
import hashlib
import json

from . import records

POOL_SIZE = 200
# Kinds whose name fills the slot (the note's name table): a bare record of
# another kind (path, body_raw, the name kinds) keeps an empty slot.
NAMED_KINDS = ("query", "form", "cookie", "multipart", "multipart_filename", "header", "json")
FILE_NAME = "name-pool.json"
VERSION = 1


def build(train_path, size=POOL_SIZE):
    """{kind: [name bytes]}: the `size` most frequent names of benign values per named kind in a train file.

    Ties go to the smaller name bytes, so the pool does not depend on record order."""
    counts = {k: collections.Counter() for k in NAMED_KINDS}
    for rec in records.read_jsonl_gz(train_path):
        if rec["label"] != "benign":
            continue
        for f in rec["fields"]:
            if f["kind"] in counts:
                name = records.get_bytes(f, "name")
                if name:
                    counts[f["kind"]][name] += 1
    return {k: [n for n, _c in sorted(c.items(), key=lambda t: (-t[1], t[0]))[:size]] for k, c in counts.items()}


def dumps(pool):
    doc = {"version": VERSION, "size": POOL_SIZE,
           "kinds": {k: [base64.b64encode(n).decode() for n in pool.get(k, [])] for k in NAMED_KINDS}}
    return (json.dumps(doc, sort_keys=True, indent=1) + "\n").encode()


def loads(data):
    doc = json.loads(data)
    if doc.get("version") != VERSION or set(doc.get("kinds", {})) != set(NAMED_KINDS):
        raise ValueError("not a name pool file of this version")
    return {k: [base64.b64decode(n) for n in v] for k, v in doc["kinds"].items()}


def write(path, pool):
    path.write_bytes(dumps(pool))


def read(path):
    return loads(path.read_bytes())


def draw(key, kind, pool):
    """The name the pool gives `key` (a record or vector id) for a field of `kind`; b"" when it has none."""
    names = pool.get(kind) or []
    if not names:
        return b""
    return names[int(hashlib.sha256(key.encode()).hexdigest(), 16) % len(names)]


def is_bare(rec, fields):
    """True for a bare payload-list record: one labelled field, the only one, with an empty name, not a variant."""
    return (rec.get("payload_fields") == [0] and "augment" not in rec and len(fields) == 1
            and fields[0][1] == b"" and fields[0][0] in NAMED_KINDS)


def bare_name(rec, fields, pool):
    """The drawn name of a bare payload-list record's one field, or None for any other record."""
    if not is_bare(rec, fields):
        return None
    return draw(rec["id"], fields[0][0], pool)


# Arm N1b (issue #253): name substitution in train. The name slot of every named field of an attack record in the
# train table is replaced, with probability p, by a name drawn from the benign names of the same kind in train,
# weighted by how often each occurs, so that a name alone does not separate the classes. The records keep their
# names; only the train table rows change. Validation, test and evasion tables are not touched.
def benign_counts(train_path):
    """{kind: (names, cumulative counts)}: every name of a benign value per named kind in a train file, in
    (-count, name) order, for `weighted_draw`."""
    counts = {k: collections.Counter() for k in NAMED_KINDS}
    for rec in records.read_jsonl_gz(train_path):
        if rec["label"] != "benign":
            continue
        for f in rec["fields"]:
            if f["kind"] in counts:
                name = records.get_bytes(f, "name")
                if name:
                    counts[f["kind"]][name] += 1
    out = {}
    for k, c in counts.items():
        items = sorted(c.items(), key=lambda t: (-t[1], t[0]))
        cum, total = [], 0
        for _n, n in items:
            total += n
            cum.append(total)
        out[k] = ([n for n, _c in items], cum)
    return out


def _unit(key):
    return int(hashlib.sha256(key.encode()).hexdigest(), 16)


def weighted_draw(key, kind, counts):
    """A benign name of `kind` drawn by sha256 of `key`, each name as often as it occurs; b"" when there is none."""
    names, cum = counts.get(kind) or ([], [])
    if not names:
        return b""
    return names[bisect.bisect_right(cum, _unit(key) % cum[-1])]


def substituted(rec, i, kind, counts, p):
    """The name the train table gives field i of record rec under name substitution, or None to keep its own:
    attack records only, named kinds only, with probability p (by sha256, so the same in every run)."""
    if rec.get("label", "benign") == "benign" or kind not in NAMED_KINDS:
        return None
    if p < 1 and _unit(f"{rec['id']}/{i}/p") % 1_000_000 >= round(p * 1_000_000):
        return None
    return weighted_draw(f"{rec['id']}/{i}", kind, counts)
