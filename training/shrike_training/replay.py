"""Requests for the real engine, and scores from it (calibrate, evaluate).

Spec 10.2 calibrates "at request level, by replaying requests through the
real Rust engine", and spec 11.3 measures the gates "through the real
engine". Both run the `ml-replay` binary (crates/ml-replay): the ML
engine of `shriked` with a candidate bundle, fed raw requests on stdin.

The stage files keep normalised fields, not raw requests, so the raw
request of a record is rebuilt:

- a captured request (benign lab, attack lab): its ingest record, by id;
- an augment variant: its payload from the ingest record it was made from,
  the transform and the placement, with augment's own seeded generators,
  so the request is byte for byte the one augment normalised (checked:
  the rebuilt request must normalise to the record's fields);
- a payload-list value (validation and test attacks): placed into a
  request at one placement drawn from a generator seeded with the record
  id, as augment places training payloads (`placement.place`).

`ml-replay` returns the engine's request score (thresholds set to 1, so
the score is the highest field score, never raised) and whether the
request went over the window budget.
"""

import json
import os
import pathlib
import subprocess

from . import augment, records
from .placement import canonical, place
from .stage import StageError
from .transforms import EVASION, TRAINING

REPO = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_BINARY = REPO / "target" / "release" / "ml-replay"
TRANSFORMS = {t.name: t for t in TRAINING + EVASION}


def binary():
    """The ml-replay binary: $SHRIKE_ML_REPLAY, or target/release/ml-replay (make model builds it)."""
    path = pathlib.Path(os.environ.get("SHRIKE_ML_REPLAY", DEFAULT_BINARY))
    if not path.is_file():
        raise StageError(f"{path} is missing: build it with `cargo build --release -p ml-replay` "
                         "(make model does), or set SHRIKE_ML_REPLAY")
    return path


class Raw:
    """Raw requests and payloads of the ingest output, loaded per source on first use."""

    def __init__(self, work):
        self.work = work
        self.loaded = {}

    def _source(self, name):
        if name not in self.loaded:
            reqs, vals = {}, {}
            for rec in records.read_jsonl_gz(self.work / "ingest" / f"{name}.jsonl.gz"):
                if "request" in rec:
                    reqs[rec["id"]] = rec["request"]
                else:
                    vals[rec["id"]] = (canonical(records.get_bytes(rec["value"], "bytes")), rec["value"]["location"])
            self.loaded[name] = (reqs, vals)
        return self.loaded[name]

    def request(self, rec):
        reqs, _ = self._source(rec["source"])
        if rec["id"] not in reqs:
            raise StageError(f"{rec['id']}: no ingest request with this id")
        return reqs[rec["id"]]

    def payload(self, rec, of=None):
        _, vals = self._source(rec["source"])
        rid = of or rec["id"]
        if rid not in vals:
            raise StageError(f"{rid}: no ingest value with this id")
        return vals[rid]


def as_request(method, target, headers, body, state):
    req = records.put_bytes(records.put_bytes({}, "method", method), "target", target)
    req["headers"] = [records.put_bytes(records.put_bytes({}, "name", n), "value", v) for n, v in headers]
    if state != "none":
        records.put_bytes(req, "body", body)
    req["body_state"] = state
    return req


def variant_request(raw, rec):
    """The raw request augment normalised into this variant record."""
    a = rec["augment"]
    recorded = any(k.startswith("recorded") for k in a)  # a recorded request's field value, kept in the record
    payload = records.get_bytes(a, "recorded") if recorded else raw.payload(rec, a["of"])[0]
    t = TRANSFORMS.get(a["transform"]) if a["transform"] != "plain" else None
    if a["transform"] != "plain" and t is None:
        raise StageError(f"{rec['id']}: unknown transform {a['transform']!r}")
    tag = t.name if t else "plain"
    data = t(payload, augment._rng(a["of"], tag + "/transform")) if t else payload
    data = augment.literal(data) if recorded else data
    parts = place(a["placement"], data, augment._rng(a["of"], f"{tag}/{a['placement']}/place"))
    return as_request(*parts[:5])


def placed_request(raw, rec, transform=None):
    """A payload-list value placed at a placement drawn from its id; (request, placement) or None.

    With a transform (evaluate's proxy evasion set), the transformed payload
    is placed instead; None when the transform leaves it unchanged.
    """
    payload, location = raw.payload(rec)
    kinds = augment.placements_for(location)
    if not kinds:
        return None
    tag = transform.name if transform else "plain"
    if transform:
        data = transform(payload, augment._rng(rec["id"], f"evaluate/{tag}/transform"))
        if data == payload:
            return None
    else:
        data = payload
    kind = augment._rng(rec["id"], f"evaluate/{tag}/placement").choice(kinds)
    parts = place(kind, data, augment._rng(rec["id"], f"evaluate/{tag}/{kind}/place"))
    return as_request(*parts[:5]), kind


def check_variant(rec, req):
    """Errors if a rebuilt variant request does not normalise to the record's fields."""
    import shrike_core

    parts = records.request_parts({"request": req})
    fields, _partial = shrike_core.normalise(*parts)
    got = [(k, n, d) for k, n, _raw, d in fields]
    want = [(f["kind"], records.get_bytes(f, "name"), records.get_bytes(f, "decoded")) for f in rec["fields"]]
    return [] if got == want else [f"{rec['id']}: the rebuilt request does not normalise to the record's fields"]


CHUNK = 50_000  # requests per ml-replay run, so a million-request set never sits in memory at once


def score(bundle_path, requests, workers=None, thresholds=None):
    """The engine's result for each request with this bundle: dicts of score, partial, reason, verdict, windows.

    thresholds: {"detect": t, "block": t} for the engine's verdicts; None
    gives 1 and 1, under which `score` is the request's highest field score
    (crates/ml-replay/README.md).
    """
    workers = workers or max(1, min(8, (os.cpu_count() or 2) // 2))
    args = [str(binary()), "--bundle", str(bundle_path), "--workers", str(workers)]
    if thresholds is not None:
        args += ["--detect", repr(float(thresholds["detect"])), "--block", repr(float(thresholds["block"]))]
    out = []
    for i in range(0, len(requests), CHUNK):
        chunk = requests[i:i + CHUNK]
        data = "".join(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n" for r in chunk).encode()
        p = subprocess.run(args, input=data, capture_output=True, check=False)
        if p.returncode != 0:
            raise StageError(f"ml-replay failed: {p.stderr.decode(errors='replace').strip()[:2000]}")
        got = [json.loads(line) for line in p.stdout.decode().splitlines()]
        if len(got) != len(chunk):
            raise StageError(f"ml-replay returned {len(got)} results for {len(chunk)} requests")
        out += got
    return out
