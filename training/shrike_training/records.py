"""The common record format and the files that hold records.

Every stage reads and writes gzip-compressed JSON Lines, one record per
line, sorted keys, so the same input gives byte-identical output. The
formats are documented in training/README.md ("Record formats").

Bytes follow the repository's convention for binary data (C3, C7): a value
is stored as `<key>` when it is valid UTF-8 and as `<key>_base64`
otherwise; exactly one of the two is present.
"""

import base64
import gzip
import io
import json

# Classes of spec 9.2, in model output order.
LABELS = ("benign", "sqli", "xss", "cmdi", "traversal", "ssti", "xxe", "other_attack")
BODY_STATES = ("none", "complete", "truncated")


class RecordError(ValueError):
    """A record does not have the documented shape."""


def put_bytes(obj, key, value):
    """Stores bytes under key, or key_base64 when they are not UTF-8."""
    try:
        obj[key] = value.decode("utf-8")
    except UnicodeDecodeError:
        obj[key + "_base64"] = base64.b64encode(value).decode("ascii")
    return obj


def get_bytes(obj, key):
    """Reads bytes stored by put_bytes (or by C7, which uses the same rule)."""
    has_text = key in obj and obj[key] is not None
    has_b64 = key + "_base64" in obj and obj[key + "_base64"] is not None
    if has_text == has_b64:
        raise RecordError(f"exactly one of {key} and {key}_base64 must be present")
    if has_text:
        return obj[key].encode("utf-8")
    return base64.b64decode(obj[key + "_base64"], validate=True)


def request_record(*, id, source, licence, label, group, method, target, headers, body, body_state):
    """A full HTTP request record. headers: list of (name, value) bytes."""
    if body_state not in BODY_STATES:
        raise RecordError(f"body_state {body_state!r} is not one of {', '.join(BODY_STATES)}")
    req = put_bytes(put_bytes({}, "method", method), "target", target)
    req["headers"] = [put_bytes(put_bytes({}, "name", n), "value", v) for n, v in headers]
    if body_state != "none":
        put_bytes(req, "body", body)
    req["body_state"] = body_state
    return _common(id, source, licence, label, group) | {"request": req}


def value_record(*, id, source, licence, label, group, value, location=None):
    """A single field value record; location is a C5 kind name or None."""
    val = put_bytes({}, "bytes", value)
    val["location"] = location
    return _common(id, source, licence, label, group) | {"value": val}


def _common(id, source, licence, label, group):
    if label not in LABELS:
        raise RecordError(f"label {label!r} is not one of {', '.join(LABELS)}")
    return {"id": id, "source": source, "licence": licence, "label": label, "group": group}


def request_parts(rec):
    """(method, target, headers, body, body_state) of a request record."""
    req = rec["request"]
    headers = [(get_bytes(h, "name"), get_bytes(h, "value")) for h in req["headers"]]
    state = req["body_state"]
    body = get_bytes(req, "body") if state != "none" else b""
    return get_bytes(req, "method"), get_bytes(req, "target"), headers, body, state


def write_jsonl_gz(path, records):
    """Writes records deterministically (no timestamp in the gzip header)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(path, "wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0, filename="") as gz:
            with io.TextIOWrapper(gz, encoding="utf-8", newline="\n") as out:
                for rec in records:
                    out.write(json.dumps(rec, sort_keys=True, ensure_ascii=False, separators=(",", ":")))
                    out.write("\n")
                    count += 1
    return count


def read_jsonl_gz(path):
    """Yields the records of a file written by write_jsonl_gz (or C7)."""
    with gzip.open(path, "rt", encoding="utf-8", newline="\n") as f:
        for n, line in enumerate(f, 1):
            try:
                yield json.loads(line)
            except json.JSONDecodeError as e:
                raise RecordError(f"{path}: line {n}: invalid JSON: {e.msg}") from None
