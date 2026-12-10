"""Token windows of fields (spec 9.1 steps 2 and 4, contract C6), stored compactly.

Every token sequence comes from `shrike_core.tokens(kind, decoded)`: the
Rust prefilter, windowing and token layout the engine runs, through the
bindings. Nothing here cuts, pads or filters a value; this module only
stores what `shrike_core` returns and finds it again (spec 10.1).

Storage (training/README.md, "Token tables"): every records file
`X.jsonl.gz` that a stage writes has a token table `X.tokens.gz` beside it,
a gzip-compressed array of little-endian unsigned 16-bit token ids, one row
of `SEQUENCE_LENGTH` (257) ids per window. Rows are written once per
distinct (kind, decoded value) within the file, in order of first use, so a
value that repeats across requests (user agents, `Accept`, cookies) costs
one set of rows, as it costs one score in the engine's cache. Each field
of a record holds `windows: [start, count]`, its rows in the table;
`count == 0` means the prefilter cleared the field (it is never scored).
"""

import array
import gzip
import hashlib
import sys

import shrike_core

from . import records
from .stage import StageError

SUFFIX = ".tokens.gz"
# Spec 9.1 default `max_windows`; the budget is the engine's config, so
# the reports only count the requests above it, for calibration to see.
DEFAULT_MAX_WINDOWS = 32
_COMPRESSLEVEL = 6


def versions():
    """What the token rows depend on; recorded in each stage report as `shrike_core`."""
    s = shrike_core
    return {
        "normaliser_version": s.NORMALISER_VERSION,
        "prefilter_version": s.PREFILTER_VERSION,
        "window": {"bytes": s.WINDOW_BYTES, "stride": s.WINDOW_STRIDE, "max_per_field": s.MAX_WINDOWS_PER_FIELD,
                   "head": s.WINDOW_HEAD, "tail": s.WINDOW_TAIL},
        "tokens": {"sequence_length": s.SEQUENCE_LENGTH, "vocabulary_size": s.VOCABULARY_SIZE,
                   "location_class_base": s.LOCATION_CLASS_BASE, "location_class_count": s.LOCATION_CLASS_COUNT,
                   "padding_token": s.PADDING_TOKEN, "location_kinds": list(s.LOCATION_KINDS)},
    }


def check_versions(doc, stage):
    """Refuses to continue a chain whose earlier stage ran with another shrike_core.

    A stage that normalises or windows again must produce what the stage
    before it produced; a rebuilt module with another normaliser or
    prefilter version (or window and token layout) would mix two inputs in
    one data set.
    """
    recorded = doc["report"].get("shrike_core")
    if recorded != versions():
        raise StageError(
            f"the {stage} stage ran with shrike_core {_brief(recorded)}, this module is {_brief(versions())}; "
            "rerun from extract with one module"
        )


def _brief(v):
    if not v:
        return "of unknown version"
    return f"normaliser {v['normaliser_version']} prefilter {v['prefilter_version']}"


def table_path(records_path):
    name = records_path.name
    if not name.endswith(".jsonl.gz"):
        raise ValueError(f"{records_path}: not a records file")
    return records_path.with_name(name[: -len(".jsonl.gz")] + SUFFIX)


class TokenTable:
    """Writes the token table of one records file; use as a context manager."""

    def __init__(self, path):
        self.path = path
        self._raw = open(path, "wb")
        self._gz = gzip.GzipFile(fileobj=self._raw, mode="wb", mtime=0, filename="", compresslevel=_COMPRESSLEVEL)
        self._index = {}
        self.rows = 0
        self.stats = dict.fromkeys(("fields", "fields_cleared", "windows", "records_over_budget"), 0)
        self.stats["max_windows_per_record"] = 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        if self._raw.closed:
            return
        self._gz.close()
        self._raw.close()
        self.stats["table_rows"] = self.rows

    def add(self, kind, decoded):
        """[start, count]: the rows of the field's windows, written on first use."""
        key = hashlib.blake2b(kind.encode() + b"\0" + decoded, digest_size=16).digest()
        ref = self._index.get(key)
        if ref is None:
            seqs = shrike_core.tokens(kind, decoded)
            ref = (self.rows if seqs else 0, len(seqs))
            if seqs:
                a = array.array("H")
                for s in seqs:
                    a.extend(s)
                if sys.byteorder == "big":
                    a.byteswap()
                self._gz.write(a.tobytes())
                self.rows += len(seqs)
            self._index[key] = ref
        return list(ref)

    def fields(self, fields):
        """(field entries of a record, total windows); fields are (kind, name, decoded)."""
        entries, total = [], 0
        for kind, name, decoded in fields:
            start, count = self.add(kind, decoded)
            e = records.put_bytes(records.put_bytes({"kind": kind}, "name", name), "decoded", decoded)
            e["windows"] = [start, count]
            entries.append(e)
            total += count
            self.stats["fields_cleared"] += count == 0
        st = self.stats
        st["fields"] += len(entries)
        st["windows"] += total
        st["records_over_budget"] += total > DEFAULT_MAX_WINDOWS
        st["max_windows_per_record"] = max(st["max_windows_per_record"], total)
        return entries, total


def fields_of_record(rec):
    """The (kind, name, decoded) fields of an extracted record."""
    return [(f["kind"], records.get_bytes(f, "name"), records.get_bytes(f, "decoded")) for f in rec["fields"]]


def read_table(path):
    """All token ids of a table, flat, as array('H'); row r is [r*257, (r+1)*257)."""
    with gzip.open(path, "rb") as f:
        data = f.read()
    width = shrike_core.SEQUENCE_LENGTH
    if len(data) % (2 * width):
        raise StageError(f"{path}: {len(data)} bytes is not a whole number of {width}-token rows")
    a = array.array("H")
    a.frombytes(data)
    if sys.byteorder == "big":
        a.byteswap()
    return a


def rows(table, ref):
    """The token sequences of a field, from read_table's array and its [start, count]."""
    width = shrike_core.SEQUENCE_LENGTH
    start, count = ref
    return [table[(start + i) * width:(start + i + 1) * width].tolist() for i in range(count)]


def check_file(records_path, limit=20):
    """Errors in the window references of a records file and its token table.

    Every field's rows must lie inside the table and start with the class
    token of the field's kind, and every record's `windows` must be the sum
    of its fields' counts. The rows are not computed again: the stage that
    wrote them checked its module's versions against the chain.
    """
    try:
        table = read_table(table_path(records_path))
    except (OSError, StageError) as e:
        return [f"{records_path.name}: token table unreadable: {e}"]
    errors = []
    width = shrike_core.SEQUENCE_LENGTH
    n_rows = len(table) // width
    kinds = shrike_core.LOCATION_KINDS
    for rec in records.read_jsonl_gz(records_path):
        total = 0
        for i, f in enumerate(rec["fields"]):
            start, count = f["windows"]
            total += count
            where = f"{records_path.name}: record {rec['id']} field {i}"
            if count and not (start >= 0 and start + count <= n_rows):
                errors.append(f"{where}: rows {start}+{count} outside the table of {n_rows} rows")
                continue
            cls = shrike_core.LOCATION_CLASS_BASE + kinds.index(f["kind"])
            if any(table[(start + j) * width] != cls for j in range(count)):
                errors.append(f"{where}: rows do not start with the class token of {f['kind']}")
        if total != rec["windows"]:
            errors.append(f"{records_path.name}: record {rec['id']}: windows {rec['windows']} is not the sum of its fields, {total}")
        if len(errors) >= limit:
            break
    return errors
