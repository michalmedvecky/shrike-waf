"""Token windows of fields (spec 9.1 steps 2 and 4, contract C6), stored compactly.

Every token sequence comes from `shrike_core.tokens(kind, decoded,
prefilter_version)`: the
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
`count == 0` means the prefilter cleared the field (it is never scored),
and `start` is then 0.

**Bundle format 2** (field-aware input, dev-docs/ml/field-aware-input.md):
a run chooses its bundle format at `extract` (`--bundle-format`, default 1),
and every later stage reads it from the stage report before it, as the
prefilter version. Format 1 is unchanged: its rows, reports and files are
byte for byte what they were. In format 2 a row is 290 ids: the class
token, the 32-byte name slot, the separator and the value window, from
`shrike_core.tokens(kind, decoded, prefilter, name=..., format=2)`; the
slot itself is `shrike_core.name_slot(kind, name)`, the engine's
`NameSlot`. Rows are shared per distinct (kind, name slot, decoded value),
which is the engine's cache key in format 2. A bare payload-list record
(one field with an empty name) gets a name only in the token table, drawn
from the run's name pool (`names.py`), and only in tables given a pool:
train and validation, never test.
"""

import array
import gzip
import hashlib
import sys
import zlib

import shrike_core

from . import names, records
from .stage import StageError, sha256_file

SUFFIX = ".tokens.gz"
# Spec 9.1 default `max_windows`; the budget is the engine's config, so
# the reports only count the requests above it, for calibration to see.
DEFAULT_MAX_WINDOWS = 32
_COMPRESSLEVEL = 6
# The format is 16-bit token ids; fail loudly on a platform where 'H' is not.
if array.array("H").itemsize != 2:
    raise ImportError("array('H') is not 16 bits on this platform; the token table format needs it")


def prefilter_version(version=None):
    """The prefilter version a run uses: `version`, or shrike_core's newest (contract C6).

    `extract` chooses it (`--prefilter-version`); every later stage reads it
    from the stage report before it (`recorded_prefilter_version`), so one
    run never mixes two versions, and runs of version 1 and 2 can be built
    side by side from the same data and compared.
    """
    if version is None:
        return shrike_core.PREFILTER_VERSION
    if version not in shrike_core.PREFILTER_VERSIONS:
        raise StageError(f"prefilter version {version} is not supported; shrike_core supports "
                         f"{', '.join(map(str, shrike_core.PREFILTER_VERSIONS))}")
    return version


FORMATS = (1, 2)


def bundle_format(fmt=None):
    """The bundle format a run uses: `fmt`, or 1 (contract C6 "format"; 2 is the field-aware input).

    Format 2 needs a shrike_core module that has it (`BUNDLE_FORMATS`).
    """
    if fmt is None:
        return 1
    if fmt not in FORMATS:
        raise StageError(f"bundle format {fmt} is not one of {', '.join(map(str, FORMATS))}")
    if fmt != 1 and fmt not in getattr(shrike_core, "BUNDLE_FORMATS", (1,)):
        raise StageError(f"this shrike_core module has no bundle format {fmt}; build one that has it")
    return fmt


def recorded_bundle_format(doc):
    """The bundle format a stage report's `shrike_core` records (1 when it records none)."""
    recorded = doc["report"].get("shrike_core") or {}
    return bundle_format(recorded.get("bundle_format", 1))


def layout(fmt=1):
    """The token layout of a bundle format: sequence length, vocabulary, padding (and separator, name slot)."""
    s = shrike_core
    if bundle_format(fmt) == 1:
        return {"sequence_length": s.SEQUENCE_LENGTH, "vocabulary_size": s.VOCABULARY_SIZE,
                "padding_token": s.PADDING_TOKEN}
    return {"sequence_length": s.SEQUENCE_LENGTH_V2, "vocabulary_size": s.VOCABULARY_SIZE_V2,
            "padding_token": s.PADDING_TOKEN, "separator_token": s.SEPARATOR_TOKEN, "name_slot": s.NAME_SLOT}


def recorded_prefilter_version(doc):
    """The prefilter version a stage report's `shrike_core` records."""
    recorded = doc["report"].get("shrike_core") or {}
    return prefilter_version(recorded.get("prefilter_version"))


def versions(prefilter=None, fmt=1):
    """What the token rows depend on; recorded in each stage report as `shrike_core`.

    `prefilter` is the run's prefilter version (default: the newest), `fmt`
    its bundle format. Besides the versions and constants, the hash of the
    module file itself: a behaviour change that forgot to raise a version
    still shows up as another module. Format 1 gives exactly the keys it
    always gave; format 2 adds `bundle_format` and its token layout.
    """
    s = shrike_core
    out = {
        "normaliser_version": s.NORMALISER_VERSION,
        "prefilter_version": prefilter_version(prefilter),
        "window": {"bytes": s.WINDOW_BYTES, "stride": s.WINDOW_STRIDE, "max_per_field": s.MAX_WINDOWS_PER_FIELD,
                   "head": s.WINDOW_HEAD, "tail": s.WINDOW_TAIL},
        "tokens": {"sequence_length": s.SEQUENCE_LENGTH, "vocabulary_size": s.VOCABULARY_SIZE,
                   "location_class_base": s.LOCATION_CLASS_BASE, "location_class_count": s.LOCATION_CLASS_COUNT,
                   "padding_token": s.PADDING_TOKEN, "location_kinds": list(s.LOCATION_KINDS)},
        "module_sha256": sha256_file(s.__file__),
    }
    if bundle_format(fmt) != 1:
        out["bundle_format"] = fmt
        lay = layout(fmt)
        out["tokens"].update(sequence_length=lay["sequence_length"], vocabulary_size=lay["vocabulary_size"],
                             separator_token=lay["separator_token"], name_slot=lay["name_slot"])
    return out


def check_versions(doc, stage):
    """Refuses to continue a chain whose earlier stage ran with another shrike_core.

    A stage that normalises or windows again must produce what the stage
    before it produced; another normaliser or prefilter version, window or
    token layout, or module build would mix two inputs in one data set.
    """
    recorded = doc["report"].get("shrike_core")
    current = versions(recorded_prefilter_version(doc), recorded_bundle_format(doc))
    if recorded != current:
        what = _brief(recorded) + ", this module is " + _brief(current)
        if recorded and {k: v for k, v in recorded.items() if k != "module_sha256"} == \
                {k: v for k, v in current.items() if k != "module_sha256"}:
            what = "the same versions from another module build (module_sha256 differs)"
        raise StageError(f"the {stage} stage ran with shrike_core {what}; rerun from extract with one module")


def _brief(v):
    if not v:
        return "of unknown version"
    return (f"normaliser {v['normaliser_version']} prefilter {v['prefilter_version']}"
            f" format {v.get('bundle_format', 1)}")


def starts(length):
    """Where the windows the engine scores begin in a decoded value of this length, in the order of its rows (C6)."""
    s = shrike_core
    if length <= s.WINDOW_BYTES:
        return [0] if length else []
    total = 1 - (s.WINDOW_BYTES - length) // s.WINDOW_STRIDE  # 1 + ceil((length - window) / stride)
    used = range(total) if total <= s.MAX_WINDOWS_PER_FIELD else [*range(s.WINDOW_HEAD), *range(total - s.WINDOW_TAIL, total)]
    return [i * s.WINDOW_STRIDE for i in used]


# A window holds a long payload when it has at least this much of it.
PAYLOAD_PART = 128


def payload_windows(length, offset, size):
    """(holding, touching): positions of the scored windows that hold the payload at offset, and that hold only a
    smaller part of it. A window holds it with all its bytes, or with PAYLOAD_PART of them."""
    holding, touching = [], []
    for i, start in enumerate(starts(length)):
        part = min(start + shrike_core.WINDOW_BYTES, offset + size) - max(start, offset)
        if part >= min(size, PAYLOAD_PART):
            holding.append(i)
        elif part > 0:
            touching.append(i)
    return holding, touching


def table_path(records_path):
    name = records_path.name
    if not name.endswith(".jsonl.gz"):
        raise ValueError(f"{records_path}: not a records file")
    return records_path.with_name(name[: -len(".jsonl.gz")] + SUFFIX)


class TokenTable:
    """Writes the token table of one records file; use as a context manager.

    The index of distinct values costs about 120 bytes each (a 128-bit
    digest as an int key and one packed int, `start << 8 | count`), so a
    file with 7 million distinct (kind, value) pairs, cleared values
    included, needs about 0.9 GB while it is written.
    """

    def __init__(self, path, prefilter, fmt=1, pool=None, substitute=None):
        """`fmt`: the run's bundle format. `pool`: the run's name pool (names.read), for a format 2 table whose
        bare payload-list records get a drawn name (train and validation); None for every other table."""
        self.path = path
        self.prefilter = prefilter_version(prefilter)
        self.format = bundle_format(fmt)
        if pool is not None and self.format == 1:
            raise ValueError("a name pool is for format 2 tables only")
        self.pool = pool
        # Arm N1b: (benign name counts, p) to substitute the names of attack records (names.substituted); the
        # train table only.
        if substitute is not None and (self.format == 1 or pool is None):
            raise ValueError("name substitution is for a format 2 train table only")
        self.substitute = substitute
        self._raw = open(path, "wb")
        self._gz = gzip.GzipFile(fileobj=self._raw, mode="wb", mtime=0, filename="", compresslevel=_COMPRESSLEVEL)
        self._index = {}
        self.rows = 0
        self.stats = dict.fromkeys(("fields", "fields_cleared", "windows", "records_over_budget"), 0)
        self.stats["max_windows_per_record"] = 0
        if self.pool is not None:
            self.stats["named_bare_records"] = 0
        if self.substitute is not None:
            self.stats["substituted_names"] = 0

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

    def add(self, kind, decoded, name=b""):
        """[start, count]: the rows of the field's windows, written on first use.

        In format 2 `name` is the field's name for the slot; rows are shared per (kind, slot, value), the
        slot after truncation and lowercasing (`shrike_core.name_slot`). Format 1 ignores it."""
        if self.format == 1:
            ident = kind.encode() + b"\0" + decoded
        else:
            slot = shrike_core.name_slot(kind, name)
            ident = kind.encode() + b"\0" + len(slot).to_bytes(1, "little") + slot + decoded
        key = int.from_bytes(hashlib.blake2b(ident, digest_size=16).digest(), "little")
        ref = self._index.get(key)
        if ref is None:
            if self.format == 1:
                seqs = shrike_core.tokens(kind, decoded, self.prefilter)
            else:
                seqs = shrike_core.tokens(kind, decoded, self.prefilter, name=name, format=self.format)
            ref = (self.rows << 8 | len(seqs)) if seqs else 0
            if seqs:
                a = array.array("H")
                for s in seqs:
                    a.extend(s)
                if sys.byteorder == "big":
                    a.byteswap()
                self._gz.write(a.tobytes())
                self.rows += len(seqs)
            self._index[key] = ref
        return [ref >> 8, ref & 0xFF]

    def fields(self, fields, rec=None):
        """(field entries of a record, total windows); fields are (kind, name, decoded).

        `rec`: the record the fields belong to, for the name of a bare payload-list record in a table with a
        name pool (its `id`, `payload_fields` and `augment`). The entries always keep the field's own name."""
        entries, total = [], 0
        drawn = names.bare_name(rec, fields, self.pool) if self.pool is not None and rec is not None else None
        if drawn is not None:
            self.stats["named_bare_records"] += 1
        for i, (kind, name, decoded) in enumerate(fields):
            slot = drawn if drawn is not None else name
            if self.substitute is not None and rec is not None:
                new = names.substituted(rec, i, kind, *self.substitute)
                if new is not None:
                    slot = new
                    self.stats["substituted_names"] += 1
            start, count = self.add(kind, decoded, slot)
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


def read_table(path, width=None):
    """All token ids of a table, flat, as array('H'); row r is [r*width, (r+1)*width) (default 257, format 1).

    Holds the whole table in memory: for training batches. check_file
    streams instead.
    """
    width = width or shrike_core.SEQUENCE_LENGTH
    a = array.array("H")
    with gzip.open(path, "rb") as f:
        while chunk := f.read(width * 2 * 4096):
            if len(chunk) % 2:
                raise StageError(f"{path}: odd number of bytes")
            a.frombytes(chunk)
    if len(a) % width:
        raise StageError(f"{path}: {len(a)} token ids is not a whole number of {width}-token rows")
    if sys.byteorder == "big":
        a.byteswap()
    return a


def rows(table, ref, width=None):
    """The token sequences of a field, from read_table's array and its [start, count]."""
    width = width or shrike_core.SEQUENCE_LENGTH
    start, count = ref
    return [table[(start + i) * width:(start + i + 1) * width].tolist() for i in range(count)]


def first_tokens(path, width=None):
    """The first token id of every row of a table, streamed: 2 bytes per row in memory."""
    width = width or shrike_core.SEQUENCE_LENGTH
    row = width * 2
    first = array.array("H")
    with gzip.open(path, "rb") as f:
        while chunk := f.read(row * 4096):
            if len(chunk) % row:  # only the last read is short, and it must still be whole rows
                raise StageError(f"{path}: not a whole number of {width}-token rows")
            a = array.array("H")
            a.frombytes(chunk)
            if sys.byteorder == "big":
                a.byteswap()
            first.extend(a[::width])
    return first


def check_file(records_path, limit=20, width=None):
    """Errors in the window references of a records file and its token table.

    Every field's rows must lie inside the table and start with the class
    token of the field's kind, a cleared field must be `[0, 0]`, and every
    record's `windows` must be the sum of its fields' counts. Malformed
    records and tables give error lines, not exceptions. The rows are not
    computed again: the stage that wrote them checked its module's
    versions against the chain.
    """
    name = records_path.name
    try:
        first = first_tokens(table_path(records_path), width)
    except (OSError, EOFError, zlib.error, StageError) as e:
        return [f"{name}: token table unreadable: {e}"]
    errors = []

    def err(msg):
        errors.append(msg)
        return len(errors) >= limit

    base = shrike_core.LOCATION_CLASS_BASE
    kinds = {k: i for i, k in enumerate(shrike_core.LOCATION_KINDS)}
    try:
        for rec in records.read_jsonl_gz(records_path):
            rid = rec.get("id") if isinstance(rec, dict) else None
            try:
                total = 0
                for i, f in enumerate(rec["fields"]):
                    where = f"{name}: record {rid} field {i}"
                    start, count = f["windows"]
                    if not (isinstance(start, int) and isinstance(count, int)) or start < 0 or count < 0:
                        if err(f"{where}: windows {f['windows']!r} is not two non-negative integers"):
                            return errors
                        continue
                    total += count
                    if count == 0:
                        if start != 0 and err(f"{where}: a cleared field must be [0, 0], not [{start}, 0]"):
                            return errors
                        continue
                    if f["kind"] not in kinds:
                        if err(f"{where}: unknown kind {f['kind']!r}"):
                            return errors
                        continue
                    if start + count > len(first):
                        if err(f"{where}: rows {start}+{count} outside the table of {len(first)} rows"):
                            return errors
                        continue
                    cls = base + kinds[f["kind"]]
                    if any(first[start + j] != cls for j in range(count)):
                        if err(f"{where}: rows do not start with the class token of {f['kind']}"):
                            return errors
                if total != rec["windows"]:
                    if err(f"{name}: record {rid}: windows {rec['windows']} is not the sum of its fields, {total}"):
                        return errors
            except (KeyError, TypeError, ValueError) as e:
                if err(f"{name}: record {rid}: malformed ({type(e).__name__}: {e})"):
                    return errors
    except (OSError, EOFError, zlib.error, records.RecordError) as e:
        errors.append(f"{name}: unreadable: {e}")
    return errors
