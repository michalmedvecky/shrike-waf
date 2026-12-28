"""The load checks of a model bundle (.swm), as the engine runs them (contract C6).

A port of the ML engine's loader (crates/engine-ml/src/bundle/): checks 2 to
16 of dev-docs/contracts/model-bundle.md, "What the engine checks on build",
in order, stopping at the first failure with the same stable error code.
The `bundle` stage runs them on what it writes, and
tests-pipeline/test_bundlecheck.py runs them on every fixture of
testdata/model-bundle/, where the Rust loader runs the same cases, so the
two cannot drift apart (C6 CI check b).

Bundle format 2 (dev-docs/ml/field-aware-input.md) is checked as the
design note gives it, and only when the shrike_core module supports it
(`BUNDLE_FORMATS`): the token layout of the bundle's format (check 10),
the input width (14b), `name_base64` in every vector (15) and each vector's
name in the golden check (16). Format 1 is checked exactly as before.

Checks 2 to 15 need the standard library only. Check 14b (the ONNX Runtime
session and its inputs and outputs) and check 16 (the golden vectors) need
onnxruntime, numpy and the shrike_core module; check_bundle runs them when
`golden` is true.
"""

import base64
import json
import math
import re

MAX_BUNDLE_BYTES = 64 << 20
NAMES = ("manifest.json", "model.onnx", "vectors.jsonl", "MODEL_CARD.md")
MAX_FILE_BYTES = (1 << 20, 32 << 20, 16 << 20, 256 << 10)
GOLDEN_TOLERANCE = 0.02
GOLDEN_BATCH = 32
MAX_MESSAGE_BYTES = 512

CLASSES = ("benign", "sqli", "xss", "cmdi", "traversal", "ssti", "xxe", "other_attack")
SUPPORTED_FORMATS = (1,)  # without shrike_core; engine_formats() asks the module
# The C6 window and token layout (format 1). check_manifest compares the
# manifest with shrike_core's constants when the module is importable, and
# with these otherwise.
WINDOW = {"bytes": 256, "stride": 192, "max_per_field": 8, "head": 4, "tail": 4}
TOKENS = {"vocabulary": 273, "sequence": 257, "location_class_base": 256,
          "location_class_count": 16, "padding": 272}
# Format 2: the keys added to `tokens`, and their values.
TOKENS_2 = {"vocabulary": 274, "sequence": 290, "location_class_base": 256, "location_class_count": 16,
            "padding": 272, "separator": 273, "name_slot": 32}
MAX_NAME_BYTES = 1024
C6_KINDS = ("path", "query", "query_name", "header", "cookie", "form", "form_name", "json",
            "json_name", "multipart", "body_raw", "cookie_name", "multipart_name", "multipart_filename")

MIN_IR_VERSION = 8
OPSETS = range(17, 22)
ORT_CONFIG_KEY = b"ort_config"

MAX_RECORDS = 10_000
MIN_WITH_WINDOWS = 200
MAX_VALUE_BYTES = 65_536
MAX_WINDOWS = 8
MAX_LINE_BYTES = 128 << 10


class BundleError(Exception):
    """A failed load check: its stable code (such as bundle.tar) and one sentence of detail."""

    def __init__(self, code, detail):
        super().__init__(code, detail)
        self.code = code
        self.detail = detail

    def __str__(self):
        return f"{self.code}: {self.detail}".encode()[:MAX_MESSAGE_BYTES].decode("utf-8", "ignore")


def _core():
    """The shrike_core module, or None."""
    try:
        import shrike_core
    except ImportError:
        return None
    return shrike_core


def engine_formats():
    """The bundle formats the engine's code supports: shrike_core's BUNDLE_FORMATS, else format 1."""
    core = _core()
    return tuple(getattr(core, "BUNDLE_FORMATS", SUPPORTED_FORMATS)) if core is not None else SUPPORTED_FORMATS


def tokens_for(fmt, tokens):
    """The token layout a bundle of format `fmt` must hold; `tokens` the format 1 layout of engine_constants."""
    if fmt == 1:
        return tokens
    core = _core()
    if core is None:
        return TOKENS_2
    return dict(tokens, vocabulary=core.VOCABULARY_SIZE_V2, sequence=core.SEQUENCE_LENGTH_V2,
                separator=core.SEPARATOR_TOKEN, name_slot=core.NAME_SLOT)


def engine_constants():
    """(normaliser version, prefilter versions, window, tokens, kinds) of the engine's code.

    From shrike_core, which is the engine's own code; without it the
    versions are unknown (None) and the layout is C6 format 1. The engine
    loads a bundle of any of its prefilter versions and applies the bundle's
    one, so the prefilter entry is the tuple of supported versions.
    """
    core = _core()
    if core is None:
        return None, None, WINDOW, TOKENS, C6_KINDS
    window = {"bytes": core.WINDOW_BYTES, "stride": core.WINDOW_STRIDE,
              "max_per_field": core.MAX_WINDOWS_PER_FIELD, "head": core.WINDOW_HEAD, "tail": core.WINDOW_TAIL}
    tokens = {"vocabulary": core.VOCABULARY_SIZE, "sequence": core.SEQUENCE_LENGTH,
              "location_class_base": core.LOCATION_CLASS_BASE,
              "location_class_count": core.LOCATION_CLASS_COUNT, "padding": core.PADDING_TOKEN}
    return core.NORMALISER_VERSION, tuple(core.PREFILTER_VERSIONS), window, tokens, tuple(core.LOCATION_KINDS)


# --- Check 3: the tar archive -------------------------------------------------

def _octal(field):
    """An octal ASCII field: leading spaces, octal digits, then NUL or space only."""
    i = 0
    while i < len(field) and field[i] == 0x20:
        i += 1
    start = i
    while i < len(field) and 0x30 <= field[i] <= 0x37:
        i += 1
    if i == start or any(b not in (0, 0x20) for b in field[i:]):
        return None
    n = int(field[start:i], 8)
    return n if n < 1 << 64 else None


def read_tar(data):
    """name -> bytes of the four entries; checks tar rules 1 to 4 (check 3)."""
    def err(detail):
        return BundleError("bundle.tar", detail)

    if len(data) % 512:
        raise err(f"the archive is {len(data)} bytes, not a multiple of 512")
    files = {}
    pos = 0
    for i, expected in enumerate(NAMES):
        n = i + 1
        h = data[pos:pos + 512]
        if len(h) < 512 or not any(h):
            raise err(f"the archive ends after {i} entries, expected 4")
        total = sum(h[:148]) + 8 * 32 + sum(h[156:])
        if _octal(h[148:156]) != total:
            raise err(f"entry {n} has an invalid header checksum")
        if h[257:263] != b"ustar\0" or h[263:265] != b"00":
            raise err(f'entry {n} is not a POSIX ustar header (magic "ustar\\0", version "00")')
        if h[156] != 0x30:
            raise err(f"entry {n} has type {chr(h[156])!r}, only regular files (type 0) are allowed")
        field = h[0:100]
        end = field.find(0)
        name, rest = (field, b"") if end < 0 else (field[:end], field[end:])
        if name != expected.encode() or any(rest):
            raise err(f"entry {n} is {name.decode('utf-8', 'replace')!r}, expected {expected!r}")
        if any(h[345:500]):
            raise err(f"entry {n} ({expected}) has a non-empty ustar prefix field")
        size = _octal(h[124:136])
        if size is None:
            raise err(f"entry {n} ({expected}) has a size field that is not octal ASCII")
        start = pos + 512
        stop = start + size
        if stop > len(data):
            raise err(f"entry {n} ({expected}) is {size} bytes, more than the archive holds")
        padded = -(-stop // 512) * 512
        if any(data[stop:padded]):
            raise err(f"entry {n} ({expected}) is followed by non-zero padding")
        files[expected] = data[start:stop]
        pos = padded
    tail = data[pos:]
    if len(tail) < 1024:
        raise err("the archive does not end with two zero blocks after the fourth entry")
    if any(tail):
        raise err("the archive holds more than four entries or non-zero bytes after its end")
    return files


# --- Strict JSON ----------------------------------------------------------------

def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k[:64]!r}")
        out[k] = v
    return out


def _finite(text):
    x = float(text)
    if not math.isfinite(x):
        raise ValueError("number is not finite")
    return x


def _constant(name):
    raise ValueError(f"{name} is not JSON")


def parse_json(text):
    """One JSON text (RFC 8259) without duplicate keys at any level, NaN or infinities."""
    v = json.loads(text, object_pairs_hook=_no_duplicates, parse_float=_finite, parse_constant=_constant)
    # A lone surrogate escape is not a Unicode scalar value.
    json.dumps(v, ensure_ascii=False).encode("utf-8")
    return v


# --- Checks 5 to 12: the manifest ------------------------------------------------

TOP = ("format", "name", "version", "line", "normaliser_version", "prefilter_version", "window", "tokens",
       "classes", "thresholds", "evaluation", "training_data_manifest_sha256", "source_commit", "parameters",
       "licence")
EVALUATION = ("benign_requests", "attack_requests", "false_positive_rate", "detection_rate",
              "detection_rate_per_class", "evasion_detection_rate", "evasion_requests",
              "prefilter_cleared_attack_fields", "quantisation_detection_loss", "previous", "gates_passed")


class _Shape(Exception):
    pass


def _at(path, message):
    return _Shape(f"the manifest {message}" if not path else f"{path}: {message}")


def _is_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _object(v, path):
    if not isinstance(v, dict):
        raise _at(path, "must be an object")
    return v


def _keys(m, path, required, closed):
    for k in required:
        if k not in m:
            raise _Shape(f"{path or '/'}: required key {k!r} is missing")
    if closed:
        for k in m:
            if k not in required:
                raise _at(f"{path}/{k[:64]}", "unknown key")


def _integer(v, path, minimum=None):
    """A JSON Schema integer: a number without a fractional part."""
    if isinstance(v, int) and not isinstance(v, bool):
        n = v
    elif isinstance(v, float) and v == int(v) and abs(v) < 1e30:
        n = int(v)
    else:
        raise _at(path, "must be an integer")
    if minimum is not None and n < minimum:
        raise _at(path, f"{n} is less than {minimum}")
    return n


def _number(v, path, lo, hi):
    if not _is_number(v):
        raise _at(path, "must be a number")
    if v < lo:
        raise _at(path, f"{v} is less than {lo}")
    if v > hi:
        raise _at(path, f"{v} is greater than {hi}")
    return float(v)


def _string(v, path):
    if not isinstance(v, str):
        raise _at(path, "must be a string")
    return v


_LABEL = re.compile(r"[a-z0-9-]{1,63}")
_KIND = re.compile(r"[a-z][a-z0-9_]{0,63}")


def _is_label(s):
    return _LABEL.fullmatch(s) is not None and not s.startswith("-") and not s.endswith("-")


def _is_semver(s):
    parts = s.split(".")
    return len(parts) == 3 and all(
        p and len(p) <= 9 and p.isascii() and p.isdigit() and (len(p) == 1 or p[0] != "0") for p in parts)


def _is_hex(s, n):
    return len(s) == n and all(c in "0123456789abcdef" for c in s)


def _pair(v, path):
    m = _object(v, path)
    _keys(m, path, ("detect", "block"), True)
    return {"detect": _number(m["detect"], f"{path}/detect", 0.0, 1.0),
            "block": _number(m["block"], f"{path}/block", 0.0, 1.0)}


def _semver_at(v, path):
    if not _is_semver(_string(v, path)):
        raise _at(path, "must be MAJOR.MINOR.PATCH without leading zeros")


def _evaluation(v):
    p = "/evaluation"
    e = _object(v, p)
    _keys(e, p, EVALUATION, False)
    for k in ("benign_requests", "attack_requests", "evasion_requests"):
        _integer(e[k], f"{p}/{k}", 0)
    for k in ("false_positive_rate", "detection_rate", "evasion_detection_rate", "prefilter_cleared_attack_fields"):
        _number(e[k], f"{p}/{k}", 0.0, 1.0)
    _number(e["quantisation_detection_loss"], f"{p}/quantisation_detection_loss", -1.0, 1.0)
    per = _object(e["detection_rate_per_class"], f"{p}/detection_rate_per_class")
    for cls, entry in per.items():
        path = f"{p}/detection_rate_per_class/{cls[:64]}"
        if cls not in CLASSES[1:]:
            raise _at(path, "is not an attack class")
        m = _object(entry, path)
        _keys(m, path, ("samples", "rate"), True)
        _integer(m["samples"], f"{path}/samples", 0)
        _number(m["rate"], f"{path}/rate", 0.0, 1.0)
    prev = e["previous"]
    if prev is not None:
        path = f"{p}/previous"
        if not isinstance(prev, dict):
            raise _at(path, "must be null or an object")
        _keys(prev, path, ("version", "detection_rate_delta"), True)
        _semver_at(prev["version"], f"{path}/version")
        _number(prev["detection_rate_delta"], f"{path}/detection_rate_delta", -1.0, 1.0)
    if not isinstance(e["gates_passed"], bool):
        raise _at(f"{p}/gates_passed", "must be a boolean")


def _shape(m):
    """Check 5: the schema without its const values; returns the thresholds."""
    _object(m, "")
    _keys(m, "", TOP, True)
    _integer(m["format"], "/format")
    if not _is_label(_string(m["name"], "/name")):
        raise _at("/name", "must be an RFC 1123 label")
    _semver_at(m["version"], "/version")
    if _string(m["line"], "/line") not in ("public", "private"):
        raise _at("/line", "must be public or private")
    _integer(m["normaliser_version"], "/normaliser_version", 1)
    _integer(m["prefilter_version"], "/prefilter_version", 1)
    _keys(_object(m["window"], "/window"), "/window", tuple(WINDOW), True)
    t = _object(m["tokens"], "/tokens")
    # Format 2 adds two token keys. An engine without format 2 leaves the format to check 6 (bundle.format),
    # as the format 1 schema leaves it today, so it does not judge those keys.
    two = _equals(m["format"], 2)
    supported = two and 2 in engine_formats()
    extra = ("separator", "name_slot") if supported else ()
    _keys(t, "/tokens", tuple(TOKENS) + extra + ("location_classes",), not two or supported)
    for name, cls in _object(t["location_classes"], "/tokens/location_classes").items():
        path = f"/tokens/location_classes/{name[:64]}"
        if not name.isascii() or _KIND.fullmatch(name) is None:
            raise _at(path, "is not a valid location kind name")
        n = _integer(cls, path)
        if not 0 <= n <= 15:
            raise _at(path, f"{n} is not a class from 0 to 15")
    th = _object(m["thresholds"], "/thresholds")
    _keys(th, "/thresholds", ("low", "medium", "high"), True)
    thresholds = {s: _pair(th[s], f"/thresholds/{s}") for s in ("low", "medium", "high")}
    _evaluation(m["evaluation"])
    if not _is_hex(_string(m["training_data_manifest_sha256"], "/training_data_manifest_sha256"), 64):
        raise _at("/training_data_manifest_sha256", "must be 64 lowercase hex digits")
    if not _is_hex(_string(m["source_commit"], "/source_commit"), 40):
        raise _at("/source_commit", "must be 40 lowercase hex digits")
    _integer(m["parameters"], "/parameters", 1)
    if not 1 <= len(_string(m["licence"], "/licence")) <= 256:
        raise _at("/licence", "must be 1 to 256 characters")
    return thresholds


def _equals(v, want):
    return _is_number(v) and v == want


def check_order(t):
    """Check 12 (C6 B10): detect <= block, and no threshold rises from low to medium to high."""
    for name in ("low", "medium", "high"):
        p = t[name]
        if p["detect"] > p["block"]:
            raise BundleError("bundle.thresholds",
                              f"thresholds.{name}.detect {p['detect']} is greater than its block {p['block']}")
    for a, b in (("low", "medium"), ("medium", "high")):
        for k in ("detect", "block"):
            if t[b][k] > t[a][k]:
                raise BundleError("bundle.thresholds",
                                  f"thresholds.{b}.{k} {t[b][k]} is greater than thresholds.{a}.{k} {t[a][k]}")


def check_manifest(data):
    """Checks 5 to 12 of manifest.json bytes; returns the parsed manifest."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise BundleError("bundle.manifest", "manifest.json is not valid UTF-8") from None
    if text.startswith("﻿"):
        raise BundleError("bundle.manifest", "manifest.json starts with a byte order mark")
    try:
        m = parse_json(text)
    except (ValueError, UnicodeEncodeError) as e:
        raise BundleError("bundle.manifest", f"manifest.json: {e}") from None
    try:
        thresholds = _shape(m)
    except _Shape as e:
        raise BundleError("bundle.manifest", str(e)) from None
    normaliser, prefilter, window, tokens, kinds = engine_constants()
    formats = engine_formats()
    if not any(_equals(m["format"], f) for f in formats):
        raise BundleError("bundle.format",
                          f"bundle format {m['format']} is not supported, this engine supports "
                          f"format{'s' if len(formats) > 1 else ''} {', '.join(map(str, formats))}")
    tokens = tokens_for(int(m["format"]), tokens)
    if normaliser is not None and not _equals(m["normaliser_version"], normaliser):
        raise BundleError("bundle.normaliser_version",
                          f"bundle was trained with normaliser version {m['normaliser_version']}, "
                          f"this engine has {normaliser}")
    if prefilter is not None and not any(_equals(m["prefilter_version"], v) for v in prefilter):
        raise BundleError("bundle.prefilter_version",
                          f"bundle was trained with prefilter version {m['prefilter_version']}, "
                          f"this engine supports versions {list(prefilter)}")
    for key, want in window.items():
        if not _equals(m["window"][key], want):
            raise BundleError("bundle.window", f"window.{key} is {m['window'][key]}, this engine supports {want}")
    t = m["tokens"]
    for key, want in tokens.items():
        if not _equals(t[key], want):
            raise BundleError("bundle.tokens", f"tokens.{key} is {t[key]}, the token layout needs {want}")
    lc = t["location_classes"]
    for kind_id, kind in enumerate(kinds):
        if kind not in lc:
            raise BundleError("bundle.tokens", f"tokens.location_classes lacks location kind {kind}")
        if not _equals(lc[kind], kind_id):
            raise BundleError("bundle.tokens", f"tokens.location_classes maps {kind} to {lc[kind]}, its id is {kind_id}")
    for name in lc:
        if name not in kinds:
            raise BundleError("bundle.tokens",
                              f"tokens.location_classes names location kind {name!r}, which this engine does not know")
    if not (isinstance(m["classes"], list) and m["classes"] == list(CLASSES)):
        raise BundleError("bundle.classes", f"classes must be exactly {list(CLASSES)}")
    check_order(thresholds)
    return m


# --- Check 14a: the ONNX protobuf ---------------------------------------------------

class _Proto:
    """The fields of one protobuf message: (field number, wire type, value)."""

    BAD = "model.onnx is not a valid ONNX protobuf"

    def __init__(self, buf):
        self.buf = buf

    @staticmethod
    def _varint(buf, pos):
        n = 0
        for i in range(10):
            if pos >= len(buf):
                return None, pos
            b = buf[pos]
            pos += 1
            if i == 9 and b > 1:
                return None, pos
            n |= (b & 0x7F) << (7 * i)
            if not b & 0x80:
                return n, pos
        return None, pos

    def __iter__(self):
        buf, pos = self.buf, 0
        while pos < len(buf):
            key, pos = self._varint(buf, pos)
            if key is None or key >> 3 == 0:
                raise BundleError("bundle.model", self.BAD)
            field, wire = key >> 3, key & 7
            if wire == 0:
                v, pos = self._varint(buf, pos)
                if v is None:
                    raise BundleError("bundle.model", self.BAD)
                yield field, 0, v
            elif wire in (1, 5):
                n = 8 if wire == 1 else 4
                if len(buf) - pos < n:
                    raise BundleError("bundle.model", self.BAD)
                pos += n
                yield field, wire, None
            elif wire == 2:
                n, pos = self._varint(buf, pos)
                if n is None or n > len(buf) - pos:
                    raise BundleError("bundle.model", self.BAD)
                yield field, 2, buf[pos:pos + n]
                pos += n
            else:
                raise BundleError("bundle.model", self.BAD)


class _Seen:
    """Singular fields of one message seen so far: a repeat is refused (a parser would merge it)."""

    def __init__(self, message):
        self.message = message
        self.fields = set()

    def once(self, field, name):
        if field in self.fields:
            raise BundleError("bundle.model", f"model.onnx repeats the singular field {self.message}.{name}")
        self.fields.add(field)


def _text(b):
    return b.decode("utf-8", "replace")[:64]


def _default_domain(d):
    return d in (b"", b"ai.onnx")


def check_model_proto(model):
    """Check 14a: model.onnx decoded as a ModelProto before ONNX Runtime sees it."""
    def err(detail):
        return BundleError("bundle.model", detail)

    if not model:
        raise err("model.onnx is empty")
    ir_version = graph = None
    opsets = []
    seen = _Seen("ModelProto")
    for field, wire, v in _Proto(model):
        if field == 1 and wire == 0:
            seen.once(1, "ir_version")
            ir_version = v
        elif field == 7 and wire == 2:
            seen.once(7, "graph")
            graph = v
        elif field == 8 and wire == 2:
            domain, version = b"", 0
            s = _Seen("OperatorSetIdProto")
            for f, w, x in _Proto(v):
                if f == 1 and w == 2:
                    s.once(1, "domain")
                    domain = x
                elif f == 2 and w == 0:
                    s.once(2, "version")
                    version = x
            opsets.append((domain, version))
        elif field == 14 and wire == 2:
            s = _Seen("StringStringEntryProto")
            for f, w, x in _Proto(v):
                if f == 1 and w == 2:
                    s.once(1, "key")
                    if x == ORT_CONFIG_KEY:
                        raise err("model.onnx carries ONNX Runtime session options (metadata_props key ort_config)")
        elif field == 20:
            raise err("model.onnx holds training information")
        elif field == 25:
            raise err("model.onnx defines functions, which are not allowed")
        elif field in (1, 7, 8):
            raise err(_Proto.BAD)
    if ir_version is None:
        raise err("model.onnx has no IR version")
    if ir_version < MIN_IR_VERSION:
        raise err(f"IR version {ir_version} is too old, at least {MIN_IR_VERSION} is needed")
    if not opsets:
        raise err("model.onnx has no opset_import")
    for d, _v in opsets:
        if not _default_domain(d):
            raise err(f"opset_import names domain {_text(d)!r}")
    if len(opsets) > 1:
        raise err(f"opset_import has {len(opsets)} entries, exactly one (the default domain) is allowed")
    if opsets[0][1] not in OPSETS:
        raise err(f"opset version {opsets[0][1]} of the default domain is not from 17 to 21")
    if graph is None:
        raise err("model.onnx has no graph")
    for field, wire, v in _Proto(graph):
        if field == 1 and wire == 2:
            _check_node(v)
        elif field == 5 and wire == 2:
            _check_tensor(v, "an initializer")
        elif field == 15 and wire == 2:
            _check_sparse(v, "a sparse initializer")
        elif field in (1, 5, 15):
            raise err(_Proto.BAD)


def _check_node(node):
    op, domain, attributes = b"", b"", []
    seen = _Seen("NodeProto")
    for field, wire, v in _Proto(node):
        if field == 4 and wire == 2:
            seen.once(4, "op_type")
            op = v
        elif field == 5 and wire == 2:
            attributes.append(v)
        elif field == 7 and wire == 2:
            seen.once(7, "domain")
            domain = v
    if not _default_domain(domain):
        raise BundleError("bundle.model",
                          f"node {_text(op)!r} is in domain {_text(domain)!r}, only the default domain is allowed")
    if op in (b"If", b"Loop", b"Scan"):
        raise BundleError("bundle.model", f"node {_text(op)!r} is control flow, which is not allowed")
    for a in attributes:
        seen = _Seen("AttributeProto")
        for field, wire, v in _Proto(a):
            if field == 5 and wire == 2:
                seen.once(5, "t")
                _check_tensor(v, "an attribute tensor")
            elif field == 10 and wire == 2:
                _check_tensor(v, "an attribute tensor")
            elif field == 22 and wire == 2:
                seen.once(22, "sparse_tensor")
                _check_sparse(v, "an attribute sparse tensor")
            elif field == 23 and wire == 2:
                _check_sparse(v, "an attribute sparse tensor")
            elif field in (6, 11):
                raise BundleError("bundle.model",
                                  f"node {_text(op)!r} has a subgraph attribute, which is not allowed")


def _check_tensor(t, what):
    seen = _Seen("TensorProto")
    for field, wire, v in _Proto(t):
        if field == 13:
            raise BundleError("bundle.model", f"{what} names external data")
        if field == 14 and wire == 0:
            seen.once(14, "data_location")
            if v != 0:
                raise BundleError("bundle.model", f"{what} has data_location EXTERNAL")


def _check_sparse(t, what):
    seen = _Seen("SparseTensorProto")
    for field, wire, v in _Proto(t):
        if field == 1 and wire == 2:
            seen.once(1, "values")
            _check_tensor(v, what)
        elif field == 2 and wire == 2:
            seen.once(2, "indices")
            _check_tensor(v, what)


# --- Check 14b: the ONNX Runtime session ------------------------------------------------

def _runtime():
    missing = []
    try:
        import numpy as np
        import onnxruntime as ort
    except ImportError as e:
        missing.append(f"onnxruntime and numpy ({e})")
        np = ort = None
    core = _core()
    if core is None:
        missing.append("the shrike_core module")
    if missing:
        raise RuntimeError("the ONNX Runtime checks need " + " and ".join(missing))
    return np, ort, core


# The config entries the engine sets on every session (engine-ml `session::SESSION_CONFIG`, C6 "The model";
# a test checks that the two lists agree). Accuracy level 1 keeps `MatMulNBits`, which ONNX Runtime fuses from
# a weight `DequantizeLinear` and its `MatMul`, on float activations: at its default (4) it quantises them to
# int8 with code that differs by CPU class (issues #137, #210).
SESSION_CONFIG = (
    ("session.load_model_format", "ONNX"),
    ("session.qdq_matmulnbits_accuracy_level", "1"),
)


def session_options(config=SESSION_CONFIG):
    """The engine's ONNX Runtime session options: CPU, one thread, sequential, all graph optimisations, `config`."""
    _np, ort, _core_ = _runtime()
    opts = ort.SessionOptions()
    opts.intra_op_num_threads = 1
    opts.inter_op_num_threads = 1
    opts.execution_mode = ort.ExecutionMode.ORT_SEQUENTIAL
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    for key, value in config:
        opts.add_session_config_entry(key, value)
    opts.log_severity_level = 3
    return opts


def session(model, config=SESSION_CONFIG):
    """An ONNX Runtime session as the engine builds one (`session_options`). Only tests pass another `config`."""
    _np, ort, _core_ = _runtime()
    try:
        return ort.InferenceSession(model, session_options(config), providers=["CPUExecutionProvider"])
    except Exception as e:  # ONNX Runtime raises several exception types
        raise BundleError("bundle.model", f"ONNX Runtime refused the model: {str(e)[:200]}") from None


def _io_ok(arg, elem, cols):
    s = arg.shape
    return (arg.type == f"tensor({elem})" and len(s) == 2 and not isinstance(s[0], int) and s[1] == cols)


def check_session_io(model, fmt=1):
    """Check 14b: a session builds, with one input tokens int64 [?, 257] ([?, 290] in format 2) and one output
    probabilities float32 [?, 8]."""
    sequence = TOKENS_2["sequence"] if fmt == 2 else TOKENS["sequence"]
    s = session(model)
    inputs, outputs = s.get_inputs(), s.get_outputs()
    if len(inputs) != 1:
        raise BundleError("bundle.model", f"the model has {len(inputs)} inputs, exactly one (tokens) is required")
    if len(outputs) != 1:
        raise BundleError("bundle.model",
                          f"the model has {len(outputs)} outputs, exactly one (probabilities) is required")
    i, o = inputs[0], outputs[0]
    if i.name != "tokens" or not _io_ok(i, "int64", sequence):
        raise BundleError("bundle.model",
                          f"the input is {i.name[:64]!r}: {i.type} {i.shape}, expected tokens int64 [?, {sequence}] (bundle format {fmt})")
    if o.name != "probabilities" or not _io_ok(o, "float", 8):
        raise BundleError("bundle.model",
                          f"the output is {o.name[:64]!r}: {o.type} {o.shape}, expected probabilities float32 [?, 8]")
    return s


# --- Check 15: the golden vectors file ---------------------------------------------------

_ID = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")


def decode_base64(s):
    """Canonical padded base64 (RFC 4648 section 4), as shrike_core decodes it; None otherwise."""
    if not isinstance(s, str) or len(s) % 4 or _B64.fullmatch(s) is None:
        return None
    try:
        data = base64.b64decode(s, validate=True)
    except ValueError:
        return None
    return data if base64.b64encode(data).decode() == s else None


def parse_vectors(data, kinds=None, fmt=1):
    """Check 15: every record of vectors.jsonl; a list of {id, kind, label, value, windows} (and name in
    format 2, where `name_base64` is required)."""
    kinds = kinds or engine_constants()[4]
    keys = ("id", "kind", "label", "value_base64", "windows") + (("name_base64",) if fmt != 1 else ())

    def err(detail):
        return BundleError("bundle.vectors", detail)

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise err("vectors.jsonl is not valid UTF-8") from None
    if not text:
        raise err("vectors.jsonl is empty")
    if not text.endswith("\n"):
        raise err("the last line of vectors.jsonl does not end in LF")
    out, ids = [], set()
    for n, line in enumerate(text[:-1].split("\n"), 1):
        if len(out) == MAX_RECORDS:
            raise err(f"vectors.jsonl holds more than {MAX_RECORDS} records")
        if not line:
            raise err(f"line {n} is empty")
        if line.endswith("\r"):
            raise err(f"line {n} ends in CR LF, lines end in LF")
        if len(line.encode()) > MAX_LINE_BYTES:
            raise err(f"line {n} is {len(line.encode())} bytes, at most {MAX_LINE_BYTES} are allowed")
        try:
            r = parse_json(line)
        except (ValueError, UnicodeEncodeError) as e:
            raise err(f"line {n}: {e}") from None
        if not isinstance(r, dict):
            raise err(f"line {n}: not a JSON object")
        for k in r:
            if k not in keys:
                raise err(f"line {n}: unknown key {k[:64]!r}")
        for k in keys:
            if k not in r:
                raise err(f"line {n}: required key {k!r} is missing")
        rid = r["id"]
        if not isinstance(rid, str) or not rid.isascii() or _ID.fullmatch(rid) is None:
            raise err(f"line {n}: id must be 1 to 64 bytes of A-Z a-z 0-9 _ . -")
        if rid in ids:
            raise err(f"vector {rid!r} appears twice")
        ids.add(rid)
        if r["kind"] not in kinds:
            raise err(f"vector {rid!r}: kind is not a location kind this engine knows")
        if r["label"] not in CLASSES:
            raise err(f"vector {rid!r}: label is not one of the classes")
        value = decode_base64(r["value_base64"])
        if value is None:
            raise err(f"vector {rid!r}: value_base64 is not canonical padded base64")
        if len(value) > MAX_VALUE_BYTES:
            raise err(f"vector {rid!r}: the value is {len(value)} bytes, at most {MAX_VALUE_BYTES} are allowed")
        windows = r["windows"]
        if not isinstance(windows, list):
            raise err(f"vector {rid!r}: windows must be an array")
        if len(windows) > MAX_WINDOWS:
            raise err(f"vector {rid!r}: {len(windows)} windows, a field has at most {MAX_WINDOWS}")
        for w, probs in enumerate(windows):
            if not isinstance(probs, list) or len(probs) != 8:
                raise err(f"vector {rid!r} window {w}: must be an array of 8 probabilities")
            if not all(_is_number(x) and 0.0 <= x <= 1.0 for x in probs):
                raise err(f"vector {rid!r} window {w}: probabilities must be numbers from 0 to 1")
        v = {"id": rid, "kind": r["kind"], "label": r["label"], "value": value,
             "windows": [[float(x) for x in p] for p in windows]}
        if fmt != 1:
            name = decode_base64(r["name_base64"])
            if name is None:
                raise err(f"vector {rid!r}: name_base64 is not canonical padded base64")
            if len(name) > MAX_NAME_BYTES:
                raise err(f"vector {rid!r}: the name is {len(name)} bytes, at most {MAX_NAME_BYTES} are allowed")
            v["name"] = name
        out.append(v)
    with_windows = sum(1 for v in out if v["windows"])
    if with_windows < MIN_WITH_WINDOWS:
        raise err(f"{with_windows} vectors have windows, at least {MIN_WITH_WINDOWS} are needed")
    return out


# --- Check 16: the golden check -------------------------------------------------------------

def golden(model, vectors, sessions=1, prefilter_version=None, fmt=1):
    """Check 16 on `sessions` sessions; returns the largest absolute difference seen.

    Every record's prefilter result (of the bundle's `prefilter_version`,
    by default shrike_core's newest) and window count, then every window of
    every record in batches of up to 32, records mixed, each probability
    finite and within 0.02 of the expected one.
    """
    np, _ort, core = _runtime()
    if prefilter_version is None:
        prefilter_version = core.PREFILTER_VERSION

    def err(detail):
        return BundleError("bundle.golden", detail)

    slots, toks = [], []
    for r, v in enumerate(vectors):
        if core.prefilter_clears(v["kind"], v["value"], prefilter_version):
            if v["windows"]:
                raise err(f"vector {v['id']!r}: the prefilter clears the value, but {len(v['windows'])} windows are expected")
            continue
        if fmt == 1:
            seqs = core.tokens(v["kind"], v["value"], prefilter_version)
        else:
            seqs = core.tokens(v["kind"], v["value"], prefilter_version, name=v["name"], format=fmt)
        if len(seqs) != len(v["windows"]):
            raise err(f"vector {v['id']!r}: the value has {len(seqs)} windows, {len(v['windows'])} are expected")
        for w, seq in enumerate(seqs):
            slots.append((r, w))
            toks.append(seq)
    worst = 0.0
    for _ in range(max(1, sessions)):
        s = session(model)
        failed, first = set(), None
        for b in range(0, len(slots), GOLDEN_BATCH):
            batch = np.array(toks[b:b + GOLDEN_BATCH], dtype=np.int64)
            try:
                probs = s.run(["probabilities"], {"tokens": batch})[0]
            except Exception as e:  # ONNX Runtime raises several exception types
                raise err(f"inference failed: {str(e)[:200]}") from None
            if probs.shape != (len(batch), 8):
                raise err(f"the output has shape {list(probs.shape)}, expected [{len(batch)}, 8]")
            for row, (r, w) in enumerate(slots[b:b + GOLDEN_BATCH]):
                v = vectors[r]
                for c in range(8):
                    got, want = float(probs[row][c]), v["windows"][w][c]
                    diff = abs(got - want) if math.isfinite(got) else math.inf
                    if diff > GOLDEN_TOLERANCE:
                        failed.add(r)
                        if first is None:
                            first = (f"vector {v['id']!r} window {w} class {CLASSES[c]!r}: expected {want}, "
                                     f"got {got:.6f} (tolerance {GOLDEN_TOLERANCE})")
                    else:
                        worst = max(worst, diff)
        if first is not None:
            records = sum(1 for v in vectors if v["windows"])
            raise err(f"{first}; {len(failed)} of {records} vectors failed")
    return worst


_golden_check = golden  # check_bundle's argument `golden` shadows the function


# --- All checks ------------------------------------------------------------------------------

def check_bundle(data, golden=True):
    """Checks 2 to 16 of a bundle's bytes (14b and 16 only with golden); returns the manifest."""
    if len(data) > MAX_BUNDLE_BYTES:
        raise BundleError("bundle.size", f"the bundle is {len(data)} bytes, at most {MAX_BUNDLE_BYTES} are allowed")
    files = read_tar(data)
    for name, limit in zip(NAMES, MAX_FILE_BYTES):
        if len(files[name]) > limit:
            raise BundleError("bundle.size", f"{name} is {len(files[name])} bytes, at most {limit} are allowed")
    manifest = check_manifest(files["manifest.json"])
    card = files["MODEL_CARD.md"]
    if not card:
        raise BundleError("bundle.model_card", "MODEL_CARD.md is empty")
    try:
        card.decode("utf-8")
    except UnicodeDecodeError:
        raise BundleError("bundle.model_card", "MODEL_CARD.md is not valid UTF-8") from None
    fmt = int(manifest["format"])
    check_model_proto(files["model.onnx"])
    if golden:
        check_session_io(files["model.onnx"], int(manifest["format"]))
    vectors = parse_vectors(files["vectors.jsonl"], fmt=fmt)
    if golden:
        _golden_check(files["model.onnx"], vectors, prefilter_version=int(manifest["prefilter_version"]), fmt=fmt)
    return manifest
