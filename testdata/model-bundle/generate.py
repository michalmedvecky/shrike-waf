#!/usr/bin/env python3
"""Writes the model bundle test fixtures in testdata/model-bundle/.

The fixtures pin contract C6 (dev-docs/contracts/model-bundle.md) for the ML
engine's bundle loader (crates/engine-ml) and, later, the Python checker of
the training pipeline's `bundle` stage (W11):

- model.onnx: a tiny ONNX model with the C6 inputs and outputs, built here
  byte by byte (no onnx package), with 8-bit weights in the QDQ form;
- valid/tiny.swm: a complete bundle with that model and the golden vectors
  of vectors.jsonl, written canonically as the `bundle` stage writes one,
  prefiltered with prefilter version 1;
- valid/prefilter-2.swm: the same bundle with prefilter version 2 and one
  more golden vector, a plain path that only version 2 clears;
- invalid/<case>.swm: one bundle per failing load check, each with the error
  code the engine must report, listed in cases.json.

vectors.jsonl is not written here: vectors.py computes it with ONNX Runtime
from model.onnx and the shrike_core bindings. This script only reads it, so
it runs with the standard library alone and gives identical bytes on every
machine; `scripts/check golden` regenerates everything into a temporary
directory and fails on any difference.

Usage: python3 testdata/model-bundle/generate.py [output directory]
"""

import base64
import io
import json
import pathlib
import shutil
import struct
import sys
import tarfile

HERE = pathlib.Path(__file__).resolve().parent

# Keep in step with crates/shrike-core (NORMALISER_VERSION, Prefilter::ALL).
# The fixture bundle stays on prefilter version 1, the version of the
# released bundles, so the engine is tested to keep loading it.
NORMALISER_VERSION = 2
PREFILTER_VERSION = 1
SUPPORTED_PREFILTER_VERSIONS = (1, 2)

KINDS = [
    "path", "query", "query_name", "header", "cookie", "form", "form_name",
    "json", "json_name", "multipart", "body_raw", "cookie_name",
    "multipart_name", "multipart_filename",
]
CLASSES = ["benign", "sqli", "xss", "cmdi", "traversal", "ssti", "xxe", "other_attack"]
VOCABULARY = 273
SEQUENCE = 257
PADDING = 272
EMBEDDING = 16
# Bundle format 2, the field-aware input (dev-docs/ml/field-aware-input.md):
# the name slot and the separator token.
VOCABULARY_2 = 274
SEQUENCE_2 = 290
SEPARATOR = 273
NAME_SLOT = 32

# --------------------------------------------------------------------------
# Protobuf wire format (just what an ONNX ModelProto needs).


def varint(n):
    if n < 0:
        n += 1 << 64
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def f_varint(field, n):
    return varint(field << 3) + varint(n)


def f_bytes(field, data):
    if isinstance(data, str):
        data = data.encode()
    return varint(field << 3 | 2) + varint(len(data)) + data


def f_float(field, x):
    return varint(field << 3 | 5) + struct.pack("<f", x)


# ONNX enums.
FLOAT, INT8, INT64 = 1, 3, 7
ATTR_FLOAT, ATTR_INT, ATTR_STRING, ATTR_TENSOR, ATTR_GRAPH, ATTR_INTS = 1, 2, 3, 4, 5, 7
ATTR_GRAPHS = 10


def tensor(name, data_type, dims, raw=None, external=None):
    out = b"".join(f_varint(1, d) for d in dims)
    out += f_varint(2, data_type) + f_bytes(8, name)
    if raw is not None:
        out += f_bytes(9, raw)
    if external is not None:
        for key, value in external:
            out += f_bytes(13, f_bytes(1, key) + f_bytes(2, value))
        out += f_varint(14, 1)  # data_location = EXTERNAL
    return out


def attr_int(name, i):
    return f_bytes(1, name) + f_varint(3, i) + f_varint(20, ATTR_INT)


def attr_ints(name, ints):
    return f_bytes(1, name) + b"".join(f_varint(8, i) for i in ints) + f_varint(20, ATTR_INTS)


def attr_graph(name, graph):
    return f_bytes(1, name) + f_bytes(6, graph) + f_varint(20, ATTR_GRAPH)


def node(op, inputs, outputs, attrs=(), domain=None, name=None):
    out = b"".join(f_bytes(1, i) for i in inputs)
    out += b"".join(f_bytes(2, o) for o in outputs)
    out += f_bytes(3, name or outputs[0]) + f_bytes(4, op)
    out += b"".join(f_bytes(5, a) for a in attrs)
    if domain is not None:
        out += f_bytes(7, domain)
    return out


def value_info(name, elem_type, dims):
    shape = b""
    for d in dims:
        dim = f_bytes(2, d) if isinstance(d, str) else f_varint(1, d)
        shape += f_bytes(1, dim)
    tensor_type = f_varint(1, elem_type) + f_bytes(2, shape)
    return f_bytes(1, name) + f_bytes(2, f_bytes(1, tensor_type))


def opset(domain, version):
    return f_bytes(1, domain) + f_varint(2, version)


# --------------------------------------------------------------------------
# The fixture model.
#
# tokens [batch, 257] int64
#   -> Gather from an int8 embedding (273 x 16, dequantised)
#   -> max and mean over the sequence, concatenated (32)
#   -> MatMul with int8 weights (32 x 8, dequantised), Add bias
#   -> Softmax: probabilities [batch, 8]
#
# The embedding gives each attack class one marker byte, so values that
# contain it score high for that class; the other dimensions are
# pseudo-random so that every byte, the class token and the padding count
# move the output a little. A row's output depends on that row only.

MARKERS = {1: b"'", 2: b"<", 3: b";|", 4: b"\\", 5: b"{", 6: b"!", 7: b"$"}


class Rng:
    """xorshift64*: deterministic on every platform."""

    def __init__(self, seed):
        self.s = seed

    def next(self):
        s = self.s
        s ^= s >> 12
        s ^= (s << 25) & 0xFFFFFFFFFFFFFFFF
        s ^= s >> 27
        self.s = s
        return (s * 0x2545F4914F6CDD1D) & 0xFFFFFFFFFFFFFFFF

    def int(self, lo, hi):
        """Uniform in lo..=hi."""
        return lo + self.next() % (hi - lo + 1)


def int8_bytes(values):
    return bytes(v & 0xFF for v in values)


def embedding(vocabulary=VOCABULARY):
    """The embedding rows. Format 2's extra row (the separator) comes last,
    so the first 273 rows are format 1's."""
    rng = Rng(0x5EED_0001)
    rows = []
    for t in range(vocabulary):
        row = [0] * EMBEDDING
        # Dimension 0: 1 for every byte, -1 for padding, 0.5 for class tokens.
        row[0] = -32 if t == PADDING else (16 if t >= 256 else 32)
        for c, marker in MARKERS.items():
            if t < 256 and bytes([t]) in [marker[i:i + 1] for i in range(len(marker))]:
                row[c] = 127
        # Class tokens get large values, so the max pooling sees them and a
        # wrong class token changes the output well beyond the tolerance.
        lim = 127 if 256 <= t < PADDING else 24
        for d in range(8, EMBEDDING):
            row[d] = rng.int(-lim, lim)
        rows.extend(row)
    return rows


def weights(classes=8):
    rng = Rng(0x5EED_0002)
    w = [[0] * 8 for _ in range(2 * EMBEDDING)]
    for c in range(1, 8):
        w[c][c] = 64  # max of class dimension c -> class c
    w[EMBEDDING][0] = 16  # mean of dimension 0 -> benign
    for k in list(range(8, EMBEDDING)) + list(range(EMBEDDING + 8, 2 * EMBEDDING)):
        for c in range(8):
            w[k][c] = rng.int(-6, 6)
    return [v for row in w for v in row[:classes]]


BIAS = [2.5, -2.0, -2.0, -2.0, -2.0, -2.0, -2.0, -2.0]


def build_model(
    ir_version=8,
    opsets=(("", 17),),
    input_name="tokens",
    input_type=INT64,
    input_dims=("batch", SEQUENCE),
    output_dims=("batch", 8),
    extra_inputs=(),
    extra_nodes=(),
    gather_input="emb",
    external_initializer=False,
    function=False,
    node_domain=None,
    classes=8,
    extra_graph=b"",
    vocabulary=VOCABULARY,
):
    """The fixture model's bytes; the arguments make the broken variants
    and the format-2 model (build_model_2)."""
    emb = embedding(vocabulary)
    w = weights(classes)
    inits = [
        tensor("emb_q", INT8, [vocabulary, EMBEDDING], int8_bytes(emb)),
        tensor("emb_scale", FLOAT, [], struct.pack("<f", 1 / 32)),
        tensor("emb_zp", INT8, [], b"\x00"),
        tensor("w_q", INT8, [2 * EMBEDDING, classes], int8_bytes(w)),
        tensor("w_scale", FLOAT, [], struct.pack("<f", 1 / 32)),
        tensor("w_zp", INT8, [], b"\x00"),
        tensor("bias", FLOAT, [classes], struct.pack(f"<{classes}f", *BIAS[:classes])),
    ]
    if external_initializer:
        inits.append(tensor("unused", FLOAT, [1], external=[("location", "weights.bin")]))
    nodes = [
        node("DequantizeLinear", ["emb_q", "emb_scale", "emb_zp"], ["emb"], domain=node_domain),
        node("Gather", [gather_input, input_name], ["x"], [attr_int("axis", 0)]),
        node("ReduceMax", ["x"], ["mx"], [attr_ints("axes", [1]), attr_int("keepdims", 0)]),
        node("ReduceMean", ["x"], ["mn"], [attr_ints("axes", [1]), attr_int("keepdims", 0)]),
        node("Concat", ["mx", "mn"], ["h"], [attr_int("axis", 1)]),
        node("DequantizeLinear", ["w_q", "w_scale", "w_zp"], ["w"]),
        node("MatMul", ["h", "w"], ["l0"]),
        node("Add", ["l0", "bias"], ["logits"]),
        node("Softmax", ["logits"], ["probabilities"], [attr_int("axis", -1)]),
    ]
    nodes.extend(extra_nodes)
    graph = b"".join(f_bytes(1, n) for n in nodes)
    graph += f_bytes(2, "fixture")
    graph += b"".join(f_bytes(5, t) for t in inits)
    graph += f_bytes(11, value_info(input_name, input_type, input_dims))
    for name, elem_type, dims in extra_inputs:
        graph += f_bytes(11, value_info(name, elem_type, dims))
    graph += f_bytes(12, value_info("probabilities", FLOAT, output_dims))
    graph += extra_graph
    model = f_varint(1, ir_version)
    model += f_bytes(2, "shrike-fixture") + f_bytes(3, "1")
    model += f_bytes(7, graph)
    model += b"".join(f_bytes(8, opset(d, v)) for d, v in opsets)
    if function:
        fn = f_bytes(1, "Identity2") + f_bytes(4, "a") + f_bytes(5, "b")
        fn += f_bytes(7, node("Identity", ["a"], ["b"]))
        fn += f_bytes(9, opset("", 17)) + f_bytes(10, "local")
        model += f_bytes(25, fn)
    return model


def build_model_2(**kwargs):
    """The format-2 fixture model: tokens [batch, 290], 274 embedding rows."""
    kwargs.setdefault("input_dims", ("batch", SEQUENCE_2))
    return build_model(vocabulary=VOCABULARY_2, **kwargs)


# --------------------------------------------------------------------------
# Manifest, model card.


def manifest_obj():
    return {
        "format": 1,
        "name": "fixture",
        "version": "0.1.0",
        "line": "public",
        "normaliser_version": NORMALISER_VERSION,
        "prefilter_version": PREFILTER_VERSION,
        "window": {"bytes": 256, "stride": 192, "max_per_field": 8, "head": 4, "tail": 4},
        "tokens": {
            "vocabulary": VOCABULARY,
            "sequence": SEQUENCE,
            "location_class_base": 256,
            "location_class_count": 16,
            "padding": PADDING,
            "location_classes": {k: i for i, k in enumerate(KINDS)},
        },
        "classes": list(CLASSES),
        "thresholds": {
            "low": {"detect": 0.8, "block": 0.95},
            "medium": {"detect": 0.5, "block": 0.9},
            "high": {"detect": 0.3, "block": 0.7},
        },
        "evaluation": {
            "benign_requests": 0,
            "attack_requests": 0,
            "false_positive_rate": 0,
            "detection_rate": 0,
            "detection_rate_per_class": {},
            "evasion_detection_rate": 0,
            "evasion_requests": 0,
            "prefilter_cleared_attack_fields": 0,
            "quantisation_detection_loss": 0,
            "previous": None,
            "gates_passed": False,
            "note": "test fixture, not a trained model",
        },
        "training_data_manifest_sha256": "0" * 64,
        "source_commit": "0" * 40,
        "parameters": VOCABULARY * EMBEDDING + 2 * EMBEDDING * 8 + 8,
        "licence": "Apache-2.0",
    }


def manifest_obj_2():
    """The format-2 manifest: format 2 and its token layout."""
    m = manifest_obj()
    m["format"] = 2
    m["tokens"].update(vocabulary=VOCABULARY_2, sequence=SEQUENCE_2, separator=SEPARATOR, name_slot=NAME_SLOT)
    m["parameters"] = VOCABULARY_2 * EMBEDDING + 2 * EMBEDDING * 8 + 8
    return m


def dump_manifest(obj):
    """The `bundle` stage's canonical form (C6 "Manifest")."""
    return (json.dumps(obj, sort_keys=True, indent=2, separators=(",", ": "), ensure_ascii=True) + "\n").encode()


MODEL_CARD = b"""# fixture 0.1.0

## Summary

A test fixture for the ML engine's bundle loader, bundle format 1. Not a
trained model: its weights are written by testdata/model-bundle/generate.py.

## Intended use

Tests only.

## Training data

None. The model was not trained.

## Evaluation

None.

## Thresholds

Chosen for the tests.

## Known weaknesses

Everything: it reacts to one marker byte per class.

## Licence

Apache-2.0.
"""

MODEL_CARD_2 = MODEL_CARD.replace(b"bundle format 1", b"bundle format 2 (field-aware input)")

# --------------------------------------------------------------------------
# Tar.

FILES = ["manifest.json", "model.onnx", "vectors.jsonl", "MODEL_CARD.md"]


def canonical_tar(entries):
    """The `bundle` stage's canonical ustar archive (C6 "Tar layout")."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def header(name, size, typeflag=b"0", prefix=b"", magic=b"ustar\x0000", size_field=None):
    """One ustar header block, written by hand for the broken archives."""
    h = bytearray(512)
    h[0:100] = name.ljust(100, b"\0")[:100]
    h[100:108] = b"0000644\0"
    h[108:116] = b"0000000\0"
    h[116:124] = b"0000000\0"
    h[124:136] = size_field if size_field is not None else b"%011o\0" % size
    h[136:148] = b"00000000000\0"
    h[148:156] = b" " * 8
    h[156:157] = typeflag
    h[257:265] = magic
    h[345:500] = prefix.ljust(155, b"\0")[:155]
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h)


def pad(data):
    return data + b"\0" * (-len(data) % 512)


def raw_tar(entries, end=b"\0" * 1024):
    """entries: (header bytes, data bytes); data is padded to 512."""
    return b"".join(h + pad(d) for h, d in entries) + end


def simple_entries(parts):
    return [(header(n.encode(), len(d)), d) for n, d in parts]


# --------------------------------------------------------------------------
# Cases.


def read_vectors():
    return (HERE / "vectors.jsonl").read_bytes()


def read_vectors_2():
    return (HERE / "vectors-format-2.jsonl").read_bytes()


def parts_2(manifest=None, model=None, vectors=None):
    """The parts of a format-2 bundle; the vectors default to its own."""
    return parts(manifest=manifest or manifest_obj_2(), model=model if model is not None else build_model_2(),
                 vectors=vectors if vectors is not None else read_vectors_2(), card=MODEL_CARD_2)


def parts(manifest=None, model=None, vectors=None, card=MODEL_CARD):
    return [
        ("manifest.json", dump_manifest(manifest or manifest_obj()) if not isinstance(manifest, bytes) else manifest),
        ("model.onnx", model if model is not None else build_model()),
        ("vectors.jsonl", vectors if vectors is not None else STUB_VECTORS),
        ("MODEL_CARD.md", card),
    ]


# Checks 3 to 14 stop before the vectors, so their cases carry a stub.
STUB_VECTORS = b'{"id":"stub","kind":"query","label":"benign","value_base64":"","windows":[]}\n'


def with_manifest(edit):
    m = manifest_obj()
    edit(m)
    return canonical_tar(parts(manifest=m))


def with_vectors(edit_lines):
    lines = read_vectors().decode().splitlines()
    return canonical_tar(parts(vectors=edit_lines(lines)))


def vector_records(data=None):
    return [json.loads(line) for line in (data or read_vectors()).decode().splitlines()]


def small_records(windowed=200, data=None):
    """The `windowed` shortest records with windows, the cleared ones and
    two with more than one window, in file order: enough to pass check 15,
    and small enough to keep the invalid bundles tiny."""
    records = vector_records(data)
    multi = [r["id"] for r in records if len(r["windows"]) > 1][:2]
    short = sorted((len(json.dumps(r)), r["id"]) for r in records if len(r["windows"]) == 1)
    keep = set(multi) | {rid for _, rid in short[: windowed - len(multi)]}
    return [r for r in records if r["id"] in keep or not r["windows"]]


def jsonl(records):
    return "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records).encode()


def set_path(obj, path, value):
    *head, last = path
    for k in head:
        obj = obj[k]
    obj[last] = value


def del_path(obj, path):
    *head, last = path
    for k in head:
        obj = obj[k]
    del obj[last]


def manifest_text_dup(key_line, after):
    """The canonical manifest with a duplicate key inserted after `after`."""
    text = dump_manifest(manifest_obj()).decode()
    i = text.index(after) + len(after)
    return canonical_tar(parts(manifest=(text[:i] + key_line + text[i:]).encode()))


def cases():
    """name -> (expected code, bundle bytes, description)."""
    c = {}

    def add(name, code, data, description):
        assert name not in c
        c[name] = (code, data, description)

    good = parts()

    # Step 4: per-file size limits (step 2, the 64 MiB bundle, is built by
    # the Rust tests at run time instead of committed).
    add("size-model-card", "bundle.size",
        canonical_tar(parts(card=b"#" + b"a" * (256 * 1024))),
        "MODEL_CARD.md is one byte over 256 KiB")

    # Step 3: tar rules.
    e = simple_entries(good)
    add("tar-order", "bundle.tar", raw_tar([e[1], e[0], e[2], e[3]]), "model.onnx before manifest.json")
    add("tar-dot-slash", "bundle.tar",
        raw_tar([(header(b"./manifest.json", len(good[0][1])), good[0][1])] + e[1:]),
        "entry named ./manifest.json")
    add("tar-directory", "bundle.tar",
        raw_tar([(header(b"bundle/", 0, b"5"), b"")] + e), "a directory entry first")
    add("tar-symlink", "bundle.tar",
        raw_tar(e[:3] + [(header(b"MODEL_CARD.md", 0, b"2"), b"")]), "MODEL_CARD.md is a symbolic link")
    add("tar-hardlink", "bundle.tar",
        raw_tar(e[:3] + [(header(b"MODEL_CARD.md", 0, b"1"), b"")]), "MODEL_CARD.md is a hard link")
    pax = b"30 path=manifest.json.extra\n"
    add("tar-pax", "bundle.tar",
        raw_tar([(header(b"PaxHeader", len(pax), b"x"), pax)] + e), "a pax extended header")
    add("tar-gnu-longname", "bundle.tar",
        raw_tar([(header(b"././@LongLink", 14, b"L"), b"manifest.json\0")] + e), "a GNU long name entry")
    add("tar-extra-entry", "bundle.tar",
        raw_tar(e + [(header(b"extra.txt", 3), b"abc")]), "a fifth entry")
    add("tar-missing-entry", "bundle.tar", raw_tar(e[:3]), "MODEL_CARD.md missing")
    add("tar-duplicate", "bundle.tar", raw_tar([e[0], e[0]] + e[1:]), "manifest.json twice")
    add("tar-prefix", "bundle.tar",
        raw_tar([(header(b"manifest.json", len(good[0][1]), prefix=b"x"), good[0][1])] + e[1:]),
        "a non-empty ustar prefix field")
    h = bytearray(e[0][0])
    h[150] ^= 1
    add("tar-checksum", "bundle.tar", raw_tar([(bytes(h), e[0][1])] + e[1:]), "a wrong header checksum")
    size = len(good[0][1])
    base256 = b"\x80" + b"\0" * 7 + struct.pack(">I", size)
    add("tar-base256-size", "bundle.tar",
        raw_tar([(header(b"manifest.json", size, size_field=base256), good[0][1])] + e[1:]),
        "a GNU base-256 size field")
    add("tar-gnu-magic", "bundle.tar",
        raw_tar([(header(b"manifest.json", size, magic=b"ustar  \0"), good[0][1])] + e[1:]),
        "old GNU magic instead of ustar")
    add("tar-no-end", "bundle.tar", raw_tar(e, end=b"\0" * 512), "only one zero block at the end")
    add("tar-trailing-data", "bundle.tar", raw_tar(e, end=b"\0" * 1024 + b"x" + b"\0" * 511),
        "a non-zero byte after the end of the archive")
    t = bytearray(raw_tar(e))
    t[512 + size] = 1  # first padding byte after manifest.json
    add("tar-padding", "bundle.tar", bytes(t), "a non-zero byte in a file's padding")
    add("tar-truncated", "bundle.tar", raw_tar(e)[:1024 + 100], "the archive ends inside model.onnx")
    add("tar-empty", "bundle.tar", b"", "an empty file")

    # Step 5: manifest shape.
    add("manifest-not-json", "bundle.manifest",
        canonical_tar(parts(manifest=b"{not json\n")), "manifest.json is not JSON")
    add("manifest-not-utf8", "bundle.manifest",
        canonical_tar(parts(manifest=dump_manifest(manifest_obj()).replace(b'"fixture"', b'"fixt\xffre"'))),
        "manifest.json is not UTF-8")
    add("manifest-bom", "bundle.manifest",
        canonical_tar(parts(manifest=b"\xef\xbb\xbf" + dump_manifest(manifest_obj()))),
        "manifest.json starts with a byte order mark")
    add("manifest-array", "bundle.manifest", canonical_tar(parts(manifest=b"[]\n")), "manifest.json is an array")
    add("manifest-duplicate-top", "bundle.manifest",
        manifest_text_dup('\n  "name": "other",', '"line": "public",'), "key name twice at the top level")
    add("manifest-duplicate-location-classes", "bundle.manifest",
        manifest_text_dup('\n      "path": 0,', '"location_classes": {'), "key path twice in location_classes")
    add("manifest-duplicate-evaluation", "bundle.manifest",
        manifest_text_dup('\n    "note": "again",', '"evaluation": {'), "key note twice in evaluation")
    edits = [
        ("manifest-unknown-key", lambda m: m.__setitem__("extra", 1), "an unknown top-level key"),
        ("manifest-unknown-window-key", lambda m: set_path(m, ["window", "extra"], 1), "an unknown key in window"),
        ("manifest-missing-key", lambda m: m.pop("licence"), "licence missing"),
        ("manifest-missing-evaluation-key", lambda m: del_path(m, ["evaluation", "gates_passed"]),
         "evaluation.gates_passed missing"),
        ("manifest-bad-name", lambda m: m.__setitem__("name", "Fixture"), "name is not an RFC 1123 label"),
        ("manifest-bad-version", lambda m: m.__setitem__("version", "1.0"), "version is not MAJOR.MINOR.PATCH"),
        ("manifest-leading-zero-version", lambda m: m.__setitem__("version", "01.0.0"),
         "version has a leading zero"),
        ("manifest-bad-line", lambda m: m.__setitem__("line", "internal"), "line is neither public nor private"),
        ("manifest-format-string", lambda m: m.__setitem__("format", "1"), "format is a string"),
        ("manifest-normaliser-zero", lambda m: m.__setitem__("normaliser_version", 0),
         "normaliser_version is below 1"),
        ("manifest-threshold-range", lambda m: set_path(m, ["thresholds", "medium", "block"], 1.2),
         "a threshold above 1"),
        ("manifest-threshold-negative", lambda m: set_path(m, ["thresholds", "low", "detect"], -0.1),
         "a threshold below 0"),
        ("manifest-threshold-missing", lambda m: del_path(m, ["thresholds", "high"]), "thresholds.high missing"),
        ("manifest-bad-sha", lambda m: m.__setitem__("training_data_manifest_sha256", "A" * 64),
         "training_data_manifest_sha256 is not lowercase hex"),
        ("manifest-bad-commit", lambda m: m.__setitem__("source_commit", "0" * 39), "source_commit is 39 digits"),
        ("manifest-parameters-zero", lambda m: m.__setitem__("parameters", 0), "parameters is 0"),
        ("manifest-licence-empty", lambda m: m.__setitem__("licence", ""), "licence is empty"),
        ("manifest-rate-range", lambda m: set_path(m, ["evaluation", "detection_rate"], 1.5),
         "evaluation.detection_rate above 1"),
        ("manifest-gates-string", lambda m: set_path(m, ["evaluation", "gates_passed"], "yes"),
         "evaluation.gates_passed is not a boolean"),
        ("manifest-per-class-unknown", lambda m: set_path(
            m, ["evaluation", "detection_rate_per_class"], {"benign": {"samples": 1, "rate": 0.5}}),
         "detection_rate_per_class names the benign class"),
        ("manifest-previous-bad", lambda m: set_path(m, ["evaluation", "previous"], {"version": "1.0.0"}),
         "evaluation.previous lacks detection_rate_delta"),
        ("manifest-location-class-type", lambda m: set_path(m, ["tokens", "location_classes", "path"], "0"),
         "a location class is a string"),
        ("manifest-location-class-range", lambda m: set_path(m, ["tokens", "location_classes", "future"], 16),
         "a location class above 15"),
        # Step 6.
        ("format-3", lambda m: m.__setitem__("format", 3), "format 3"),
        # Steps 7, 8.
        ("normaliser-version", lambda m: m.__setitem__("normaliser_version", NORMALISER_VERSION - 1),
         "trained with an older normaliser"),
        ("prefilter-version", lambda m: m.__setitem__("prefilter_version", max(SUPPORTED_PREFILTER_VERSIONS) + 1),
         "a prefilter version the engine does not support"),
        # Step 9.
        ("window-stride", lambda m: set_path(m, ["window", "stride"], 128), "stride 128"),
        # Step 10.
        ("tokens-padding", lambda m: set_path(m, ["tokens", "padding"], 0), "padding token 0"),
        ("tokens-missing-kind", lambda m: del_path(m, ["tokens", "location_classes", "multipart_filename"]),
         "location_classes lacks multipart_filename"),
        ("tokens-unknown-kind", lambda m: set_path(m, ["tokens", "location_classes", "future_kind"], 14),
         "location_classes names a kind the engine does not know"),
        ("tokens-wrong-id", lambda m: set_path(m, ["tokens", "location_classes", "cookie"], 5),
         "cookie mapped to class 5"),
        # Step 11.
        ("classes-order", lambda m: m.__setitem__("classes", CLASSES[:1] + [CLASSES[2], CLASSES[1]] + CLASSES[3:]),
         "xss and sqli swapped"),
        # Step 12.
        ("thresholds-detect-above-block", lambda m: set_path(m, ["thresholds", "medium"], {"detect": 0.95, "block": 0.9}),
         "medium detect above medium block"),
        ("thresholds-rising", lambda m: set_path(m, ["thresholds", "high", "block"], 0.92),
         "high block above medium block"),
    ]
    for name, edit, description in edits:
        code = "bundle.manifest"
        for prefix, cd in [
            ("format-", "bundle.format"), ("normaliser-", "bundle.normaliser_version"),
            ("prefilter-", "bundle.prefilter_version"), ("window-", "bundle.window"),
            ("tokens-", "bundle.tokens"), ("classes-", "bundle.classes"), ("thresholds-", "bundle.thresholds"),
        ]:
            if name.startswith(prefix):
                code = cd
        add(name, code, with_manifest(edit), description)

    # Step 13.
    add("model-card-empty", "bundle.model_card", canonical_tar(parts(card=b"")), "MODEL_CARD.md is empty")
    add("model-card-not-utf8", "bundle.model_card",
        canonical_tar(parts(card=MODEL_CARD + b"\xff")), "MODEL_CARD.md is not UTF-8")

    # Step 14a: the protobuf, before ONNX Runtime.
    models = [
        ("model-garbage", b"\xff\xff\xff\xff not a protobuf", "model.onnx is not a protobuf"),
        ("model-empty", b"", "model.onnx is empty"),
        ("model-ir-7", build_model(ir_version=7), "IR version 7"),
        ("model-opset-16", build_model(opsets=(("", 16),)), "opset 16"),
        ("model-opset-22", build_model(opsets=(("", 22),)), "opset 22"),
        ("model-two-opsets", build_model(opsets=(("", 17), ("ai.onnx", 17))), "two opset imports"),
        ("model-domain-ms", build_model(opsets=(("", 17), ("com.microsoft", 1))), "opset import com.microsoft"),
        ("model-node-domain", build_model(node_domain="com.microsoft"), "a node in domain com.microsoft"),
        ("model-if-node", build_model(extra_nodes=[node(
            "If", ["cond"], ["y"],
            [attr_graph("then_branch", f_bytes(2, "t")), attr_graph("else_branch", f_bytes(2, "e"))])]),
         "an If node"),
        ("model-loop-node", build_model(extra_nodes=[node("Loop", ["", ""], ["y"])]), "a Loop node"),
        ("model-function", build_model(function=True), "a local function"),
        ("model-external-data", build_model(external_initializer=True), "an initializer with external data"),
        # A parser merges a repeated singular message: the first graph's
        # contrib node would reach ONNX Runtime unchecked.
        ("model-graph-twice",
         f_bytes(7, f_bytes(1, node("Gelu", ["tokens"], ["g"], domain="com.microsoft"))) + build_model(),
         "two graph fields, the first with a com.microsoft node"),
        ("model-node-domain-twice",
         build_model(extra_nodes=[node("Identity", ["h"], ["h2"], domain="") + f_bytes(7, "com.microsoft")]),
         "a node with two domain fields, the last com.microsoft"),
        ("model-data-location-twice",
         build_model(extra_graph=f_bytes(5, tensor("dl", FLOAT, [1], struct.pack("<f", 0))
                                         + f_varint(14, 0) + f_varint(14, 1))),
         "an initializer with data_location DEFAULT, then EXTERNAL"),
        ("model-subgraph-attribute",
         build_model(extra_nodes=[node("Identity", ["h"], ["h3"], [attr_graph("body", f_bytes(2, "g"))])]),
         "a graph attribute on a node that is not control flow"),
        ("model-subgraphs-attribute",
         build_model(extra_nodes=[node("Identity", ["h"], ["h4"], [
             f_bytes(1, "bodies") + f_bytes(11, f_bytes(2, "g")) + f_varint(20, ATTR_GRAPHS)])]),
         "a graphs attribute"),
        ("model-training-info", build_model() + f_bytes(20, f_bytes(1, f_bytes(2, "t"))), "training_info"),
        ("model-attribute-external-data",
         build_model(extra_nodes=[node("Constant", [], ["c"], [
             f_bytes(1, "value") + f_bytes(5, tensor("c", FLOAT, [1], external=[("location", "c.bin")]))
             + f_varint(20, ATTR_TENSOR)])]),
         "an attribute tensor with external data"),
        ("model-sparse-external-data",
         build_model(extra_graph=f_bytes(15,
             f_bytes(1, tensor("sv", FLOAT, [1], external=[("location", "s.bin")]))
             + f_bytes(2, tensor("si", INT64, [1], struct.pack("<q", 0)))
             + f_varint(3, 4))),
         "a sparse initializer whose values are external data"),
        ("model-ort-config",
         build_model() + f_bytes(14, f_bytes(1, "ort_config") + f_bytes(2, '{"session_options": {}}')),
         "metadata_props key ort_config (session options read from the model)"),
        # Step 14b: ONNX Runtime and the inputs and outputs.
        ("model-invalid-graph", build_model(gather_input="missing"), "a node reads a value nothing produces"),
        ("model-input-name", build_model(input_name="input_ids"), "the input is named input_ids"),
        ("model-input-type", build_model(input_type=FLOAT), "the input is float"),
        ("model-input-shape", build_model(input_dims=("batch", 256)), "the input has 256 columns"),
        ("model-input-fixed-batch", build_model(input_dims=(1, SEQUENCE)), "batch dimension fixed to 1"),
        ("model-output-shape", build_model(output_dims=("batch", 7), classes=7), "the output has 7 columns"),
        ("model-two-inputs", build_model(extra_inputs=[("extra", INT64, ["batch", SEQUENCE])]), "two inputs"),
    ]
    for name, model, description in models:
        add(name, "bundle.model", canonical_tar(parts(model=model)), description)

    # Step 15: the vectors file.
    records = small_records()
    small = jsonl(records)

    def vec(name, data, description, code="bundle.vectors"):
        add(name, code, canonical_tar(parts(vectors=data)), description)

    vec("vectors-not-json", small + b"{oops\n", "a line that is not JSON")
    vec("vectors-not-utf8", small.replace(b'"benign"', b'"b\xffnign"', 1), "a line that is not UTF-8")
    vec("vectors-no-final-newline", small[:-1], "the last line has no LF")
    vec("vectors-empty-line", small + b"\n", "an empty line")
    vec("vectors-crlf", small.replace(b"\n", b"\r\n"), "lines end in CRLF")
    first = small.split(b"\n", 1)
    vec("vectors-duplicate-key", first[0][:-1] + b',"id":"again"}\n' + first[1], "key id twice in a record")
    r = [dict(x) for x in records]
    r[0]["extra"] = 1
    vec("vectors-unknown-key", jsonl(r), "an unknown key in a record")
    r = [dict(x) for x in records]
    del r[0]["label"]
    vec("vectors-missing-key", jsonl(r), "a record without label")
    r = [dict(x) for x in records]
    r[1]["id"] = r[0]["id"]
    vec("vectors-duplicate-id", jsonl(r), "two records with one id")
    r = [dict(x) for x in records]
    r[0]["id"] = "has space"
    vec("vectors-bad-id", jsonl(r), "an id with a space")
    r = [dict(x) for x in records]
    r[0]["kind"] = "fragment"
    vec("vectors-bad-kind", jsonl(r), "a kind the engine does not know")
    r = [dict(x) for x in records]
    r[0]["label"] = "malware"
    vec("vectors-bad-label", jsonl(r), "a label that is not a class")
    r = [dict(x) for x in records]
    r[0]["value_base64"] = "not base64!"
    vec("vectors-bad-base64", jsonl(r), "value_base64 is not base64")
    r = [dict(x) for x in records]
    r[0]["value_base64"] = base64.b64encode(b"x" * 65537).decode()
    vec("vectors-value-too-long", jsonl(r), "a value of 65,537 bytes")
    r = [dict(x) for x in records]
    i = next(k for k, x in enumerate(r) if x["windows"])
    r[i] = dict(r[i], windows=[w[:7] for w in r[i]["windows"]])
    vec("vectors-seven-probabilities", jsonl(r), "a window with 7 probabilities")
    r = [dict(x) for x in records]
    r[i] = dict(r[i], windows=[[2.0] + w[1:] for w in r[i]["windows"]])
    vec("vectors-probability-range", jsonl(r), "a probability of 2")
    vec("vectors-too-few", jsonl(small_records(199)), "199 records with windows")
    r = [dict(x) for x in records]
    i = next(k for k, x in enumerate(r) if x["windows"])
    r[i] = dict(r[i], windows=r[i]["windows"] * 9)
    vec("vectors-too-many-windows", jsonl(r), "a record with 9 windows (a field has at most 8)")
    lines = small.split(b"\n", 1)
    vec("vectors-line-too-long", lines[0][:-1] + b" " * (128 << 10) + b"}\n" + lines[1],
        "a line of more than 128 KiB")

    # Step 16: the golden check.
    r = [dict(x) for x in records]
    i = next(k for k, x in enumerate(r) if x["windows"] and x["label"] == "sqli")
    w = [list(x) for x in r[i]["windows"]]
    w[0][1] = round(w[0][1] - 0.03, 6)
    r[i] = dict(r[i], windows=w)
    vec("golden-off-tolerance", jsonl(r), "one probability 0.03 off", "bundle.golden")
    r = [dict(x) for x in records]
    i = next(k for k, x in enumerate(r) if len(x["windows"]) > 1)
    r[i] = dict(r[i], windows=r[i]["windows"][:-1])
    vec("golden-window-count", jsonl(r), "a record with one window too few", "bundle.golden")
    r = [dict(x) for x in records]
    i = next(k for k, x in enumerate(r) if not x["windows"])
    j = next(k for k, x in enumerate(r) if len(x["windows"]) == 1)
    r[i] = dict(r[i], windows=r[j]["windows"])
    vec("golden-cleared", jsonl(r), "a value the prefilter clears with expected windows", "bundle.golden")
    r = [dict(x) for x in records]
    i = next(k for k, x in enumerate(r) if len(x["windows"]) == 1 and x["kind"] != "body_raw")
    r[i] = dict(r[i], kind="body_raw")
    vec("golden-kind", jsonl(r), "a record whose kind (class token) was changed", "bundle.golden")
    add("golden-prefilter-1-path", "bundle.golden", canonical_tar(parts(vectors=plain_path_vectors())),
        "prefilter version 1 with the golden vectors of valid/prefilter-2.swm: version 1 scores the plain path")

    format_2_cases(add)
    return c


def format_2_cases(add):
    """Bundle format 2 (field-aware input): its manifest rules (checks 5,
    6 and 10), its model input (14b), its vector schema (15) and the name
    in the golden check (16)."""
    def m2(edit):
        m = manifest_obj_2()
        edit(m)
        return m

    add("manifest-format-1-separator", "bundle.manifest",
        with_manifest(lambda m: m["tokens"].update(separator=SEPARATOR, name_slot=NAME_SLOT)),
        "format 1 with format 2's tokens.separator and tokens.name_slot")
    add("manifest-format-2-no-name-slot", "bundle.manifest",
        canonical_tar(parts_2(manifest=m2(lambda m: del_path(m, ["tokens", "name_slot"])), vectors=STUB_VECTORS)),
        "format 2 without tokens.name_slot")
    add("tokens-format-2-separator", "bundle.tokens",
        canonical_tar(parts_2(manifest=m2(lambda m: set_path(m, ["tokens", "separator"], PADDING)),
                              vectors=STUB_VECTORS)),
        "format 2 with separator 272")
    add("tokens-format-2-layout-1", "bundle.tokens",
        canonical_tar(parts_2(manifest=m2(lambda m: m["tokens"].update(vocabulary=VOCABULARY, sequence=SEQUENCE)),
                              vectors=STUB_VECTORS)),
        "format 2 with format 1's vocabulary and sequence")
    add("model-format-2-input-257", "bundle.model", canonical_tar(parts_2(model=build_model())),
        "format 2 with format 1's model (input [batch, 257])")
    add("model-format-1-input-290", "bundle.model", canonical_tar(parts(model=build_model_2())),
        "format 1 with format 2's model (input [batch, 290])")

    records = small_records(data=read_vectors_2())

    def vec(name, data, description, code="bundle.vectors"):
        add(name, code, canonical_tar(parts_2(vectors=data)), description)

    r = [dict(x) for x in records]
    del r[0]["name_base64"]
    vec("vectors-format-2-no-name", jsonl(r), "format 2, a record without name_base64")
    r = [dict(x) for x in records]
    r[0]["name_base64"] = "not base64!"
    vec("vectors-format-2-bad-name", jsonl(r), "format 2, name_base64 is not base64")
    r = [dict(x) for x in records]
    r[0]["name_base64"] = base64.b64encode(b"n" * 1025).decode()
    vec("vectors-format-2-name-too-long", jsonl(r), "format 2, a name of 1,025 bytes")
    add("vectors-format-1-name", "bundle.vectors", canonical_tar(parts(vectors=jsonl(records))),
        "format 1 with format-2 records (name_base64)")
    # Check 16 runs each record's name: the two records with one value
    # under two names, their names swapped.
    r = [dict(x) for x in records]
    a = next(k for k, x in enumerate(r) if x["id"].startswith("name-pair-a"))
    b = next(k for k, x in enumerate(r) if x["id"].startswith("name-pair-b"))
    r[a]["name_base64"], r[b]["name_base64"] = r[b]["name_base64"], r[a]["name_base64"]
    vec("golden-format-2-names-swapped", jsonl(r),
        "format 2, one value under two names whose scores differ, the names swapped", "bundle.golden")
    r = [dict(x) for x in records]
    i = next(k for k, x in enumerate(r) if x["id"].startswith("name-header-case"))
    r[i]["name_base64"] = base64.b64encode(b"X-Forwarded-For;").decode()
    vec("golden-format-2-name-changed", jsonl(r),
        "format 2, a header record whose name gained a byte the fixture model reacts to", "bundle.golden")


# A plain path: prefilter version 2 clears it (no windows), version 1 scores it.
PLAIN_PATH_RECORD = {"id": "benign-plain-path", "kind": "path", "label": "benign",
                     "value_base64": base64.b64encode(b"/news/item/").decode(), "windows": []}


def plain_path_vectors():
    return read_vectors() + jsonl([PLAIN_PATH_RECORD])


def prefilter_2_bundle():
    m = manifest_obj()
    m["prefilter_version"] = 2
    return canonical_tar(parts(manifest=m, vectors=plain_path_vectors()))


def write(out):
    for sub in ("valid", "invalid"):
        shutil.rmtree(out / sub, ignore_errors=True)
        (out / sub).mkdir(parents=True)
    model = build_model()
    (out / "model.onnx").write_bytes(model)
    (out / "valid" / "tiny.swm").write_bytes(canonical_tar(parts(vectors=read_vectors())))
    (out / "valid" / "prefilter-2.swm").write_bytes(prefilter_2_bundle())
    (out / "model-format-2.onnx").write_bytes(build_model_2())
    (out / "valid" / "format-2.swm").write_bytes(canonical_tar(parts_2()))
    index = {}
    for name, (code, data, description) in sorted(cases().items()):
        (out / "invalid" / (name + ".swm")).write_bytes(data)
        index[name] = {"code": code, "description": description}
    (out / "cases.json").write_text(json.dumps(index, indent=1, sort_keys=True) + "\n")


def main():
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    out.mkdir(parents=True, exist_ok=True)
    write(out)
    print(f"wrote model.onnx, model-format-2.onnx, valid/tiny.swm, valid/prefilter-2.swm, valid/format-2.swm"
          f" and {len(cases())} invalid bundles to {out}")


if __name__ == "__main__":
    main()
