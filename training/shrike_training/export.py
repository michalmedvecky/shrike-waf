"""Stage `export` (spec 10.2) and `verify-vectors` (contract C6, "Both architectures").

`export` reads `WORK/train/` and writes `WORK/export/`:

- `model.onnx`: the quantised model (int8 weights in the QDQ form, opset
  17, IR version 8; `model.py`), checked as the engine checks it (C6 steps
  14a and 14b, `bundlecheck`), plus the 9.2 limits the engine does not
  check: at most 3,000,000 parameters, every weight 8-bit;
- `model-float.onnx`: the same graph with float weights, kept to measure
  the quantisation and for debugging; never bundled;
- `vectors.jsonl`: the golden vectors (C6), expected probabilities from
  ONNX Runtime 1.31.0 on `model.onnx`, one window per call, windows made by
  `shrike_core.tokens`;
- `stage.json`, whose report holds the quantisation check and the golden
  check on this machine.

**Quantisation check** (spec 10.2: at most 0.5 percentage points of
detection at the medium block threshold). Both models score the validation
split at request level as the engine aggregates (highest window over the
first 32 windows of a request, `data.request_scores`). The medium block
threshold is fitted on the float model's benign validation scores (spec
9.4: 0.01%), and both models are measured at that one threshold, the same
operating point: the loss is float detection minus quantised detection
there; above 0.005 the stage fails. (With about 12,000 benign requests a
threshold fitted on each model's own scores sits just above its top one or
two benign requests, so it would mostly measure how those moved; it is
reported, not gated.) A request over the window budget is never a block
(`data.request_scores`).

**Trained weights** (`check_reproduces_training`): `train` saves the
probabilities PyTorch gives for 32 validation windows (`train/check.npz`);
the float graph must reproduce them within `TRAIN_CHECK_TOLERANCE`, which
ties the exported graph to the weights that were trained (a test also
compares the graph with PyTorch on random weights). Attack values the prefilter clears have no windows and
are left out of both (issue #102 point 2). This runs before `calibrate`,
which replays the exported model through the Rust engine; the bundle's
`quantisation_detection_loss` is this number.

**Golden vectors** (C6): synthetic values from a fixed seed, which cover
every requirement by construction (every class, every location kind, long
values, values the prefilter clears), plus up to `REAL_PER_CLASS` decoded
field values per class from the validation and train splits, which only
ever hold sources allowed for the model line. Never live traffic (C6 B9):
the public line has none, and the private line would need this list to
exclude it (it does: only `public_model: true` sources are taken).

**Bundle format 2** (dev-docs/ml/field-aware-input.md): the model takes
the run's layout (290 tokens, vocabulary 274), and every golden vector also
holds `name_base64`, the field's name. For a kind with a name it is drawn
by sha256 of the vector id from the run's name pool (names.py); a name kind
holds its own value as its name (C5), `path` and `body_raw` an empty one.
Fixed records cover what check 16 must see in the name code (`NAME_CASES`),
and the stage fails if the same value under `title` and `cmd` scores the
same, since the vectors would then not test the name at all. The slot is
always `shrike_core`'s, through `tokens(..., name=, format=2)`.

**Both architectures**: `export` runs the golden check on its own machine;
`verify-vectors` runs it on another one with the same files and writes
`WORK/verify/<arch>.json`. It reads only `export/` and the stage.json files
of `split` and `train`, so no training set needs to reach that machine. The `bundle` stage requires a passing check on
x86-64 and on ARM64 (aarch64).
"""

import base64
import json
import platform
import random

import numpy as np

from . import bundlecheck, data, names, records
from . import model as M
from .stage import StageError, fresh_dir, read_stage, sha256_file, write_stage
from .train import load_weights

ORT_VERSION = "1.31.0"  # the ONNX Runtime the engine loads (crates/engine-ml/README.md)
MAX_QUANTISATION_LOSS = 0.005
SEED = 20261211
REAL_PER_CLASS = 20
MAX_TOTAL_WINDOWS = 4096
BENIGN_WORDS = ["hello", "world", "search", "page", "news", "the", "quick", "brown", "fox", "order", "item",
                "blue", "red", "size", "large", "date", "2026", "login", "account", "settings", "photo"]
ATTACKS = {
    "sqli": ["1' OR '1'='1", "admin'--", "x' UNION SELECT password FROM users--", "1'; DROP TABLE t;--"],
    "xss": ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "\"><svg onload=confirm(1)>"],
    "cmdi": ["a; cat /etc/passwd", "x | id", "$(id); ls -la", "`uname -a`; whoami"],
    "traversal": ["../../../../etc/passwd", "..\\..\\windows\\win.ini", "%2e%2e/%2e%2e/etc/shadow"],
    "ssti": ["{{7*7}}", "{{config.items()}}", "{% for x in y %}{{x}}{% endfor %}", "${7*7}"],
    "xxe": ["<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>", "<!ENTITY % p SYSTEM \"http://x/\">"],
    "other_attack": ["${jndi:ldap://x.example/a}", "${env:AWS_SECRET}", "{\"$where\": \"1 == 1\"}"],
}
CLEARED = ["alice@example.com", "en-US,en", "v1.2.3", "session_id", "12:30:00", "a-b_c.d"]
# Format 2: (id, kind, name, label, value) of the fixed golden records of the design note.
NAME_CASES = [
    ("name-long", "query", b"a_parameter_name_of_exactly_forty_bytes_", "sqli", b"x' UNION SELECT password FROM users--"),
    ("name-header-case", "header", b"X-Forwarded-For", "other_attack", b"1.2.3.4 ${jndi:ldap://x.example/a}"),
    ("name-json-path", "json", b'a.b[0]["c.d"]', "xss", b"<script>alert(1)</script>"),
    ("name-not-utf8", "form", b"n\xff\xfe", "cmdi", b"a; cat /etc/passwd"),
    ("name-title", "query", b"title", "cmdi", b"x | id; uname -a"),
    ("name-cmd", "query", b"cmd", "cmdi", b"x | id; uname -a"),
]
NAME_KINDS = ("query_name", "form_name", "cookie_name", "json_name", "multipart_name")
MAX_NAME_BYTES = 1024


def arch():
    m = platform.machine().lower()
    return {"arm64": "aarch64", "amd64": "x86_64", "x64": "x86_64"}.get(m, m)


def cpu_flags():
    """The CPU features that change integer kernels (C6): AVX2, AVX-512 VNNI, AVX-VNNI; Linux only."""
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            flags = next((line.split(":", 1)[1].split() for line in f if line.startswith(("flags", "Features"))), [])
    except OSError:
        return None
    return sorted(set(flags) & {"avx2", "avx512_vnni", "avx_vnni", "asimd", "asimddp", "i8mm"})


def _runtime():
    import onnxruntime as ort

    if ort.__version__ != ORT_VERSION:
        raise StageError(f"onnxruntime {ort.__version__} is installed, {ORT_VERSION} is needed "
                         "(training/requirements.lock: the version the engine loads)")
    return ort


def window_scores(model_bytes, table, batch=2048):
    """1 - P(benign) of every row of a token table, from ONNX Runtime with the engine's session config
    (bundlecheck.SESSION_CONFIG; threads are ONNX Runtime's default, which does not change the numbers)."""
    ort = _runtime()
    opts = ort.SessionOptions()
    for key, value in bundlecheck.SESSION_CONFIG:
        opts.add_session_config_entry(key, value)
    s = ort.InferenceSession(model_bytes, opts, providers=["CPUExecutionProvider"])
    out = np.zeros(len(table), dtype=np.float64)
    for i in range(0, len(table), batch):
        p = s.run(["probabilities"], {"tokens": table[i:i + batch].astype(np.int64)})[0]
        out[i:i + batch] = 1.0 - p[:, 0].astype(np.float64)
    return np.clip(out, 0.0, 1.0)


def detection_at_medium_block(scores, partial, labels, has_windows):
    """(threshold, detection, benign count, attack count) at the medium block rate on these requests."""
    benign = (labels == data.BENIGN)
    attack = (~benign) & has_windows
    t, _allowed, _ok = data.threshold_at_fpr(scores[benign], data.TARGET_RATES["medium"]["block"])
    hit = scores >= t  # a partial request is raised to detect, not to block
    det = float(hit[attack].mean()) if attack.any() else None
    return t, det, int(benign.sum()), int(attack.sum())


def quantisation_check(float_bytes, quant_bytes, work, width, manifest):
    path = work / "split" / "validation.jsonl.gz"
    table, _labels, _rep, reqs = data.load(path, width, manifest, requests=True)
    labels = np.array(reqs.label, dtype=np.int64)
    has_windows = np.array([bool(r) for r in reqs.refs])
    out = {}
    scores = {}
    for name, b in (("float", float_bytes), ("quantised", quant_bytes)):
        rows = window_scores(b, table)
        scores[name] = data.request_scores(rows, reqs)
        t, det, nb, na = detection_at_medium_block(*scores[name], labels, has_windows)
        out[name] = {"medium_block_threshold": t, "detection": det}
    out["benign_requests"], out["attack_requests"] = nb, na
    out["attack_values_cleared_by_prefilter"] = int(((labels != data.BENIGN) & ~has_windows).sum())
    # The gate: both models at the float model's threshold, the same operating point.
    t = out["float"]["medium_block_threshold"]
    attack = (labels != data.BENIGN) & has_windows
    if attack.any():
        s, _p = scores["quantised"]
        out["quantised_at_float_threshold"] = float((s >= t)[attack].mean())
    if out["float"]["detection"] is None:
        out["loss"] = 0.0
        out["note"] = "no validation attacks with windows: the loss cannot be measured and is recorded as 0"
    else:
        out["loss"] = out["float"]["detection"] - out["quantised_at_float_threshold"]
        out["loss_at_own_thresholds"] = out["float"]["detection"] - out["quantised"]["detection"]
    out["gated_on"] = "both models at the float model's medium block threshold"
    out["max_loss"] = MAX_QUANTISATION_LOSS
    out["passed"] = out["loss"] <= MAX_QUANTISATION_LOSS
    return out


def _synthetic_values(kinds):
    rng = random.Random(SEED)
    out = []

    def text(n):
        return " ".join(rng.choice(BENIGN_WORDS) for _ in range(n))

    for i in range(40):
        out.append(("benign", text(2 + i % 9).encode()))
    for label, seeds in ATTACKS.items():
        for i in range(16):
            out.append((label, (text(i % 4) + " " + seeds[i % len(seeds)] + " " + text(i % 3)).strip().encode()))
    for v in CLEARED:
        out.append(("benign", v.encode()))
    labels = list(ATTACKS)
    for i in range(24):  # 2 to 7 windows, the attack in the middle or at the end
        label = labels[i % len(labels)]
        filler = text(400).encode()[:300 + 50 * i]
        seed = ATTACKS[label][i % len(ATTACKS[label])].encode()
        out.append((label, filler + b" " + seed if i % 2 else filler[:len(filler) // 2] + seed + filler[len(filler) // 2:]))
    for i in range(8):  # more than 8 windows: head and tail selection
        label = labels[i % len(labels)] if i % 2 else "benign"
        filler = text(900).encode()[:1700 + 300 * i]
        out.append((label, filler + (b" " + ATTACKS[label][0].encode() if label != "benign" else b"")))
    out.append(("benign", bytes(range(0x80, 0xA0)) + b" binary"))
    out.append(("xss", "été <b>".encode()))
    return out


def _real_values(work, manifest, line):
    """Up to REAL_PER_CLASS decoded payload values per class, from public_model sources of the splits."""
    picked = {c: [] for c in data.CLASSES}
    seen = set()
    for split in ("validation", "train"):
        for rec in records.read_jsonl_gz(work / "split" / f"{split}.jsonl.gz"):
            src = manifest.source(rec["source"])
            if not src.get("public_model"):
                continue
            fields = rec["fields"]
            idx = rec.get("payload_fields") or ([] if rec["label"] != "benign" else range(len(fields)))
            for i in idx:
                f = fields[i]
                v = records.get_bytes(f, "decoded")
                if f["windows"][1] == 0 or len(v) > 1500 or v in seen:
                    continue
                if len(picked[rec["label"]]) < REAL_PER_CLASS:
                    picked[rec["label"]].append(v)
                    seen.add(v)
    return [(c, v) for c in data.CLASSES for v in picked[c]]


def vector_name(vid, kind, value, pool):
    """The name of a format 2 golden vector: drawn from the pool, the value itself for a name kind, else empty."""
    if kind in NAME_KINDS:
        return value[:MAX_NAME_BYTES]
    return names.draw(vid, kind, pool)


def golden_vectors(model_bytes, values, kinds, prefilter, fmt=1, pool=None):
    """vectors.jsonl records: each value at a kind (round robin), probabilities one window per call.

    `prefilter`: the run's prefilter version, which the bundle records. `fmt`: the bundle format; format 2
    adds `name_base64` from `pool` and the fixed NAME_CASES records."""
    import shrike_core

    _runtime()
    s = bundlecheck.session(model_bytes)
    out, total, dropped = [], 0, 0
    items = [(f"{label}-{n:04d}", kinds[n % len(kinds)], None, label, value) for n, (label, value) in enumerate(values)]
    if fmt != 1:
        items = NAME_CASES + items  # first, so the window budget never drops them
    for n, (vid, kind, name, label, value) in enumerate(items):
        windows = []
        if fmt == 1:
            seqs = shrike_core.tokens(kind, value, prefilter)
        else:
            name = vector_name(vid, kind, value, pool) if name is None else name
            seqs = shrike_core.tokens(kind, value, prefilter, name=name, format=fmt)
        for seq in seqs:
            p = s.run(["probabilities"], {"tokens": np.array([seq], dtype=np.int64)})[0][0]
            windows.append([float(np.format_float_positional(np.float32(x), unique=True, trim="-")) for x in p])
        if total + len(windows) > MAX_TOTAL_WINDOWS:
            dropped = len(items) - n
            break
        total += len(windows)
        v = {"id": vid, "kind": kind, "label": label, "value_base64": base64.b64encode(value).decode(),
             "windows": windows}
        if fmt != 1:
            v["name_base64"] = base64.b64encode(name).decode()
        out.append(v)
    if dropped:
        print(f"export: {dropped} golden values left out, the set reached {MAX_TOTAL_WINDOWS} windows")
    return out


def name_errors(vectors):
    """Format 2: the fixed name records are all there, and the same value under two names scores differently."""
    by_id = {v["id"]: v for v in vectors}
    errors = [f"the fixed golden record {c[0]} is missing" for c in NAME_CASES if c[0] not in by_id]
    if not errors and by_id["name-title"]["windows"] == by_id["name-cmd"]["windows"]:
        errors.append("the same value scores the same under title and cmd: the vectors would not test the name")
    return errors


TRAIN_CHECK_TOLERANCE = 1e-4


def check_reproduces_training(float_bytes, work):
    """The largest difference between the float graph and PyTorch's probabilities saved by `train`."""
    with np.load(work / "train" / "check.npz") as z:
        tokens, probs = z["tokens"], z["probabilities"]
    s = _runtime().InferenceSession(float_bytes, providers=["CPUExecutionProvider"])
    got = s.run(["probabilities"], {"tokens": tokens.astype(np.int64)})[0]
    return float(np.abs(got.astype(np.float64) - probs.astype(np.float64)).max())


def coverage_errors(vectors, kinds, prefilter):
    """The C6 "The set must contain" rules, with the run's prefilter version."""
    import shrike_core

    errors = []
    with_windows = [v for v in vectors if v["windows"]]
    if len(with_windows) < 200:
        errors.append(f"{len(with_windows)} vectors have windows, at least 200 are needed")
    for c in data.CLASSES:
        n = sum(1 for v in vectors if v["label"] == c)
        if n < 10:
            errors.append(f"{n} vectors of class {c}, at least 10 are needed")
    for k in kinds:
        if not any(v["kind"] == k for v in vectors):
            errors.append(f"no vector of location kind {k}")
    multi = sum(1 for v in vectors if len(v["windows"]) > 1)
    long_ = sum(1 for v in vectors if len(base64.b64decode(v["value_base64"])) > 1600)
    cleared = sum(1 for v in vectors
                  if shrike_core.prefilter_clears(v["kind"], base64.b64decode(v["value_base64"]), prefilter))
    total = sum(len(v["windows"]) for v in vectors)
    if multi < 20:
        errors.append(f"{multi} vectors with more than one window, at least 20 are needed")
    if long_ < 5:
        errors.append(f"{long_} vectors longer than 1600 bytes, at least 5 are needed")
    if cleared < 5:
        errors.append(f"{cleared} vectors the prefilter clears, at least 5 are needed")
    if total > MAX_TOTAL_WINDOWS:
        errors.append(f"{total} windows in all, at most {MAX_TOTAL_WINDOWS}")
    if len(vectors) > 10_000:
        errors.append(f"{len(vectors)} records, at most 10,000")
    return errors


def dump_vectors(vectors):
    return "".join(json.dumps(v, separators=(",", ":")) + "\n" for v in vectors).encode()


def verify(model_bytes, vectors_bytes, prefilter, fmt=1):
    """The golden check (C6 step 16) on this machine, with the run's prefilter version and bundle format: a
    dict for the report or the verify file."""
    _runtime()
    vectors = bundlecheck.parse_vectors(vectors_bytes, fmt=fmt)
    try:
        worst = bundlecheck.golden(model_bytes, vectors, prefilter_version=prefilter, fmt=fmt)
        ok, error = True, None
    except bundlecheck.BundleError as e:
        worst, ok, error = None, False, str(e)
    return {"arch": arch(), "cpu_flags": cpu_flags(), "onnxruntime": ORT_VERSION, "passed": ok,
            "largest_difference": worst, "error": error, "vectors": len(vectors), "prefilter_version": prefilter,
            "windows": sum(len(v["windows"]) for v in vectors)}


def run(manifest, work, log=print):
    import shrike_core

    from . import windows  # needs shrike_core, like the rest of this function

    read_stage(work, "train", manifest)
    sp = read_stage(work, "split", manifest)
    width = data.sequence_length(sp)
    lay = M.layout(sp["report"]["shrike_core"]["tokens"])
    fmt = windows.recorded_bundle_format(sp)
    pool = None
    if fmt != 1:
        read_stage(work, "extract", manifest)  # verifies the name pool file
        pool = names.read(work / "extract" / names.FILE_NAME)
    kinds = list(shrike_core.LOCATION_KINDS)
    weights = load_weights(work, lay)
    n_params = M.count_parameters(weights)
    if n_params > M.MAX_PARAMETERS:
        raise StageError(f"the model has {n_params} parameters, spec 9.2 allows {M.MAX_PARAMETERS}")
    float_bytes = M.onnx_model(weights, quantised=False, lay=lay).SerializeToString()
    qmodel = M.onnx_model(weights, quantised=True, lay=lay)
    errors = M.check_quantised(qmodel)
    if errors:
        raise StageError("the exported model is not 8-bit quantised:\n" + "\n".join(errors))
    quant_bytes = qmodel.SerializeToString()
    try:
        bundlecheck.check_model_proto(quant_bytes)
        bundlecheck.check_session_io(quant_bytes, fmt)
    except bundlecheck.BundleError as e:
        raise StageError(f"the exported model would fail the engine's checks: {e}") from None
    if len(quant_bytes) > bundlecheck.MAX_FILE_BYTES[1]:
        raise StageError(f"model.onnx is {len(quant_bytes)} bytes, C6 allows {bundlecheck.MAX_FILE_BYTES[1]}")

    train_diff = check_reproduces_training(float_bytes, work)
    if train_diff > TRAIN_CHECK_TOLERANCE:
        raise StageError(f"the float graph differs from the trained PyTorch model by {train_diff:.3g} on the "
                         f"windows train saved, at most {TRAIN_CHECK_TOLERANCE} is allowed")

    quant = quantisation_check(float_bytes, quant_bytes, work, width, manifest)
    log(f"export: quantisation loss {quant['loss']:.4f} (float {quant['float']['detection']}, "
        f"quantised {quant.get('quantised_at_float_threshold')} at the float threshold)")
    if not quant["passed"]:
        raise StageError(f"quantisation costs {quant['loss']:.4f} detection at the medium block threshold, "
                         f"at most {MAX_QUANTISATION_LOSS} is allowed (spec 10.2)")

    values = _synthetic_values(kinds) + _real_values(work, manifest, sp["report"]["line"])
    prefilter = windows.recorded_prefilter_version(sp)
    vectors = golden_vectors(quant_bytes, values, kinds, prefilter, fmt, pool)
    errors = coverage_errors(vectors, kinds, prefilter) + (name_errors(vectors) if fmt != 1 else [])
    if errors:
        raise StageError("the golden vectors do not cover what C6 requires:\n" + "\n".join(errors))
    vectors_bytes = dump_vectors(vectors)
    local = verify(quant_bytes, vectors_bytes, prefilter, fmt)
    if not local["passed"]:
        raise StageError(f"the golden check fails on this machine ({local['arch']}): {local['error']}")

    out = fresh_dir(work, "export")
    (out / "model.onnx").write_bytes(quant_bytes)
    (out / "model-float.onnx").write_bytes(float_bytes)
    (out / "vectors.jsonl").write_bytes(vectors_bytes)
    report = {
        "opset": M.OPSET,
        "ir_version": M.IR_VERSION,
        "parameters": n_params,
        "model_bytes": len(quant_bytes),
        "quantisation": quant,
        "graph_vs_training_max_difference": train_diff,
        "vectors": {"records": len(vectors), "with_windows": sum(1 for v in vectors if v["windows"]),
                    "windows": sum(len(v["windows"]) for v in vectors),
                    "per_class": {c: sum(1 for v in vectors if v["label"] == c) for c in data.CLASSES}},
        "golden_check": local,
        "line": sp["report"]["line"],
    }
    if fmt != 1:
        report["bundle_format"] = fmt
    inputs = {"train/stage.json": sha256_file(work / "train" / "stage.json"),
              "split/stage.json": sha256_file(work / "split" / "stage.json")}
    write_stage(work, "export", manifest, inputs, report)
    return report


def verify_run(manifest, work):
    """`verify-vectors`: the golden check of the exported files on this machine, into WORK/verify/<arch>.json."""
    from . import windows  # needs shrike_core, like the golden check

    doc = read_stage(work, "export", manifest)
    # Only split's stage.json, not its data: read_stage has just checked it
    # against the hash export recorded, so WORK needs no more than export/,
    # split/stage.json and train/stage.json on the other machine.
    split_doc = json.loads((work / "split" / "stage.json").read_text(encoding="utf-8"))
    prefilter = windows.recorded_prefilter_version(split_doc)
    fmt = windows.recorded_bundle_format(split_doc)
    model_bytes = (work / "export" / "model.onnx").read_bytes()
    vectors_bytes = (work / "export" / "vectors.jsonl").read_bytes()
    result = verify(model_bytes, vectors_bytes, prefilter, fmt)
    result["export_stage_sha256"] = sha256_file(work / "export" / "stage.json")
    result["model_sha256"] = doc["outputs"]["model.onnx"]
    result["vectors_sha256"] = doc["outputs"]["vectors.jsonl"]
    d = work / "verify"
    d.mkdir(exist_ok=True)
    (d / f"{result['arch']}.json").write_text(data.dumps(result), encoding="utf-8")
    return result


def architectures_verified(manifest, work):
    """{arch: result} of passing golden checks of the current export: its own machine and verify/*.json."""
    doc = read_stage(work, "export", manifest)
    stage_sha = sha256_file(work / "export" / "stage.json")
    out = {}
    own = doc["report"]["golden_check"]
    if own["passed"]:
        out[own["arch"]] = own
    for p in sorted((work / "verify").glob("*.json")) if (work / "verify").is_dir() else []:
        r = json.loads(p.read_text(encoding="utf-8"))
        if r.get("passed") and r.get("export_stage_sha256") == stage_sha:
            out[r["arch"]] = r
    return out
