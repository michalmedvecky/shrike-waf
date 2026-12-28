# C6: model bundle format `.swm`

Status: **draft** for P4 (work packages W11 #29, W12 #30). Owner: team 2.
Consumers: team 1 (the loader in the ML engine runtime, prefilter and
windowing in `shrike-core`, issue #88), team 3 (artifact upload and the
`shrike_ml_model_info` labels it shows), team 5 (packages ship the built-in
bundle, C9). The consumer leads approved it with changes on PR #91; those
changes are in this version ([Decisions from the review](#decisions-from-the-review)).

**Revision (issue #114, PR #128): prefilter version 2.** A second
prefilter version also clears plain request paths, and the engine supports
a set of prefilter versions, applying the one each bundle records, instead
of exactly one. Bundles of version 1 (every bundle released so far) keep
loading and keep being scored with version 1. The revision touches B6,
[Prefilter version](#prefilter-version), the manifest's `prefilter_version`
row, load checks 8 and 16, and
[Versioning and compatibility](#versioning-and-compatibility); it is
carried by `prefilter_version`, not `format`. With it, C8
([metrics.md](metrics.md)) adds the label `prefilter_version` to
`shrike_ml_model_info` (spec 9.6 gains it with the next spec update).
**Approved** on 2026-12-13:
the product owner's decision is recorded on PR #128, and the lead of teams
2, 3 and 5 approved this contract change there; team 1 proposed it.

Spec sections 9.1 to 9.4 are the source. This page fixes the bytes of a
bundle, what the `bundle` stage of the training pipeline (W11, spec 10.2)
writes, and exactly what the engine checks when it builds an instance from
one (W12, spec 9.3, 4.1 rule 2). Artifacts, their storage and their digests
are spec 6.6 and C1 (`ArtifactStore`, `Sha256Digest`,
[core.md](core.md)); location kinds and their ids are C1 and C5
([normaliser.md](normaliser.md)); the engine config is C4 and spec 9.5;
metric labels are C8 ([metrics.md](metrics.md)).

Files next to this page:

- [`model-bundle/manifest.schema.json`](model-bundle/manifest.schema.json):
  JSON Schema (2020-12) of `manifest.json`, formats 1 and 2.
- [`model-bundle/manifest.example.json`](model-bundle/manifest.example.json):
  a valid example. Its numbers are made up.

## Choices to confirm

Each **gap fill** adds something the spec does not say. They bind W11 and
W12 as written.

| # | Gap fill | Section |
| --- | --- | --- |
| B1 | Plain ustar tar, four regular files in a fixed order, nothing else; read in memory, never extracted. | [Tar layout](#tar-layout) |
| B2 | Size limits per file and for the bundle (64 MiB). | [Tar layout](#tar-layout) |
| B3 | Location class = location kind id, token `256 + id`; classes 14 and 15 reserved for future kinds; a 17th kind is a format change. A new kind with an id of at most 15 does not change the bundle format. | [Tokens](#tokens) |
| B4 | Every window is exactly 257 tokens: the class token, the bytes, then padding on the right. | [Tokens](#tokens) |
| B5 | Windows start every 192 bytes; the last one may be shorter than 256; "first 4 and last 4" counts windows. | [Windowing](#windowing) |
| B6 | Prefilter version 1 is the spec 9.1 rule on decoded bytes, nothing more. Version 2 adds plain request paths (issue #114). The engine supports both and applies the bundle's. | [Prefilter version](#prefilter-version) |
| B7 | Model I/O: one input `tokens` (int64, `[batch, 257]`), one output `probabilities` (float32, `[batch, 8]`), one opset from 17 to 21, default domain only, no external data; the protobuf is checked before ONNX Runtime sees it. | [The model](#the-model-modelonnx) |
| B8 | A golden vector is one field (kind and decoded value) with the expected probabilities of each of its windows; the tolerance is absolute, per class, per window; at least 200 vectors have windows. | [Golden vectors](#golden-vectors-vectorsjsonl) |
| B9 | Golden vector values never come from live traffic, in either model line. Confirmed by the product owner on 2026-12-10. | [Golden vectors](#golden-vectors-vectorsjsonl) |
| B10 | Thresholds must satisfy `detect <= block`, and get no lower from `low` to `high`. | [Manifest](#manifest-manifestjson) |
| B11 | The engine does not check the evaluation metrics or the release gates; the release process does (W13). `gates_passed` is a label of `shrike_ml_model_info`. | [What the engine checks](#what-the-engine-checks-on-build) |
| B12 | Stable error codes in the `ConfigError` message. | [Error codes](#error-codes) |

**Divergences from the spec** (from prefilter version 2, issue #114; to be
applied to the spec with the next spec update, which goes to the product
owner):

- Spec 9.1 step 2 defines one prefilter rule. Version 2 also clears a
  `path` field whose segments are all plain ([Prefilter
  version](#prefilter-version)).
- Spec 9.3 says the bundle's prefilter version must equal the engine's. The
  engine instead supports a set of versions and applies the bundle's one
  (step 8), so a daemon that adds a prefilter version does not make
  released bundles unloadable.

**Changes to other contracts and the spec made with this one:** C8
([metrics.md](metrics.md)) adds the label `gates_passed` to
`shrike_ml_model_info`, and spec 9.6 gains it too (to be applied to the
spec with the next spec update, as after P1). C9
([packaging.md](packaging.md)) defines the list of built-in bundle digests
([Digest](#digest)).

## Digest

A bundle is an artifact (spec 6.6). Its digest is the **SHA-256 of the whole
`.swm` file, byte for byte**, written `sha256:<64 lowercase hex digits>`. It
is the value an engine config names (`model: sha256:<digest>`, spec 9.5),
the `digest` of the admin API's `Artifact`, and the `digest` label of
`shrike_ml_model_info` (spec 9.6). For a `builtin:` bundle the expected
digest comes from the list installed with the packages,
`/usr/share/shrike/builtin-artifacts.sha256` (C9 gives its format). The
artifact store (C1 `ArtifactStore`, `shrike-api` `Artifacts`) serves a
`builtin:<name>` only when the file's SHA-256 equals the listed digest; a
missing list, a missing entry, a malformed line or a different digest fails
check 1 (`bundle.artifact`) with a message naming the problem. The engine
never trusts a packaged file on its own. Release bundles are not committed
to git: `packaging/model.lock` pins the released `builtin:general` bundle
(URL, SHA-256, name, version, tag, source commit), `scripts/fetch-model`
downloads it and checks the digest, and the list is derived from it; for a
release or `~rc` package the list's digest is the lock's and nothing else's
(C9, "Built-in artifacts" and "The model lock").

The artifact store verifies the digest before the engine sees the bytes, so
the engine does not hash the bundle again. The bundle does not contain its
own digest (it cannot), and nothing inside it is hashed separately: the
file digest covers every byte, padding and tar headers included.

**Reproducibility.** Training is not bit-reproducible (GPU), so `make model`
run twice does not give the same digest. The promise is narrower: the
`bundle` stage, given identical `manifest.json`, `model.onnx`,
`vectors.jsonl` and `MODEL_CARD.md`, writes identical bytes, and so the same
digest ([Tar layout](#tar-layout), [Manifest](#manifest-manifestjson)).

## Tar layout

(B1, B2)

A `.swm` file is an **uncompressed POSIX ustar archive** (POSIX.1-1988,
magic `ustar\0`, version `00`) holding exactly these four entries, in this
order:

| # | Name | Content | Size limit |
| --- | --- | --- | --- |
| 1 | `manifest.json` | [Manifest](#manifest-manifestjson) | 1 MiB |
| 2 | `model.onnx` | [The model](#the-model-modelonnx) | 32 MiB |
| 3 | `vectors.jsonl` | [Golden vectors](#golden-vectors-vectorsjsonl) | 16 MiB |
| 4 | `MODEL_CARD.md` | [Model card](#model-card-model_cardmd) | 256 KiB |

The whole file is at most **64 MiB** (67108864 bytes). The admin API accepts
uploads up to 256 MiB (C3); the engine refuses a larger bundle at build.
A model within spec 9.2 (3 million parameters, 8-bit) is a few MiB. The
GPU tier's larger model (M4) can raise the limits in a later format.

Rules, all checked by the engine:

1. Every entry is a regular file: type flag `0`. No directories, hard or
   symbolic links, devices, FIFOs, pax extended headers (`x`, `g`), GNU
   long-name entries (`L`, `K`), sparse files or any other type.
2. Names are exactly the four above: the 100-byte `name` field holds the
   name followed by NUL bytes to its end; no `./` prefix, no directory
   part, an empty (all NUL) ustar `prefix` field, no other entries, no
   duplicates, and the order above. So no name can point outside the
   bundle, and the engine can read and check the manifest before it touches
   anything else.
3. Each header's checksum is valid: the unsigned sum of the 512 header
   bytes, with the 8-byte checksum field counted as spaces, equals the
   octal number in that field. The `size` field is octal ASCII as ustar
   defines (GNU base-256 sizes are refused). Each file's data is followed
   by zero bytes up to a 512-byte boundary, so the file's length is a
   multiple of 512.
4. The archive ends with at least two 512-byte zero blocks. Anything after
   the last entry is zero bytes (tar tools pad to a record size, such as
   10240 bytes); a non-zero byte there is an error.
5. Mode, owner, group, user and group names and mtime are not checked.

These rules are simplest to enforce with a small ustar reader over the
bytes; general tar libraries accept base-256 sizes and stop at the first
zero block, so they cannot enforce rules 3 and 4 by themselves.

The engine reads the bundle from the bytes the artifact store returns and
never writes it, or any part of it, to disk. **Memory:** an instance drops
the bundle bytes (`Artifact.contents`) once the ONNX Runtime session is
built and the golden vectors have passed, and keeps only the session and
the manifest values it needs. During a reload two instances exist at once;
keeping the bytes as well as ORT's copy of the model would cost up to four
times the bundle size against the 300 MB memory gate (spec 11.4).

**What the `bundle` stage writes**, so that its output is reproducible:

- Python `tarfile` with `format=tarfile.USTAR_FORMAT`, the default record
  size (10240 bytes, so the file is zero-padded to a multiple of 10240) and
  no compression;
- each entry from a `TarInfo` built by hand and written with `addfile`,
  never `add(path)` (which copies mtime, owner and names from the file
  system): name as above, size, mode `0644`, uid and gid `0`, empty user
  and group names, mtime `0`;
- the four files in the order above.

No file in the bundle carries a timestamp, a host name or a local path; the
model card template is where one would most likely slip in, and the
`bundle` stage refuses one there.

## Tokens

(B3, B4)

The model's vocabulary has 273 tokens (spec 9.2):

| Token ids | Meaning |
| --- | --- |
| 0 to 255 | The byte with that value. |
| 256 to 271 | Location class `c` is token `256 + c`, for `c` from 0 to 15. |
| 272 | Padding. |

**Location class.** The location class of a field is the id of its location
kind (C1, C5), so today's 14 kinds map one to one:

| Class | Token | Kind | Class | Token | Kind |
| --- | --- | --- | --- | --- | --- |
| 0 | 256 | `path` | 7 | 263 | `json` |
| 1 | 257 | `query` | 8 | 264 | `json_name` |
| 2 | 258 | `query_name` | 9 | 265 | `multipart` |
| 3 | 259 | `header` | 10 | 266 | `body_raw` |
| 4 | 260 | `cookie` | 11 | 267 | `cookie_name` |
| 5 | 261 | `form` | 12 | 268 | `multipart_name` |
| 6 | 262 | `form_name` | 13 | 269 | `multipart_filename` |

This follows spec 3.2 ("each kind has a numeric id, shared with the model's
location tokens"). Kinds are never grouped into one class (question
answered on PR #91).

Classes 14 and 15 (tokens 270, 271) are for future kinds (ids are
append-only, C5). **A new kind does not change the bundle format while its
id is at most 15** (two more kinds). A kind with id 16 or more needs a new
bundle format version, because the vocabulary, the class range and the
padding token all move; `shrike-core` refuses to build in that case. A new
kind within the range changes the normaliser's output, so it raises `NORMALISER_VERSION`, and the
version check refuses every bundle trained before it; a bundle trained
after it maps the new kind to its id in the same manifest key. The manifest
repeats the mapping (`tokens.location_classes`, kind name to class) so that
a bundle states what it was trained with: the schema accepts any kind name
with a class from 0 to 15; the engine requires every kind it knows to be
there with its own id, and refuses a name it does not know (equal
normaliser versions mean equal kind sets, so an unknown name is a corrupt
bundle). The `bundle` stage writes exactly the kinds of its normaliser.

The spec 9.1 score cache is keyed by this class and the hash of the decoded
bytes, which is exactly the model's input, so a cache hit never changes a
score.

**Sequence.** Every window becomes exactly **257** tokens:

```text
[256 + class, b0, b1, ..., b(n-1), 272, ..., 272]
              \---- n bytes ----/  \- 256 - n -/
```

The class token first, then the window's `n` bytes (1 to 256) as their byte
values, then `256 - n` padding tokens. Spec 9.2 says "up to 257 tokens":
that is the content; the input is always padded to 257 on the right, so a
window's score never depends on the other windows in its batch.

## Windowing

(B5)

Windows are cut from a field's **decoded** bytes (C5), after the prefilter
did not clear it. With `L` the length in bytes:

1. The windows of the field are `w_i = decoded[192 * i .. min(192 * i + 256, L)]`
   for `i = 0 .. n-1`, where `n = 0` when `L = 0`, `n = 1` when
   `1 <= L <= 256`, else `n = 1 + ceil((L - 256) / 192)`. An empty value
   has no windows; it never reaches windowing anyway, because the prefilter
   clears it. So consecutive windows overlap by 64
   bytes, every byte is in a window, and the last window may be shorter
   than 256 bytes (at least 1 byte; at least 65 when `n > 1`).
2. When `n > 8`, only `w_0 .. w_3` and `w_(n-4) .. w_(n-1)` are used, in that
   order: the first 4 and the last 4 **windows** (spec 9.1 step 4). The
   middle is not scored.
3. Each used window becomes a sequence as in [Tokens](#tokens).

Window parameters are fixed in format 1: 256 bytes, stride 192, at most 8
per field, 4 from the head and 4 from the tail. The manifest records them
(`window`), and the engine checks that they equal these values; it does not
support others. Changing a parameter or the algorithm above is a new bundle
format version.

The per-request budget `max_windows` (spec 9.1, engine config) is applied
by the engine after this; it is not part of the bundle.

The implementation is in `shrike-core`, with no second copy anywhere:
`Prefilter::clears`, `windows` and `Window::tokens`. The engine runs them
with the score cache between the prefilter and the windowing (spec 9.1
step 3). The Python bindings expose them for the training pipeline as one
call, `tokens(kind, value, prefilter_version)`, that runs all three steps
(spec 10.1, issue #88).

## Prefilter version

(B6)

A prefilter version is an integer. `shrike-core` has one `Prefilter` value
per supported version (`Prefilter::ALL`), and `PREFILTER_VERSION`, the
newest one, which new training data is prefiltered with; the Python
bindings expose both (`PREFILTER_VERSIONS`, `PREFILTER_VERSION`). A new
version is added for any change to which fields the prefilter clears; an
existing version never changes. A bundle records the version its training
data was prefiltered with, and the engine scores traffic with exactly that
version (step 8). It refuses a bundle whose version it does not support
(spec 9.3).

Every version clears at least what version 1 clears, and applies to a
field's kind and decoded bytes `v` only (never its name).

**Version 1** is spec 9.1 step 2. The field is cleared, and not scored, if
and only if

- `v` is empty, or
- `v` is at most 256 bytes long, every byte of `v` is an ASCII letter
  (`A-Z`, `a-z`), an ASCII digit or one of `_ - . , @ :` (0x5F, 0x2D, 0x2E,
  0x2C, 0x40, 0x3A), and `v` does not contain the two bytes `..`.

The rule does not look at the kind or the name. "Values with whitespace are
always scored" follows from the byte set, which has no whitespace. Bytes at
or above 0x80 are never in the set.

**Version 2** (issue #114) is version 1 for every kind, and in addition
clears a field of kind `path` whose decoded value is a **plain path**:

- `v` is at most 256 bytes long and starts with `/`;
- the parts of `v` after the first byte, split at every `/`, are the
  segments. Every segment but the last is non-empty (the last is empty
  when `v` ends with `/`, as in `/` or `/apps/files/`);
- every byte of every segment is an ASCII letter, an ASCII digit or one of
  `_ - . , @` (version 1's set **without `:`**);
- no segment starts or ends with `.`, and no segment contains `..` or
  `@@` (`@@version`, an SQL server variable, is an error-based injection
  fingerprint).

So a path is scored if it has a dot segment (`/a/../b`, `/a/./b`), a hidden
file or trailing dot (`/.env`, `/index.php.`), an empty segment (`//a`,
`/a//b`), an escape the normaliser left (`%`, C5 "Residuals"), a byte at or
above 0x80 (overlong UTF-8 such as `C0 AE`), a control byte, whitespace, a
backslash, a colon (`/c:/windows`, `/https://...`), `@@` or any other
metacharacter, or more than 256 bytes. Absolute-form and asterisk-form
targets (C5 G5) are never plain. Values of every other kind, also those
that look like paths, are handled as in version 1.

Every version reads the **decoded** bytes (C5), never the raw target:
`/a%2fb` and `/a%252fb` decode to `/a/b` and are two plain segments, while
a backend that keeps encoded slashes (Tomcat by default, Apache without
`AllowEncodedSlashes`) sees one. Encoding anomalies that decoding removes
are invisible to both versions; version 1's model only ever saw `/a/b`
too.

Why: version 1 never clears a path, because `/` is not in its set, so the
model scores every path whole. A plain path carries no injection syntax;
scoring it can only tell application paths apart by their names, which is
what made paths the largest source of false positives on an application
the model had not seen (issue #114). Everything that makes a path an
attack vector rather than a name (traversal, encodings, metacharacters,
odd shapes and lengths) keeps the path scored.

**Known costs.** Plain paths that version 2 clears and that may still
matter:

- **Name probes:** requests that are attacks only by which path they ask
  for: `/etc/passwd`, `/WEB-INF/web.xml`, `/actuator/heapdump`,
  `/mambo/index.php`, and scanners such as nikto, nuclei and ZAP requesting
  known-vulnerable files. Nothing in such a path is attack syntax; the
  model could only have recognised the name. Issue #114 and PR #128 have
  the measurements (without retraining, `other_attack` detection fell from
  86.66% to 48.91% on the 0.3.0 test set).
- **Segments starting with `-`** (`/--help`, `/-oProxyCommand`): argument
  injection without `=`, a space or a quote is rarely exploitable.
- **Path info tricks** such as `/uploads/a.jpg/x.php`, and short numeric
  expressions such as `/item/2-1` or `/item/1,2,3`.
- Gaps the value rule already has in every other kind (such as `@@` in a
  query value) are tracked for the next prefilter version in issue
  #129.

The implementation is `Prefilter::clears` (the value rule is
`prefilter_clears`, the path rule `path_is_plain`); golden vectors for both
versions are in `testdata/windowing/`.

## Manifest (`manifest.json`)

UTF-8 without a byte order mark, one JSON object (RFC 8259), **no duplicate
keys at any level**. The schema is
[`model-bundle/manifest.schema.json`](model-bundle/manifest.schema.json);
unknown keys are refused everywhere except inside `evaluation`.

The engine does not need a JSON Schema validator: its checks (typed
deserialisation that refuses unknown keys, plus explicit range and pattern
checks) must be **equivalent to the schema**, plus the rules the schema
cannot express (threshold order, the kind map against the engine's kinds,
duplicate keys). JSON parsers keep the last of two equal keys without an
error, inside maps and flattened objects too, so duplicate keys are
detected explicitly. One shared set of good and bad manifests is the
conformance oracle for both the Rust checker and the Python one in the
`bundle` stage, with at least one duplicate-key fixture each for the top
level, `location_classes` and `evaluation` ([CI checks](#ci-checks)).

The `bundle` stage writes it as
`json.dumps(obj, sort_keys=True, indent=2, separators=(",", ": "), ensure_ascii=True) + "\n"`,
so the bytes do not depend on the Python version.

| Key | Type | Meaning | Engine checks |
| --- | --- | --- | --- |
| `format` | integer | Bundle format version, `1` for this page. | supported ([Versioning](#versioning-and-compatibility)) |
| `name` | RFC 1123 label | The model's name, such as `general`. A label in `shrike_ml_model_info`. | shape |
| `version` | `MAJOR.MINOR.PATCH` | The model's version. A label in `shrike_ml_model_info`. | shape |
| `line` | `public` or `private` | Which model line it belongs to (spec 10.5 rule 6). | shape |
| `normaliser_version` | integer | `NORMALISER_VERSION` the training data was normalised with. | equals the engine's |
| `prefilter_version` | integer | The prefilter version the training data was prefiltered with ([Prefilter version](#prefilter-version)). | one the engine supports; the engine applies it |
| `window` | object | `{"bytes": 256, "stride": 192, "max_per_field": 8, "head": 4, "tail": 4}` | equal to these |
| `tokens` | object | `{"vocabulary": 273, "sequence": 257, "location_class_base": 256, "location_class_count": 16, "padding": 272, "location_classes": {"path": 0, ...}}`; `location_classes` maps location kind names to classes 0 to 15. | layout equal to [Tokens](#tokens); every kind the engine knows mapped to its id; no other names |
| `classes` | array of strings | The output classes in output order: `["benign", "sqli", "xss", "cmdi", "traversal", "ssti", "xxe", "other_attack"]`. | equal to this list |
| `thresholds` | object | `low`, `medium`, `high`, each `{"detect": x, "block": y}` (spec 9.4). | below |
| `evaluation` | object | Evaluation results (below). | shape of the required keys only |
| `training_data_manifest_sha256` | 64 lowercase hex | SHA-256 of the bytes of `training/data/manifest.yaml` at `source_commit`. | shape |
| `source_commit` | 40 lowercase hex | The repository commit the pipeline ran from. | shape |
| `parameters` | integer | The model's parameter count (spec 9.2: at most 3,000,000). | shape |
| `licence` | SPDX expression | Licence of the model (weights and bundle). `Apache-2.0` for the public line. | shape |

**Thresholds.** Each is a finite number from 0 to 1. A score at or above a
threshold meets it (spec 9.1). For each sensitivity `detect <= block`, and
from `low` to `medium` to `high` no threshold rises: `low.detect >=
medium.detect >= high.detect` and the same for `block`. Calibration to the
false positive rates of spec 9.4 gives exactly that order, so a bundle that
breaks it is corrupt. (B10) A config's explicit `thresholds` (spec 9.5)
replace the manifest's at runtime; the bundle is checked either way.

**Evaluation.** Rates are fractions from 0 to 1, never percentages; all
numbers are measured on the test set of spec 10.4, through the real engine,
at `medium` sensitivity (spec 11.3), unless the key says otherwise.
Required keys:

| Key | Meaning |
| --- | --- |
| `benign_requests` | Requests in the benign test set. |
| `attack_requests` | Requests in the attack test set. |
| `false_positive_rate` | Benign test requests at or above the `medium` block threshold. |
| `detection_rate` | Attack test requests at or above the `medium` block threshold, all classes. |
| `detection_rate_per_class` | Object: for each attack class with test samples, `{"samples": n, "rate": r}`. |
| `evasion_detection_rate` | The same for the evasion subset. |
| `evasion_requests` | Requests in the evasion subset. |
| `prefilter_cleared_attack_fields` | Fraction of attack fields the prefilter clears. |
| `quantisation_detection_loss` | Detection lost at the `medium` block threshold by quantising (spec 10.2 `export`: at most 0.005). |
| `previous` | `null`, or `{"version": v, "detection_rate_delta": d}`: the previous released model of the same name and line, and this model's detection minus its, at an equal false positive rate (spec 11.3). |
| `gates_passed` | Whether every gate of spec 11.3 passed. Shown as a label of `shrike_ml_model_info` (C8). |

Other keys may be added inside `evaluation` (such as the Core Rule Set
comparison of 11.3) without a format change; the engine ignores them.

## The model (`model.onnx`)

(B7)

An ONNX model (`ModelProto`, IR version 8 or later) that ONNX Runtime with
the CPU provider loads from memory:

| | Name | Element type | Shape |
| --- | --- | --- | --- |
| Input | `tokens` | `int64` | `[batch, 257]` |
| Output | `probabilities` | `float32` | `[batch, 8]` |

- Exactly one graph input that has no initializer, and exactly one output.
  Dimension 0 (`batch`) is symbolic; dimension 1 is fixed (257 and 8). The
  engine feeds 1 to `max_windows` rows (at most 32 by default) in one call.
  Input values are token ids from 0 to 272.
- Row `i` of `probabilities` holds the class probabilities of row `i` of
  `tokens`, in the order of the manifest's `classes`. The softmax is part of
  the graph. A window's score is `1 - probabilities[i][0]` (spec 9.2),
  clamped by the engine to 0..1. A non-finite probability (NaN or
  infinite) is never a score: it fails the golden check at build, and at
  runtime it is an engine error (`engine_error`, spec 3.6), not a verdict.
- A row's output depends on that row only: nothing mixes rows (no batch
  statistics). The golden vector check runs windows in batches, so a model
  that breaks this fails it.
- Operator sets: the default ONNX domain (`""` / `ai.onnx`) only, one opset
  version from 17 to 21. The `export` stage sets one explicit
  `opset_version` rather than the exporter's default. No custom or contrib
  domains (`com.microsoft` included; ONNX Runtime fuses quantised patterns
  itself), no training operators, no control flow (`If`, `Loop`, `Scan`),
  no functions.
- Self-contained: no tensor uses external data. The engine loads the model
  from memory, and a path in it must never make the engine open a file.
- **The engine checks the protobuf before ONNX Runtime sees it.** ONNX
  Runtime's API reports only input and output names, types and shapes, not
  opset imports, node domains, functions or external data locations, and
  the model must be refused before ORT could follow an external data path.
  So the engine first decodes `model.onnx` as a `ModelProto` and checks
  those itself (step 14a below), and only then builds the session (14b).
- Quantisation (spec 9.2, "8-bit quantised"): the weights of every `Conv`,
  `MatMul` and `Gemm` are 8-bit integers, in the QDQ form
  (`QuantizeLinear` / `DequantizeLinear`) or as integer operators of the
  default domain (`ConvInteger`, `MatMulInteger`, `QLinearConv`,
  `QLinearMatMul`). Not 4-bit, which opset 21 allows. Activations may be
  quantised statically or dynamically, or stay float. The input and output
  are not quantised. The `export` stage checks this and the 3,000,000
  parameter limit; the engine does not (B11).
- The engine runs it with one intra-op thread per call (spec 9.2) and its
  own graph optimisation settings. The golden vectors are run on the very
  session that will serve traffic, so the check covers those settings.
- **Session config (2026-12-17, #210).** Every session the engine builds,
  and every session the training pipeline scores with (export's golden
  vectors, calibrate, the golden check), sets these ONNX Runtime session
  config entries and no others:

  | Key | Value | Why |
  | --- | --- | --- |
  | `session.load_model_format` | `ONNX` | Step 14a: never load the bytes as an ORT-format model. |
  | `session.qdq_matmulnbits_accuracy_level` | `1` | Activations stay float (below). |

  With all graph optimisations, ONNX Runtime 1.31.0 fuses a weight
  `DequantizeLinear` and its `MatMul` into `com.microsoft.MatMulNBits`. At
  that kernel's default accuracy level (4) it quantises the activations to
  int8 inside the kernel, with code that differs by CPU class (x86-64 with
  AVX2 only, with AVX-512 VNNI, ARM64): the same window then scores
  differently by machine, and on x86-64 with AVX2 only by batch size too
  (#137). Level 1 asks for float32 explicitly (levels 2 and 3 only set a
  lower minimum precision, which another CPU or version may honour). No
  latency change was measured on ARM64 and on GitHub-hosted x86-64 runners
  (AVX2 only and AVX-512 VNNI) (#212); it is not measured on the spec 11.4
  reference machine yet: the next model's gate run on the reference pair
  measures it.
  The list is `SESSION_CONFIG` in `crates/engine-ml/src/session.rs` and in
  `training/shrike_training/bundlecheck.py`; a test checks they agree.
- **ONNX Runtime version.** W12 pins the `ort` crate with an exact
  requirement (`=`, as it has no stable release) and one ONNX Runtime
  version, which must support the chosen opset: Microsoft's official
  release, fetched with pinned SHA-256 digests by
  `scripts/fetch-onnxruntime` and loaded at run time (release packages ship
  the same build, C9). The Python `onnxruntime` in the training lock file
  is the same ONNX Runtime version; the two change together.

## Golden vectors (`vectors.jsonl`)

(B8, B9)

UTF-8 JSON Lines: one JSON object per line, lines ending in LF, the last
line too, no empty lines, no duplicate keys. At most 10,000 records in all,
and **at least 200 records whose `windows` is not empty** (spec 9.3: "at
least 200 golden inputs with expected class probabilities"; records the
prefilter clears do not count). Each record:

```json
{"id": "sqli-0001", "kind": "query", "label": "sqli", "value_base64": "MScgT1IgMT0xLS0=", "windows": [[0.012, 0.951, 0.011, 0.007, 0.004, 0.006, 0.003, 0.006]]}
```

| Key | Meaning |
| --- | --- |
| `id` | Unique within the file, 1 to 64 bytes of `A-Z a-z 0-9 _ . -`. Named in errors. |
| `label` | One of `classes`: the class of the source record. Informational; the engine does not compare it with the output. |
| `kind` | A location kind name (C5) the engine knows. |
| `value_base64` | The field's decoded bytes, standard base64 with padding (RFC 4648 section 4, as conventions "Binary data"). At most 65,536 bytes decoded. |
| `windows` | The expected output: one array of 8 finite probabilities (manifest `classes` order) per window the engine uses for this value, in window order. Empty when the prefilter clears the value. |

The engine, for each record: applies the bundle's prefilter version to the
record's kind and value; if it
clears it, `windows` must be empty; otherwise it windows the value with the
record's kind (at most 8 windows, [Windowing](#windowing)), and the number
of windows must equal the length of `windows`. It then runs all windows of
all records through the model, in batches of up to 32 windows, records
mixed, and every probability must be finite and within **0.02** of the
expected one: `|actual - expected| <= 0.02` for each class of each window.
One record outside the tolerance fails the build. So one check covers the
prefilter, the windowing, the token mapping, the padding, the class order,
batching and the model's numbers (spec 9.3).

What the `export` stage writes (spec 10.2): the expected probabilities from
running the exported, quantised `model.onnx` in ONNX Runtime with the CPU
provider and the engine's session config ([The model](#the-model-modelonnx)),
one window per call, with windows made by the `shrike-core`
bindings, written as JSON numbers in their shortest round-trip form.

**Both architectures.** Before bundling, `export` runs the golden check
with the same ONNX Runtime version the engine links on **x86-64** (any
x86-64 CPU; the reference machine class of spec 11.4 has AVX2) and on
**ARM64**, and fails if either is outside the tolerance. Kernels differ
between the two, and vectors generated on one architecture must hold on
the other.

Clarification (2026-12-10, team 2; corrected 2026-12-17, #210): this
paragraph first asked for x86-64 "with AVX2 and without VNNI", because
integer kernels differ there (on x86-64 without VNNI, u8s8 kernels can
saturate; use `reduce_range` or s8s8 weights there). ONNX Runtime 1.31.0
has no session option or environment variable that turns its VNNI kernels
off (`session.x64quantprecision` only selects the AVX2 integer path's
precision), so the check cannot be pinned to a non-VNNI path on a VNNI
machine. The models so far quantise weights only (QDQ weights, float
activations). The first version of this clarification said that their
`DequantizeLinear` nodes fold into float weights and no integer kernel
runs. That was wrong: at the engine's optimisation level, ONNX Runtime
fuses them into `MatMulNBits`, which ran on int8 activations by default.
On general 0.6.0 that moved probabilities by up to 0.0135 from the float
graph, and the int8 code differs by CPU class. Since the session config
above (accuracy level 1), their activations stay float: within 1e-6 of
the unoptimised float graph (a test checks this on a full-size model with
random weights), and the CPU's VNNI support does not change their outputs. The machine's CPU flags
are recorded with each check (`WORK/verify/<arch>.json`). A model with
quantised activations in the graph must run the x86-64 check on a CPU
without VNNI as well.

Bundles exported before the session config (general 0.6.0 and earlier)
have vectors computed on int8 activations. Measured on ARM64 against their
own vectors under the session config (#212): 0.2.0 worst 0.0129, 0.3.0
0.0120, 0.4.0 0.0162, 0.5.0 0.0135, 0.6.0 0.0135, all within 0.02 (as
built, all were within 6e-6). 0.1.0 and the x86-64 numbers are not
measured; a bundle that exceeds 0.02 on some machine fails the golden
check and the engine refuses to load it. Their scores move by up to these
amounts, so they are not re-released with the session config; the next
export computes its vectors and calibrates under the pinned setting.

The set must contain:

- at least 200 records whose `windows` is not empty;
- at least 10 records for each class in `classes` (by `label`);
- at least one record for each location kind;
- at least 20 records with more than one window, and at least 5 whose
  value is longer than 1600 bytes (more than 8 windows, so head and tail
  selection is checked);
- at least 5 records the prefilter clears;
- at most 4096 windows in total, so the check stays fast (a fraction of a
  second) at every build.

Values come from sources whose manifest entry has `public_model: true`, or
from synthetic values the stage generates, **in both model lines**: never
from live traffic or anything derived from it. (B9, confirmed by the
product owner on 2026-12-10.) Vectors exist to prove that runtime and
training agree, which public and synthetic values do fully, and a bundle
without live content can
be handled like any other artifact (backups, support dumps).

## Model card (`MODEL_CARD.md`)

UTF-8 Markdown, not empty. The engine checks only that it is present,
valid UTF-8 and within its size limit. The `bundle` stage writes it from a
template, with these second-level headings, in this order, after a title
line `# <name> <version>`:

| Heading | Content |
| --- | --- |
| `## Summary` | Name, version, line, bundle format, source commit. Not the bundle's digest, which cannot be inside the bundle; release notes carry it. |
| `## Intended use` | General attack classifier, tier 1, CPU; detect mode first (spec 9.4). |
| `## Training data` | Every training source with its licence and its `attribution` (data README), the training data manifest hash, and for the public line the statement that it is trained only on public and synthetic data (spec 10.5 rule 6). |
| `## Evaluation` | The numbers of `evaluation` and each gate of spec 11.3 with pass or fail; the test sets and their sizes; whether the false positive rate was measured on proxy benign data (plan risk table); the Core Rule Set comparison (spec 11.3). |
| `## Thresholds` | The six thresholds and the false positive rates they were calibrated to (spec 9.4), with the plain-language note of spec 9.4. |
| `## Known weaknesses` | Classes and encodings with weak detection, the unscored middle of long fields, anything the evaluation found. |
| `## Licence` | The model's licence and the data attributions it carries. |

The `bundle` stage fails if a heading is missing, or if the card holds a
timestamp, host name or local path ([Tar layout](#tar-layout)).

## What the engine checks on build

When `EngineFactory::build` gets a config whose `model` names a bundle, it
runs these checks in this order and stops at the first failure. Any failure
fails the build (spec 4.1 rule 2, 9.3), so the running instance stays.

| Step | Check | Code |
| --- | --- | --- |
| 1 | The artifact store opens the reference (it exists and matches its digest). | `bundle.artifact` |
| 2 | The bundle is at most 64 MiB. | `bundle.size` |
| 3 | Tar rules 1 to 4: entry types, names, order, count, checksums, sizes, padding, end of archive. | `bundle.tar` |
| 4 | Each file is within its size limit. | `bundle.size` |
| 5 | `manifest.json` is UTF-8 JSON without duplicate keys, and passes checks equivalent to the schema (no unknown keys outside `evaluation`), except the schema's `const` values, which steps 6 to 11 check with their own codes. A threshold outside 0..1 fails here. | `bundle.manifest` |
| 6 | `format` is one the engine supports (1). | `bundle.format` |
| 7 | `normaliser_version` equals `NORMALISER_VERSION`. | `bundle.normaliser_version` |
| 8 | `prefilter_version` is a version the engine supports (`Prefilter::ALL`: 1 and 2). The instance applies that version to the golden vectors (step 16) and to all traffic it scores. | `bundle.prefilter_version` |
| 9 | `window` equals the fixed parameters. | `bundle.window` |
| 10 | `tokens` equals the token layout; `location_classes` maps every kind the engine knows to its id and names no other kind. | `bundle.tokens` |
| 11 | `classes` equals the fixed class list. | `bundle.classes` |
| 12 | Thresholds are ordered (B10); step 5 already checked that each is a number from 0 to 1. | `bundle.thresholds` |
| 13 | `MODEL_CARD.md` is non-empty UTF-8. | `bundle.model_card` |
| 14a | `model.onnx` decodes as a `ModelProto`, before any ONNX Runtime call: IR version 8 or later; `opset_import` holds only the default domain (`""` or `ai.onnx`), at one version from 17 to 21; every node's domain is the default one; no `If`, `Loop` or `Scan` node; no `functions`; no tensor with external data or `data_location` `EXTERNAL` among initializers, sparse initializers or attribute tensors; no graph-valued attribute (`g`, `graphs`) on any node; no `training_info`; no `metadata_props` entry with key `ort_config` (ONNX Runtime can read session options from it); no singular field that these checks read occurs twice (a protobuf parser merges repeated singular messages, so ONNX Runtime would see fields the checks did not). ONNX Runtime then loads the bytes in the ONNX format only (`session.load_model_format` = `ONNX`), never as an ORT-format model. | `bundle.model` |
| 14b | ONNX Runtime builds a session from the bytes in memory; exactly one input `tokens` (int64, `[symbolic, 257]`) and one output `probabilities` (float32, `[symbolic, 8]`). | `bundle.model` |
| 15 | `vectors.jsonl` parses, without duplicate keys; every record is valid, with at most 8 windows and on a line of at most 128 KiB; ids are unique; at most 10,000 records; at least 200 with non-empty `windows`. | `bundle.vectors` |
| 16 | Every record's prefilter result (of the bundle's prefilter version) and window count match, and every probability is finite and within 0.02, on every session the instance will serve traffic with. | `bundle.golden` |

After step 16 the instance drops the bundle bytes ([Tar layout](#tar-layout),
memory).

The engine does not check `evaluation` values, `gates_passed`,
`parameters`, `licence` beyond their shape, or the quantisation of the
graph. Spec 9.3 lists what the engine must refuse; the release gates are
the release process's job (W13), and an operator may load a private or
experimental model that misses a gate. (B11) The engine logs the manifest's
`name`, `version`, `line`, `gates_passed`, `prefilter_version` and the digest at info level when
an instance becomes active, and exports `gates_passed` (and the bundle's
`prefilter_version`) as labels of `shrike_ml_model_info` (C8), so an operator or the control plane can alert
on `shrike_ml_model_info{gates_passed="false"} == 1`. There is no admin API
field, config knob or health state for it: a model that misses a gate is
not degraded.

### Error codes

(B12)

A failure is a `ConfigError` with one issue at path `/model` (C1 point 18:
paths are relative to the engine config's `spec`). Its message starts with
the code from the table, a colon and a space, then one sentence of detail
that names what failed, for example:

- `bundle.normaliser_version: bundle was trained with normaliser version 1, this engine has 2`
- `bundle.tar: entry 2 is "./model.onnx", expected "model.onnx"`
- `bundle.manifest: /thresholds/medium/block: 1.2 is greater than 1`
- `bundle.model: opset_import names domain "com.microsoft"`
- `bundle.golden: vector "sqli-0007" window 1 class "sqli": expected 0.931, got 0.902 (tolerance 0.02); 3 of 214 vectors failed`

The codes are stable: tests, the admin API's 422 response and operators
may rely on them; the detail text is not stable. `bundle.artifact` keeps
the artifact store's message after the code. The message is bounded to 512
bytes; it never contains model or vector bytes beyond ids and numbers.

## Format 2 (field-aware input)

Added with [field-aware-input.md](../ml/field-aware-input.md), only if its
arm N1 passes. The engine supports formats 1 and 2. A format 1 bundle (every
released bundle) loads and scores exactly as described above; there is no
configuration knob. Format 2 changes only what this table lists:

| Item | Format 1 | Format 2 |
| --- | --- | --- |
| B4 sequence | 257 tokens: class token, value bytes, right padding | 290 tokens: class token, name slot (32, left-padded), separator 273, value bytes, right padding |
| B7 model input | `tokens` int64 `[batch, 257]`, ids 0 to 272 | `tokens` int64 `[batch, 290]`, ids 0 to 273. Output, opset and domain rules are unchanged. |
| Tokens | vocabulary 273; padding 272 | vocabulary 274; padding 272; separator 273; the name slot uses byte tokens 0 to 255 and padding |
| B8 golden vector | `id`, `kind`, `label`, `value_base64`, `windows` | adds `name_base64`, the field's C5 name before truncation and lowercasing, at most 1,024 bytes decoded. It is required for every record; an empty string means an empty name. |
| Manifest `format` | `1` | `2` |
| Manifest `tokens` | as in [Manifest](#manifest-manifestjson) | adds `"separator": 273` and `"name_slot": 32`; `"vocabulary": 274`, `"sequence": 290` |
| `manifest.schema.json` | `format` 1; `tokens` without `separator` and `name_slot` | `format` enum [1, 2]; if format = 2, `tokens` requires `separator` (273) and `name_slot` (32); format 1 forbids both |
| Load check 6 (`bundle.format`) | format is one the engine supports | the engine supports 1 and 2 |
| Load check 10 (`bundle.tokens`) | `tokens` equals the token layout | `tokens` equals the token layout of the bundle's format |
| Load check 15 (`bundle.vectors`) | record schema | per format: format 2 records need `name_base64`, format 1 records must not have it |
| Load check 16 (`bundle.golden`) | windows and probabilities per record | the same, each record's windows built with its name |

**Name slot.** `NameSlot::new(kind, name)` in `shrike-core` (C5), the one
implementation that the engine, check 16 and the Python binding all use:
- `query`, `form`, `cookie`, `multipart`, `multipart_filename` and `json`
  (the full C5 path) use the name's bytes as they are;
- `header` names are ASCII-lowercased;
- `path`, `body_raw` and the name kinds get an empty slot;
- a name over 32 bytes keeps its last 32 bytes, after lowercasing, cut on
  bytes.

**Golden vectors.** Beyond the 200 records with windows, a format 2 file
holds records with:
- a name longer than 32 bytes;
- a name kind (empty slot);
- `path` and `body_raw` (empty slot);
- a header name with upper-case letters;
- a JSON path with an array index and a key containing `.`;
- a name with bytes that are not UTF-8;
- the same value under two names whose scores differ.

B9 also covers names: like values, the names of golden vectors never come
from live traffic.

**Score cache.** A format 2 instance keys the spec 9.1 cache by the location
class, the 32-byte name slot (after the cut and lowercasing) and the hash of
the decoded value. That is exactly its model input, so two names that share
their last 32 bytes share an entry, correctly. A format 1 instance keeps
today's cache key.

## Versioning and compatibility

- **`format`** is raised for any change the engine must understand that no
  other version field carries: the tar
  layout, a manifest key the engine reads or its meaning, the token layout,
  the windowing algorithm or its parameters, the model's inputs and
  outputs, the golden vector record or check. An engine supports a set of
  formats and refuses others with `bundle.format`; a newer engine keeps
  supporting older formats as long as it can interpret them exactly, and
  says in its README which formats it supports. Not format changes: adding
  a key inside `evaluation`, and a new location kind with an id of at
  most 15 (classes 14 and 15, [Tokens](#tokens)), which raises
  `NORMALISER_VERSION` only. A 17th kind is a format change.
- **`normaliser_version`** must equal the engine's. Raising it makes every
  existing bundle unloadable until a model is retrained, so a daemon
  release that raises it ships a retrained built-in bundle with it.
- **`prefilter_version`** is its own compatibility axis, like
  `normaliser_version`: a change to which fields the prefilter clears is a
  new prefilter version, not a new `format` (an engine that does not know
  the version refuses the bundle at step 8). It must be one the engine
  supports. A new prefilter
  version is added next to the old ones, so released bundles keep loading
  and keep their prefilter; only bundles trained after it use it. A version
  is removed only when no supported bundle uses it, and removing one is a
  breaking change for bundles of that version.
- **`version`** is the model's own version and is informational to the
  engine. The training team raises MAJOR for a change of architecture,
  class list or format, MINOR for a retrain, PATCH for a recalibration of
  the same `model.onnx`.
- **`name`** is informational. It does not have to equal a `builtin:` name;
  the built-in general model is named `general` (W13, C9).

## The `bundle` stage

The `bundle` stage of W11 (spec 10.2) builds the archive from the outputs
of the earlier stages, and fails rather than write a bundle that this page
does not allow. In particular it:

- refuses to run from a working tree with uncommitted changes, since
  `source_commit` must name the code that ran;
- runs every check of [What the engine checks](#what-the-engine-checks-on-build)
  that does not need the Rust engine (tar, sizes, manifest, thresholds,
  vectors shape and coverage, model card headings, ONNX protobuf and I/O);
- for the public line, refuses to run when any training input is not
  `public_model: true` (data README, "What the pipeline must enforce");
- writes the bundle canonically ([Tar layout](#tar-layout),
  [Manifest](#manifest-manifestjson)): identical inputs give identical
  bytes.

## CI checks

Obligations of W11 and W12, so that the Rust and Python sides cannot drift:

| # | Check | Owner |
| --- | --- | --- |
| a | The example manifest validates against the schema, in `scripts/check`. | W11 |
| b | A committed tiny CI bundle (under 1 MiB, at least 200 vectors with windows) and negative fixtures, one per error code, plus the good and bad manifests of [Manifest](#manifest-manifestjson) (duplicate keys included), all made by one script. The Rust loader and the Python checker agree on accept or reject, and on the code, for every fixture. | W11 (fixtures, Python), W12 (Rust) |
| c | The `bundle` stage builds the tiny bundle twice: byte-identical output, same SHA-256. | W11 |
| d | The golden check runs on both CI architectures (`ubuntu-24.04`, `ubuntu-24.04-arm`). | W12 |
| e | A sync test: the names and ids of `LocationKind::ALL` equal the schema's required `location_classes`. | W12 |
| f | The model card template has every required heading ([Model card](#model-card-model_cardmd)). | W11 |

## Spec ambiguities and how this page reads them

1. "A sequence of up to 257 tokens" (9.2): the input is always 257 tokens,
   padded on the right (B4). A variable length would make a window's score
   depend on its batch.
2. 16 location class tokens for 14 kinds (9.2, 3.2): class equals kind id,
   two reserved for future kinds (B3).
3. How the last window and "the first 4 and the last 4" are cut (9.1): on
   the stride grid, counting windows (B5).
4. "Prefilter version" (9.3) is not defined in the spec: an integer,
   version 1 is the 9.1 rule exactly (B6). Version 2 diverges from 9.1 and
   9.3 (see "Divergences from the spec").
5. What a golden input is (9.3): a field, not a token sequence and not a
   whole request, so that the check also covers the prefilter and the
   windowing; the normaliser has its own golden vectors (C5) (B8). The 200
   count is of inputs with expected probabilities, so cleared records do
   not count.
6. "Within 0.02" (9.3): absolute difference, per class probability, per
   window (B8).
7. "Hash of the training data manifest" (9.3): SHA-256 of the manifest
   file's bytes. It pins the list of sources, not the contents of local
   and live sources, which are not in the repository.
8. "Evaluation metrics" (9.3): the 11.3 gate numbers as fractions, with
   room for more.
9. Whether the engine checks the gates or the 9.2 constraints on load:
   no (B11); spec 9.3 lists the load checks.

## Decisions from the review

The consumer leads (teams 1, 3 and 5) reviewed PR #91 and approved with
changes; the team 2 lead decided:

1. **No class grouping:** class = kind id (spec 3.2), so the cache key, the
   bindings and the golden tests share one table.
2. **New location kinds** do not change the format while their ids are at
   most 15: the kind map accepts any kind name with a class from 0 to 15,
   and the engine requires every kind it knows (B3). A 17th kind is a
   format change.
3. **Model check in two steps:** the protobuf (opsets, domains, functions,
   control flow, external data) before any ONNX Runtime session, then the
   session and I/O (14a, 14b).
4. **Golden count:** at least 200 records with non-empty `windows`.
5. **Limits confirmed:** 64 MiB per bundle, 32 MiB for `model.onnx`.
6. **Opset:** `export` sets one explicit opset from 17 to 21; W12 pins
   `ort` with `=`; training uses the same ONNX Runtime version.
7. **Gates:** a bundle that missed a gate loads; `gates_passed` is a label
   of `shrike_ml_model_info` (C8), with no API field and no knob.
8. **Reproducibility** is promised for the `bundle` stage only; the tar
   writer and the JSON form are pinned; `export` checks the vectors on
   x86-64 and ARM64 (the x86-64 wording was clarified on 2026-12-10, see
   "Both architectures").
9. Smaller points: tar checksum, name and length wording; non-finite
   probabilities fail; checks equivalent to the schema with shared
   fixtures and explicit duplicate-key detection; the instance drops the
   bundle bytes after build; CI checks (a) to (f).

## Open questions

None. The product owner confirmed B9 (no live-derived golden vectors in
either model line) on 2026-12-10.

## Changing this contract

A change needs approval from the leads of every team that depends on this
page: team 2 (owner), team 1 (the loader, the prefilter and the windowing),
team 3 (artifact upload, `shrike_ml_model_info`) and team 5 (the built-in
bundle in the packages); the team that proposes a change counts as
approving it. A change that the engine must understand raises `format`,
unless a version field carries it (`normaliser_version`,
`prefilter_version`; [Versioning and
compatibility](#versioning-and-compatibility)). The JSON Schema and the
example change together with this page.
