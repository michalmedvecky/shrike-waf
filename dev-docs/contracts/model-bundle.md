# C6: model bundle format `.swm`

Status: **draft** for P4 (work packages W11 #29, W12 #30). Owner: team 2.
Consumers: team 1 (the loader in the ML engine runtime, prefilter and
windowing in `shrike-core`, issue #88), team 3 (artifact upload and the
`shrike_ml_model_info` labels it shows), team 5 (packages ship the built-in
bundle, C9). It needs approval from those leads before it counts as a
contract.

Spec sections 9.1 to 9.4 are the source. This page fixes the bytes of a
bundle, what the `bundle` stage of the training pipeline (W11, spec 10.2)
writes, and exactly what the engine checks when it builds an instance from
one (W12, spec 9.3, 4.1 rule 2). Artifacts, their storage and their digests
are spec 6.6 and C1 (`ArtifactStore`, `Sha256Digest`,
[core.md](core.md)); location kinds and their ids are C1 and C5
([normaliser.md](normaliser.md)); the engine config is C4 and spec 9.5.

Files next to this page:

- [`model-bundle/manifest.schema.json`](model-bundle/manifest.schema.json):
  JSON Schema (2020-12) of `manifest.json`, format 1.
- [`model-bundle/manifest.example.json`](model-bundle/manifest.example.json):
  a valid example. Its numbers are made up.

## Choices to confirm

Each **gap fill** adds something the spec does not say. They bind W11 and
W12 as written until the consumer leads approve or change them.

| # | Gap fill | Section |
| --- | --- | --- |
| B1 | Plain ustar tar, four regular files in a fixed order, nothing else; read in memory, never extracted. | [Tar layout](#tar-layout) |
| B2 | Size limits per file and for the bundle (64 MiB). | [Tar layout](#tar-layout) |
| B3 | Location class = location kind id, token `256 + id`; classes 14 and 15 reserved and never emitted. | [Tokens](#tokens) |
| B4 | Every window is exactly 257 tokens: the class token, the bytes, then padding on the right. | [Tokens](#tokens) |
| B5 | Windows start every 192 bytes; the last one may be shorter than 256; "first 4 and last 4" counts windows. | [Windowing](#windowing) |
| B6 | `PREFILTER_VERSION` 1 is the spec 9.1 rule on decoded bytes, nothing more. | [Prefilter version](#prefilter-version) |
| B7 | Model I/O: one input `tokens` (int64, `[batch, 257]`), one output `probabilities` (float32, `[batch, 8]`), opset 17 to 21, default domain only, no external data. | [The model](#the-model-modelonnx) |
| B8 | A golden vector is one field (kind and decoded value) with the expected probabilities of each of its windows; the tolerance is absolute, per class, per window. | [Golden vectors](#golden-vectors-vectorsjsonl) |
| B9 | Golden vector values never come from live traffic, in either model line. | [Golden vectors](#golden-vectors-vectorsjsonl) |
| B10 | Thresholds must satisfy `detect <= block`, and get no lower from `low` to `high`. | [Manifest](#manifest-manifestjson) |
| B11 | The engine does not check the evaluation metrics or the release gates; the release process does (W13). | [What the engine checks](#what-the-engine-checks-on-build) |
| B12 | Stable error codes in the `ConfigError` message. | [Error codes](#error-codes) |

**Divergences from the spec: none.** The open questions at the end are
points where the spec could be read either way and the answer changes
behaviour; the draft takes the reading listed there.

## Digest

A bundle is an artifact (spec 6.6). Its digest is the **SHA-256 of the whole
`.swm` file, byte for byte**, written `sha256:<64 lowercase hex digits>`. It
is the value an engine config names (`model: sha256:<digest>`, spec 9.5),
the `digest` of the admin API's `Artifact`, and the `digest` label of
`shrike_ml_model_info` (spec 9.6). For a `builtin:` bundle the expected
digest comes from the list installed with the packages (C1
`ArtifactStore`).

The artifact store verifies the digest before the engine sees the bytes, so
the engine does not hash the bundle again. The bundle does not contain its
own digest (it cannot), and nothing inside it is hashed separately: the
file digest covers every byte, padding and tar headers included.

Because the digest covers the tar headers, the `bundle` stage writes them
canonically (below), so that `make model` run twice on the same inputs
gives the same digest.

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
A model within spec 9.2 (3 million parameters, 8-bit) is a few MiB; the
limits leave room without letting one artifact take a large share of the
300 MB memory gate (spec 11.4), since the engine holds the bundle in memory.

Rules, all checked by the engine:

1. Every entry is a regular file: type flag `0`. No directories, hard or
   symbolic links, devices, FIFOs, pax extended headers (`x`, `g`), GNU
   long-name entries (`L`, `K`), sparse files or any other type.
2. Names are exactly the four above: no `./` prefix, no directory part, an
   empty ustar `prefix` field, no other entries, no duplicates, and the
   order above. So no name can point outside the bundle, and the engine can
   read and check the manifest before it touches anything else.
3. Header checksums are valid; sizes are octal as ustar defines; each file's
   data is padded with zero bytes to a 512-byte boundary.
4. The archive ends with at least two 512-byte zero blocks. Anything after
   the last entry is zero bytes (tar tools pad to a record size, such as
   10240 bytes); a non-zero byte there is an error.
5. Mode, owner, group, user and group names and mtime are not checked.

The engine reads the bundle from the bytes the artifact store returns and
never writes it, or any part of it, to disk.

What the `bundle` stage writes, so that the digest is reproducible: the
four files in the order above, ustar headers with mode `0644`, uid and gid
`0`, empty user and group names, mtime `0`, and zero padding to a multiple
of 10240 bytes (Python's `tarfile` with `format=tarfile.USTAR_FORMAT` does
this when given those values).

## Tokens

(B3, B4)

The model's vocabulary has 273 tokens (spec 9.2):

| Token ids | Meaning |
| --- | --- |
| 0 to 255 | The byte with that value. |
| 256 to 271 | Location class `c` is token `256 + c`, for `c` from 0 to 15. |
| 272 | Padding. |

**Location class.** In format 1 the location class of a field is the id of
its location kind (C1, C5), so the 14 kinds map one to one:

| Class | Token | Kind | Class | Token | Kind |
| --- | --- | --- | --- | --- | --- |
| 0 | 256 | `path` | 7 | 263 | `json` |
| 1 | 257 | `query` | 8 | 264 | `json_name` |
| 2 | 258 | `query_name` | 9 | 265 | `multipart` |
| 3 | 259 | `header` | 10 | 266 | `body_raw` |
| 4 | 260 | `cookie` | 11 | 267 | `cookie_name` |
| 5 | 261 | `form` | 12 | 268 | `multipart_name` |
| 6 | 262 | `form_name` | 13 | 269 | `multipart_filename` |

Classes 14 and 15 (tokens 270, 271) are reserved for future kinds and never
appear in an input in format 1. This follows spec 3.2 ("each kind has a
numeric id, shared with the model's location tokens"). A new kind changes
the normaliser's output, so it raises `NORMALISER_VERSION`, and every
existing bundle is refused anyway (spec 9.3). The manifest repeats the
mapping (`tokens.location_classes`) so that a bundle states what it was
trained with; the engine checks that it equals the table above.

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
did not clear it. With `L` the length in bytes (`L >= 1`, since an empty
value is always cleared):

1. The windows of the field are `w_i = decoded[192 * i .. min(192 * i + 256, L)]`
   for `i = 0 .. n-1`, where `n = 1` when `L <= 256`, else
   `n = 1 + ceil((L - 256) / 192)`. So consecutive windows overlap by 64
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

The implementation is one function in `shrike-core`, used by the engine and
exposed through the Python bindings for the training pipeline (spec 10.1,
issue #88).

## Prefilter version

(B6)

`PREFILTER_VERSION` is an integer constant in `shrike-core`, next to
`NORMALISER_VERSION`, and exposed by the Python bindings. It is raised on any
change to which fields the prefilter clears. A bundle records the version
its training data was prefiltered with, and the engine refuses a bundle
whose version differs from its own (spec 9.3).

**Version 1** is spec 9.1 step 2, applied to a field's decoded bytes `v`:
the field is cleared, and not scored, if and only if

- `v` is empty, or
- `v` is at most 256 bytes long, every byte of `v` is an ASCII letter
  (`A-Z`, `a-z`), an ASCII digit or one of `_ - . , @ :` (0x5F, 0x2D, 0x2E,
  0x2C, 0x40, 0x3A), and `v` does not contain the two bytes `..`.

The rule does not look at the kind or the name. "Values with whitespace are
always scored" follows from the byte set, which has no whitespace. Bytes at
or above 0x80 are never in the set.

## Manifest (`manifest.json`)

UTF-8 without a byte order mark, one JSON object (RFC 8259), no duplicate
keys. The schema is
[`model-bundle/manifest.schema.json`](model-bundle/manifest.schema.json);
the engine refuses unknown keys everywhere except inside `evaluation`. The
`bundle` stage writes it with sorted keys, two-space indentation and a final
newline.

| Key | Type | Meaning | Engine checks |
| --- | --- | --- | --- |
| `format` | integer | Bundle format version, `1` for this page. | supported ([Versioning](#versioning-and-compatibility)) |
| `name` | RFC 1123 label | The model's name, such as `general`. A label in `shrike_ml_model_info`. | shape |
| `version` | `MAJOR.MINOR.PATCH` | The model's version. A label in `shrike_ml_model_info`. | shape |
| `line` | `public` or `private` | Which model line it belongs to (spec 10.5 rule 6). | shape |
| `normaliser_version` | integer | `NORMALISER_VERSION` the training data was normalised with. | equals the engine's |
| `prefilter_version` | integer | `PREFILTER_VERSION` the training data was prefiltered with. | equals the engine's |
| `window` | object | `{"bytes": 256, "stride": 192, "max_per_field": 8, "head": 4, "tail": 4}` | equal to these |
| `tokens` | object | `{"vocabulary": 273, "sequence": 257, "location_class_base": 256, "location_class_count": 16, "padding": 272, "location_classes": {"path": 0, ...}}`; `location_classes` maps every location kind name to its class. | equal to [Tokens](#tokens), for exactly the engine's kinds |
| `classes` | array of strings | The output classes in output order: `["benign", "sqli", "xss", "cmdi", "traversal", "ssti", "xxe", "other_attack"]`. | equal to this list |
| `thresholds` | object | `low`, `medium`, `high`, each `{"detect": x, "block": y}` (spec 9.4). | below |
| `evaluation` | object | Evaluation results (below). | shape of the required keys only |
| `training_data_manifest_sha256` | 64 lowercase hex | SHA-256 of the bytes of `training/data/manifest.yaml` at `source_commit`. | shape |
| `source_commit` | 40 lowercase hex | The repository commit the pipeline ran from. | shape |
| `parameters` | integer | The model's parameter count (spec 9.2: at most 3,000,000). | shape |
| `licence` | SPDX expression | Licence of the model (weights and bundle). `Apache-2.0` for the public line. | shape |

**Thresholds.** Each is a number from 0 to 1. A score at or above a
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
| `gates_passed` | Whether every gate of spec 11.3 passed. |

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
  `batch` is a symbolic dimension: the engine feeds 1 to `max_windows`
  rows (at most 32 by default) in one call. Input values are token ids from
  0 to 272.
- Row `i` of `probabilities` holds the class probabilities of row `i` of
  `tokens`, in the order of the manifest's `classes`. The softmax is part of
  the graph. A window's score is `1 - probabilities[i][0]` (spec 9.2),
  clamped by the engine to 0..1.
- A row's output depends on that row only: nothing mixes rows (no batch
  statistics). The golden vector check runs windows in batches, so a model
  that breaks this fails it.
- Operator sets: the default ONNX domain (`""` / `ai.onnx`) only, version 17
  to 21. No custom or contrib domains (`com.microsoft` included; ONNX
  Runtime fuses quantised patterns itself), no training operators, no
  control flow (`If`, `Loop`, `Scan`), no functions.
- Self-contained: no tensor uses external data. The engine loads the model
  from memory, so external data could not be found, and a path in it must
  never make the engine open a file.
- Quantisation (spec 9.2, "8-bit quantised"): the weights of every `Conv`,
  `MatMul` and `Gemm` are 8-bit integers, in the QDQ form
  (`QuantizeLinear` / `DequantizeLinear`) or as integer operators of the
  default domain (`ConvInteger`, `MatMulInteger`, `QLinearConv`,
  `QLinearMatMul`). Activations may be quantised statically or dynamically,
  or stay float. The input and output are not quantised. The `export`
  stage checks this and the 3,000,000 parameter limit; the engine does not
  (B11).
- The engine runs it with one intra-op thread per call (spec 9.2) and its
  own graph optimisation settings. The golden vectors are run on the very
  session that will serve traffic, so the check covers those settings.

## Golden vectors (`vectors.jsonl`)

(B8, B9)

UTF-8 JSON Lines: one JSON object per line, lines ending in LF, the last
line too, no empty lines. At least **200** and at most 10,000 records. Each
record:

```json
{"id": "sqli-0001", "label": "sqli", "kind": "query", "value_base64": "MScgT1IgMT0xLS0=", "windows": [[0.012, 0.951, 0.011, 0.007, 0.004, 0.006, 0.003, 0.006]]}
```

| Key | Meaning |
| --- | --- |
| `id` | Unique within the file, 1 to 64 bytes of `A-Z a-z 0-9 _ . -`. Named in errors. |
| `label` | One of `classes`: the class of the source record. Informational; the engine does not compare it with the output. |
| `kind` | A location kind name (C5). |
| `value_base64` | The field's decoded bytes, standard base64 with padding (RFC 4648 section 4, as conventions "Binary data"). At most 65,536 bytes decoded. |
| `windows` | The expected output: one array of 8 probabilities (manifest `classes` order) per window the engine uses for this value, in window order. Empty when the prefilter clears the value. |

The engine, for each record: applies its prefilter to the value; if it
clears it, `windows` must be empty; otherwise it windows the value with the
record's kind (at most 8 windows, [Windowing](#windowing)), and the number
of windows must equal the length of `windows`. It then runs all windows of
all records through the model, in batches of up to 32 windows, records
mixed, and every probability must be within **0.02** of the expected one:
`|actual - expected| <= 0.02` for each class of each window. One record
outside the tolerance fails the build. So one check covers the prefilter,
the windowing, the token mapping, the padding, the class order, batching
and the model's numbers (spec 9.3).

What the `export` stage writes (spec 10.2): the expected probabilities from
running the exported, quantised `model.onnx` in ONNX Runtime with the CPU
provider, one window per call, with windows made by the `shrike-core`
bindings, written as JSON numbers in their shortest round-trip form. The
set must contain:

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
from live traffic or anything derived from it (spec 10.5 rule 2; the
private bundle is copied between instances, and vectors are request
content). (B9)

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

The `bundle` stage fails if a heading is missing. A W11 test checks the
committed template.

## What the engine checks on build

When `EngineFactory::build` gets a config whose `model` names a bundle, it
runs these checks in this order and stops at the first failure. Any failure
fails the build (spec 4.1 rule 2, 9.3), so the running instance stays.

| Step | Check | Code |
| --- | --- | --- |
| 1 | The artifact store opens the reference (it exists and matches its digest). | `bundle.artifact` |
| 2 | The bundle is at most 64 MiB. | `bundle.size` |
| 3 | Tar rules 1 to 4: entry types, names, order, count, checksums, padding, end of archive. | `bundle.tar` |
| 4 | Each file is within its size limit. | `bundle.size` |
| 5 | `manifest.json` is UTF-8 JSON, matches the schema and has no unknown keys outside `evaluation`. | `bundle.manifest` |
| 6 | `format` is one the engine supports (1). | `bundle.format` |
| 7 | `normaliser_version` equals `NORMALISER_VERSION`. | `bundle.normaliser_version` |
| 8 | `prefilter_version` equals `PREFILTER_VERSION`. | `bundle.prefilter_version` |
| 9 | `window` equals the fixed parameters. | `bundle.window` |
| 10 | `tokens` equals the token layout, and `location_classes` maps exactly the engine's location kinds to their ids. | `bundle.tokens` |
| 11 | `classes` equals the fixed class list. | `bundle.classes` |
| 12 | Thresholds are within 0..1 and ordered (B10). | `bundle.thresholds` |
| 13 | `MODEL_CARD.md` is non-empty UTF-8. | `bundle.model_card` |
| 14 | ONNX Runtime builds a session from `model.onnx` in memory; the input and output names, element types and shapes are as specified; no external data; opset and domains as specified. | `bundle.model` |
| 15 | `vectors.jsonl` parses, every record is valid, ids are unique, at least 200 records, at most 10,000. | `bundle.vectors` |
| 16 | Every record's prefilter result and window count match, and every probability is within 0.02. | `bundle.golden` |

The engine does not check `evaluation` values, `gates_passed`,
`parameters`, `licence` beyond their shape, or the quantisation of the
graph. Spec 9.3 lists what the engine must refuse; the release gates are
the release process's job (W13), and an operator may load a private or
experimental model that misses a gate. (B11) The engine logs the manifest's
`name`, `version`, `line`, `gates_passed` and the digest at info level when
an instance becomes active.

### Error codes

(B12)

A failure is a `ConfigError` with one issue at path `/model` (C1 point 18:
paths are relative to the engine config's `spec`). Its message starts with
the code from the table, a colon and a space, then one sentence of detail
that names what failed, for example:

- `bundle.normaliser_version: bundle was trained with normaliser version 1, this engine has 2`
- `bundle.tar: entry 2 is "./model.onnx", expected "model.onnx"`
- `bundle.manifest: /thresholds/medium/block: 1.2 is greater than 1`
- `bundle.golden: vector "sqli-0007" window 1 class "sqli": expected 0.931, got 0.902 (tolerance 0.02); 3 of 214 vectors failed`

The codes are stable: tests, the admin API's 422 response and operators
may rely on them; the detail text is not stable. `bundle.artifact` keeps
the artifact store's message after the code. The message is bounded to 512
bytes; it never contains model or vector bytes beyond ids and numbers.

## Versioning and compatibility

- **`format`** is raised for any change the engine must understand: the tar
  layout, a manifest key the engine reads or its meaning, the token layout,
  the windowing algorithm or its parameters, the model's inputs and
  outputs, the golden vector record or check. An engine supports a set of
  formats and refuses others with `bundle.format`; a newer engine keeps
  supporting older formats as long as it can interpret them exactly, and
  says in its README which formats it supports. Adding a key inside
  `evaluation` is not a format change.
- **`normaliser_version`** and **`prefilter_version`** must equal the
  engine's. Raising either one makes every existing bundle unloadable until
  a model is retrained, so a daemon release that raises one ships a
  retrained built-in bundle with it.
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
  that does not need the Rust engine (tar, sizes, schema, thresholds,
  vectors shape and coverage, model card headings, ONNX I/O and opset), and
  CI runs the Rust engine's loader on the tiny CI bundle;
- for the public line, refuses to run when any training input is not
  `public_model: true` (data README, "What the pipeline must enforce");
- writes the bundle canonically ([Tar layout](#tar-layout)), so two runs
  on the same inputs give the same digest.

## Spec ambiguities and how this page reads them

1. "A sequence of up to 257 tokens" (9.2): the input is always 257 tokens,
   padded on the right (B4). A variable length would make a window's score
   depend on its batch.
2. 16 location class tokens for 14 kinds (9.2, 3.2): class equals kind id,
   two reserved (B3). See question 1.
3. How the last window and "the first 4 and the last 4" are cut (9.1): on
   the stride grid, counting windows (B5).
4. "Prefilter version" (9.3) is not defined in the spec: an integer
   constant, version 1 is the 9.1 rule exactly (B6).
5. What a golden input is (9.3): a field, not a token sequence and not a
   whole request, so that the check also covers the prefilter and the
   windowing; the normaliser has its own golden vectors (C5) (B8).
6. "Within 0.02" (9.3): absolute difference, per class probability, per
   window (B8).
7. "Hash of the training data manifest" (9.3): SHA-256 of the manifest
   file's bytes. It pins the list of sources, not the contents of local
   and live sources, which are not in the repository.
8. "Evaluation metrics" (9.3): the 11.3 gate numbers as fractions, with
   room for more.
9. Whether the engine checks the gates or the 9.2 constraints on load:
   no (B11); spec 9.3 lists the load checks.

## Open questions for the leads

1. **Location class grouping.** Format 1 fixes class = kind id (spec 3.2).
   Should a bundle instead be allowed to map several kinds to one class
   (for example the four name kinds), with the engine using the manifest's
   mapping? That changes spec 3.2's "shared with the model's location
   tokens" and needs the architect and team 1. The draft says no.
2. **Golden vectors and live traffic (data handling, product owner).** The
   draft forbids live-derived vector values in the private line too (B9),
   which is stricter than spec 10.5 requires for a bundle that never leaves
   the product owner's instances. Confirm, or allow them in `private`
   bundles.
3. **Bundle size limit (team 1).** 64 MiB for the bundle and 32 MiB for
   `model.onnx` (B2) are new limits below the 256 MiB upload limit. Confirm
   they fit the memory gate and the GPU tier's plans (M4).
4. **Opset range (team 1).** 17 to 21 assumes the ONNX Runtime version W12
   pins supports opset 21. Team 1 to confirm when it pins the runtime.
5. **Release gates at load (team 1, team 3).** The engine loads a bundle
   with `gates_passed: false` (B11). Should the admin API or the control
   plane warn when such a bundle becomes active? Not an engine check either
   way.

## Changing this contract

A change needs approval from the leads of teams 1, 3 and 5. A change that
the engine must understand raises `format` (above). The JSON Schema and the
example change together with this page.
