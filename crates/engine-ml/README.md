# engine-ml

ML engine runtime. Owner: team 2. Specified in section 9 of the
[spec](../../dev-docs/spec/spec.md); model bundles in contract C6
([model-bundle.md](../../dev-docs/contracts/model-bundle.md)).

- `src/engine.rs`: `MlFactory` (kind `ml`) and its instances: the scoring
  path of spec 9.1 and the decision. Registered in `shriked`'s
  `Registry::builtin()`; model bundles come from the daemon's artifact
  store (`shrike-api` `Artifacts`, digest checked on read; a `builtin:`
  bundle against the packaged digest list, C9).
- `src/config.rs`: the engine config `spec` (spec 9.5), its validation and
  JSON Schema. Operator documentation: [docs/ml-engine.md](../../docs/ml-engine.md).
- `src/pool.rs`: the inference worker pool (spec 9.2).
- `src/cache.rs`: the score cache (spec 9.1 step 3).
- `src/bundle/`: loads a `.swm` bundle from memory with every C6 load check,
  in order, each failure a `ConfigError` at `/model` whose message starts
  with the stable code (`bundle.tar`, `bundle.golden`, ...). A small ustar
  reader (`tar.rs`), JSON that refuses duplicate keys (`json.rs`), the
  manifest checks equivalent to the schema (`manifest.rs`), the ONNX
  protobuf pre-check before ONNX Runtime sees the model (`onnx.rs`), the
  vectors (`vectors.rs`) and the golden check (`mod.rs`).
- `src/session.rs`: the ONNX Runtime environment and sessions: CPU provider,
  one intra-op thread per call and sequential execution (spec 9.2), all
  graph optimisations, model from memory in the ONNX format only (never
  sniffed as an ORT-format model), pre-packed weights shared by the
  sessions of one bundle.

**Supported bundle formats:** 1 and 2. Format 2 is the field-aware input
([field-aware-input.md](../../dev-docs/ml/field-aware-input.md), C6 "Format
2"; only if arm N1 passes): the model input holds the field's name slot
(`NameSlot`, `Window::tokens_v2`), and so does the score cache key. A format 1
bundle loads and scores exactly as before.

## Scoring path

`inspect` runs in phases `request_headers` and `request_body`. In each
phase it takes the fields of the view not handled in an earlier phase
(the body view starts with the header fields, C1), skips excluded fields
and switched-off location kinds, and then per field: the prefilter (of the
bundle's prefilter version, C6), the
score cache (key: two 64-bit SipHash-1-3 values of the location class and
the decoded bytes, domain-separated, under one random key per instance), a
repeat of a value already planned in this request, or the windows. All
windows of the phase go to the worker pool as one batch. A field's score is
its worst window (one minus the `benign` probability); its class is the
most probable non-benign class of that window; the finding's range is that
window's bytes.

**Divergence from spec 9.1 step 5** ("all windows of the request go
through the model in one batch"): the engine sends **one batch per
phase**, so up to two per request. The body is not known when the headers
phase runs, and a header-only verdict must not wait for it. Each field is
still scored once (the body phase scores only the new fields) and the
budget stays per request. Listed for the next spec update (#30).

The `max_windows` budget is per request, shared by both phases. Windows are
taken in field order; a field cut by the budget is scored on the windows it
got and not cached, and a `budget` finding at the detect threshold names
the first field that was not fully scored, and the decision is tagged
`partial_inspection`. The reason follows the precedence: the class of a
block, then the class of a detection, then `ml.budget` (score raised to
the detect threshold), then `ml.benign`. So a detection over the budget
keeps its class; the budget finding and the tag say what was not scored.

`shrike_ml_windows_per_request` is observed once per request, in
`observe` (phase `log`), with the windows of both phases that went through
the model; requests that needed no inference are not observed, and nor
are those whose `log` phase the daemon dropped because its queue was full
(`shrike_log_phase_dropped_total`, C8).
`shrike_ml_fields_total{outcome="scored"}` counts fields after a
successful inference.

## Runtime

One worker thread per configured worker (`runtime.workers`, `auto` = half
the CPUs, 1 to 8), each with its own ONNX Runtime session (a session runs
one call at a time) with one intra-op thread, built and golden-checked in
parallel at build, all sharing the pre-packed weights. Every session sets
the config entries of `session::SESSION_CONFIG` (C6, "The model"), among
them `session.qdq_matmulnbits_accuracy_level` = `1`, so the fused
`MatMulNBits` kernels compute on float activations and a window scores the
same on every CPU class. The queue holds 16
batches per worker (no setting): a waiting batch is bounded by its
deadline and costs at most about 0.5 MB, and a deeper queue makes
`overloaded` mean "cannot keep up", not "a few requests arrived together".
A full queue is engine error `overloaded` at once, without waiting. A worker skips a batch whose
deadline passed or whose request went away. Inference panics are caught and
reported as `internal` errors; a worker never dies from one.

Measured inference time of the fixture model (one worker, Apple M-series,
debug test build of the crate, Microsoft's ONNX Runtime 1.31.0 release
build; `cargo test -p engine-ml --test pool fixture_inference_time --
--nocapture`):

| Windows per batch | p50 | p99 |
| --- | --- | --- |
| 1 | 26 µs | 58 µs |
| 8 | 32 µs | 38 µs |
| 32 | 87 µs | 88 µs |

Each worker session holds its own copy of the model's weights (only the
pre-packed copies are shared), and during a reload two instances exist;
W13 records the memory per session against the 300 MB gate.

The fixture model is far smaller than a production model (5 KiB against up
to 3 million parameters), so these numbers bound the engine's own overhead,
not a real model's latency; W13 measures that with the trained bundle.

The prefilter, the windowing and the tokens are `shrike-core`'s
(`Prefilter::clears`, `windows`, `Window::tokens`); this crate has no copy.
An instance applies the prefilter version its bundle records (C6 step 8):
every version in `Prefilter::ALL` loads.

## ONNX Runtime

The engine runs **Microsoft's official ONNX Runtime 1.31.0 release**, the
same build as the training pipeline's `onnxruntime` 1.31.0 wheel
(`testdata/model-bundle/requirements.lock`); the two change together (C6).
The `ort` crate is pinned exactly (`=2.0.0-rc.15`, C6) and used with
`load-dynamic`: nothing is downloaded or linked at build time, and ONNX
Runtime is loaded when the first ML engine instance is built.

- **Development and CI:** run `scripts/fetch-onnxruntime` once. It
  downloads `onnxruntime-<os>-<arch>-1.31.0.tgz` from the
  `microsoft/onnxruntime` GitHub release, checks it against the SHA-256
  digest pinned in the script (Linux x86_64, Linux aarch64, macOS arm64),
  and unpacks it into `.cache/onnxruntime/1.31.0/` (git-ignored).
  `scripts/check test` runs it first, and CI caches the directory by the
  script's contents.
- **Where the engine looks:** the path is fixed when the crate is built
  (`build.rs`), never read from the daemon's environment: the library the
  script installs, or `$SHRIKE_ONNXRUNTIME_LIB` if set at build time
  (it must be absolute; the build fails otherwise).
- **Version check:** before `ort` initialises the library, the engine reads
  its version string (`OrtGetApiBase()->GetVersionString()`, the only
  `unsafe` code in the crate) and refuses anything but exactly `1.31.0`.
- **Packages (C9):** ship `libonnxruntime.so.1.31.0` from the same archive
  as `/usr/lib/shrike/libonnxruntime.so.1.31.0` and build `shriked` with
  `SHRIKE_ONNXRUNTIME_LIB=/usr/lib/shrike/libonnxruntime.so.1.31.0`. An
  offline builder needs only the archive, checked against the same digest.
- **Without the library**, or with another version, building an `ml`
  engine config fails with `bundle.model: ONNX Runtime 1.31.0 is not
  installed at <path> ...` (or `... is version "x", the engine needs
  1.31.0`); the daemon and every other engine run as before.

Why this and not pyke's prebuilt static library (`ort`'s default
`download-binaries`): Microsoft's release is the reference build, its
digests are pinned in this repository, and no download or TLS stack (ureq,
rustls, aws-lc, the Mozilla root list) is compiled into every build.
Microsoft publishes shared libraries only, so the engine loads one; loading
it at run time, from a path fixed at build time, needs no rpath and turns a
missing library into a configuration error instead of a daemon that cannot
start. ONNX Runtime is MIT licensed; `cargo deny` cannot see it, so its
licence is recorded here and in C9.
