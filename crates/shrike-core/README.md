# shrike-core

Transaction model, engine interface and normaliser shared by the daemon and
all engines.

Owner: team 1. Specified in sections 3 and 4 of the
[spec](../../dev-docs/spec/spec.md). This crate is contract C1; see
[dev-docs/contracts/core.md](../../dev-docs/contracts/core.md). Its rustdoc
(`cargo doc -p shrike-core --open`) is the reference.

## What is in it

| Module | Contents |
| --- | --- |
| `transaction` | `Transaction` (one request: id, site, client, request line and headers, body, body state), `TransactionId` (ULID). |
| `normalised` | `NormalisedView`, `Field`, `FieldRef`, `LocationKind`, `NORMALISER_VERSION`. |
| `phase` | `Phase`, `PhaseSet`. |
| `decision` | `Decision`, `Verdict`, `Score`, `Reason`, `Finding`. |
| `policy` | `Mode`, `FailMode`, `Action`, `FailureReason`. |
| `engine` | `EngineFactory`, `Engine`, `EngineDeps`, `EngineCx`, `Outcome`, `Health`, `EngineError`, `ConfigError`. |
| `store` | `StateStore`, `ArtifactStore`, `ArtifactRef`, `MetricsRegistry` and its series handles. |
| `pipeline` | `Site`, `Sites`, `Policy`, `EngineEntry`, `Exception`, `Run`, `Report`, `Observer`: runs a transaction through a site's engines. Used by the daemon; see [dev-docs/pipeline.md](../../dev-docs/pipeline.md). Behind the default-on cargo feature `pipeline`, the only part that needs tokio: crates that use only the types and the normaliser (Python bindings, training) build with `default-features = false`. |
| `normaliser` | `normalise`, `decode` and the limits: builds the normalised view (spec 3.2). Contract C5, [dev-docs/contracts/normaliser.md](../../dev-docs/contracts/normaliser.md). |
| `prefilter` | `Prefilter` (one value per supported version, `clears(kind, value)`), `PREFILTER_VERSION` (the newest), and the rules `prefilter_clears` and `path_is_plain`: which fields the ML engine clears without scoring (spec 9.1 step 2). |
| `window` | `windows`, `Window::tokens`, the window and token constants: how the ML engine cuts a field into model inputs (spec 9.1 step 4, 9.2). Bundle format 2 (field-aware input, only if arm N1 passes): `NameSlot`, `Window::tokens_v2` and the `_V2` constants. |

Everything except `normaliser`, `pipeline`, `prefilter` and `window` is also
re-exported at the crate root, and `Prefilter` and `PREFILTER_VERSION` too.

## Prefilter and windowing

The rules are contract C6, the model bundle format
([model-bundle.md](../../dev-docs/contracts/model-bundle.md)); the API is
listed in [C5](../../dev-docs/contracts/normaliser.md#prefilter-and-windowing).
The ML engine (W12) and the training pipeline (through the Python bindings)
use the same functions. They are pinned by the golden vectors in
[testdata/windowing](../../testdata/windowing/README.md)
(`tests/windowing.rs`). Both are pure and bounded: the prefilter reads at
most 256 bytes, the windowing touches at most 8 windows of 256 bytes
whatever the field's length, and neither allocates.

## Normaliser

`Transaction::parsed()` calls the normaliser; `normaliser::normalise` does
the same from a request's parts, for the Python bindings
([bindings/python](../../bindings/python/README.md)) and tests. Its behaviour
is pinned by the golden vectors in
[testdata/normaliser](../../testdata/normaliser/README.md)
(`tests/normaliser.rs`), and fuzzed by the `normalise_*` targets in `fuzz/`
(`scripts/check fuzz`).

It is on the request path, so every change needs the benchmark:

```sh
cargo bench -p shrike-core --bench normaliser [case name filter]
```

It prints the median and 99th percentile time per request for typical
requests and for hostile ones at the default 128 KiB body limit. It is a
small harness on the standard library, to keep criterion out of the
dependency tree, so its numbers are **indicative**: they catch regressions
on one machine. The reference figures for the spec 14.4 targets come from
`shrike-bench`. Numbers from an Apple M2, one core, `cargo bench`,
2026-12-09, with raw spans (quote your own with the machine):

| Case | Size | Median |
| --- | --- | --- |
| `get_typical` (query, 9 headers, cookies) | 469 B | 1.1 µs |
| `form_login` | 512 B | 1.1 µs |
| `json_4k` (221 fields) | 2.7 KB | 20 µs |
| `multipart_16k_file` | 17 KB | 23 µs |
| worst hostile case (`hostile_multipart_lookalikes`) | 128 KiB | 0.49 ms |
- Implementations of the store and metrics traits: they belong to the daemon
  (W5, W6).

## How an engine uses it

1. Implement `EngineFactory`: a kind name, a version, the JSON Schema of the
   config `spec`, and `build`, which validates the spec and returns an
   `Arc<dyn Engine>`. `build` gets `EngineDeps`: open artifacts, read state,
   register metrics and keep the handles there. Report every problem as a
   `ConfigIssue` with a JSON Pointer into the spec.
2. Implement `Engine` with `#[shrike_core::async_trait]`. `phases()` says
   when to call it. `inspect` reads `tx.parsed().fields()`, skips fields for
   which `cx.is_excluded(field)` is true, watches `cx.deadline()`, may keep
   per-transaction state with `cx.set_scratch`, and returns a `Decision`
   with a `Finding` (`Finding::new`) for every field at or above its detect
   threshold. `observe` runs after the verdict, off the request path, if
   `phases()` contains `Phase::Log`; it gets the same `EngineCx`.
3. Reasons are `<kind>.<code>`; declare fixed ones as constants with
   `Reason::from_static`, which checks them at compile time.
4. Never block in `inspect`, never put request data in messages, reasons or
   metric labels.

The crate-level rustdoc has a complete minimal engine.
