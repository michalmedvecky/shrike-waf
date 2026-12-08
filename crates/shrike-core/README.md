# shrike-core

Transaction model and engine interface shared by the daemon and all engines.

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

Everything except `pipeline` is also re-exported at the crate root.

## What is not in it yet

- The normaliser (work package W3). Until it lands, `Transaction::parsed()`
  returns an empty view and `NORMALISER_VERSION` is 0.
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
