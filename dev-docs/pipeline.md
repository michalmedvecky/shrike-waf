# The pipeline

Owner: team 1. Work package W4, spec sections 3.5, 3.6 and 6.4. Code:
`crates/shrike-core/src/pipeline/` (spec 2.2 places the pipeline in
`shrike-core`). Its rustdoc (`cargo doc -p shrike-core --open`, module
`pipeline`) is the reference; this page explains the behaviour and the
choices behind it.

## What the daemon does with it

The daemon (W5) turns each activated configuration into runtime objects,
once, off the request path:

| Resource | Runtime form |
| --- | --- |
| `Policy.engines[]` entry | `EngineEntry::new(config, kind, mode, Arc<dyn Engine>)` |
| `Policy` | `Policy::new(entries).with_body(inspect, max_bytes).with_block_status(status)` |
| `Exception` | `Exception::new(name, configs, ExceptionMatch { path, method, field }, action)` |
| `Site` | `Site::new(name, policy).with_fail_mode(..).with_deadline(..).with_exceptions(..)` |
| all sites | `Sites::new(sites)`; `resolve(name)` falls back to `default` (spec 6.3 rule 4) |

All of them are immutable. A configuration change builds new ones and swaps
one pointer (`Arc<Sites>`); a transaction holds an `Arc<Site>` from start to
finish, so it runs entirely on the old or entirely on the new configuration
(spec 4.1 rule 1, failure case 4 of spec 11.2). An instance that did not
change is shared between the old and the new `EngineEntry`.

Per transaction:

```rust
let site = sites.resolve(tx.site())?;           // None: allow, count it
let mut run = site.start(&tx, received_at);      // exceptions, deadline
match run.request_headers(&tx).await {
    Step::Done(outcome) => send(outcome),
    Step::NeedBody { max_bytes } => {
        // Wait for the body no longer than run.deadline(); on timeout:
        //   let outcome = run.expire();
        let outcome = run.request_body(&mut tx, body, body_state).await;
        send(outcome);
    }
}
let (report, observer) = run.finish();           // report: event + metrics
if !observer.is_empty() {
    log_runtime.spawn(async move { observer.run(&tx).await });
}
```

`Outcome` (from `shrike-core`) carries the action, the status to send
(`block.status` for `block`, 503 for `fail_closed`), the config that
enforced the verdict, and the failure reason when a fail mode applied.
`Report` adds one `EngineRecord` per engine entry and phase (config, engine
kind, mode, phase, duration, decision or failure reason: the C3
`EngineDecision`), `would_block`, the total duration and
`foreign_reasons`.

## Rules

### Order and modes (spec 3.5)

- Engines run **one after another** in policy order, in each phase. Running
  them concurrently would save little (engines are CPU-bound and the
  deadline is shared) and would break "the first enforced verdict ends the
  pipeline".
- `off` entries are never called and leave no record.
- `block` mode: a `block` ends the pipeline with action `block` and
  `Policy.block.status`; an `allow` ends it with action `allow`. Either way
  `Outcome::config` names the entry, and no later engine or phase runs.
- `detect` mode: a `block` sets `Report::would_block` (event flag
  `would_block`); an `allow` changes nothing.
- No enforced verdict and no failure: action `allow` (rule 3).
- An engine is called only in the phases it declared. `phases()` is read
  once, in `EngineEntry::new`, because an instance is immutable.

### Body (spec 3.5 rule 2)

`request_headers` answers `NeedBody { max_bytes }` only if the request has a
body (`Request::has_body`), the policy inspects bodies (`body.inspect` and
`body.max_bytes > 0`), and an entry that is not `off` and not skipped by an
exception declared `request_body`. `request_body` sets the body on the
transaction (`Transaction::set_body`) and runs the phase.

### Deadline (spec 3.6)

- The deadline is `received + Site.deadline_ms` (default 20 ms), counted
  from receipt of the headers. `EngineCx::deadline()` is the same instant for
  every engine; there is no separate per-engine budget (the spec has no such
  field, and a second knob would need a reason).
- Each `inspect` future runs under a tokio timer set to the deadline. When
  it fires, the pipeline drops the future (engines are cancel-safe, contract
  C1) and the fail mode applies **at once** with reason `deadline`: no later
  engine or phase runs. The same happens when the deadline has already
  passed before an engine's turn (its record has duration 0), when an engine
  returns an error of kind `Deadline`, and when the daemon calls
  `Run::expire` because the body did not arrive in time.
- Fail mode `open` gives action `fail_open`; `closed` gives `fail_closed`
  with status 503.
- The pipeline can only stop waiting at an `.await`. An engine that does
  long CPU work without yielding holds its worker thread past the deadline;
  the outcome is still the fail mode, but late. Engines must check
  `cx.remaining()` during long work (contract C1).

### Engine errors, panics, failed health (spec 3.6, 4.1 rule 8)

- An engine that returns an error, panics, or whose `health()` is `failed`
  (it is then not called) gets a record with the failure reason
  (`EngineError::failure_reason()`: `engine_error`, `overloaded`; a panic is
  `engine_error`).
- **The chain goes on.** Later engines still run and may enforce a verdict;
  only if none does is the fail mode applied, when the pipeline ends, with
  the first failure's reason. This holds for engines in `detect` and in
  `block` mode alike.

  Why: if a failure ended the pipeline at once, a request crafted to make one
  engine fail would, under the default fail mode `open`, skip every engine
  after it. Continuing costs nothing when nothing fails, and under fail mode
  `closed` it only lets a later enforced `allow` (an allow list) through.
  The spec says a failure is "treated the same way" as the deadline; this is
  the interpretation for failures that leave time to continue, raised with
  the architect in the W4 pull request.
- Panics are caught around every call into an engine: `phases()`,
  `health()`, building the `inspect` future, every poll of it, and
  `observe`. The engine's future is dropped after a panic and never polled
  again. **The daemon must keep `panic = "unwind"`** (the Rust default);
  with `panic = "abort"` nothing can be caught. The default panic hook
  prints the panic message to standard error; the daemon should install a
  hook that logs it in the JSON log format without request data.

### Exceptions (spec 6.4, C3 `Exception`)

Exceptions are given to the `Site` they belong to. Their `configs` name
engine configs; names that are not in the site's policy are ignored (the
daemon validates references). `Site::start` evaluates every exception's
path and method conditions once per transaction:

- `path` compares the decoded value of the normalised `path` field (spec
  3.2), never the raw target: `exact`, `prefix`, or `pattern` where `*`
  matches any run of bytes, `/` included. **A path with a `.` or `..`
  segment never matches** (C3, issue #49), so `prefix: /health/` cannot skip
  engines for `/health/../admin`. Dots inside a segment (`/.well-known`,
  `/a..b`) are ordinary characters. The rule belongs to path conditions: an
  exception with only a `method` condition ignores the path. A request
  without a `path` field (before the normaliser, W3) never matches a path
  condition.
- `method` compares the request method exactly.
- `skip_engine` without a field: the configs are not called in any phase,
  leave no record and do not `observe`.
- `skip_engine` with a field: the field is a condition. The configs are
  skipped from the first phase whose view has a matching field; a field
  that only appears in the body skips them for `request_body` only.
- `exclude_field`: the field is listed in `EngineCx::excluded()` for the
  configs, in every phase and in `observe`. Engines skip those fields
  (`cx.is_excluded(field)`). The same field from two exceptions is listed
  once. Header names compare without regard to ASCII case (`FieldRef`).

`Exception::new` rejects an exception without configs, without any
condition, or without a field but with `exclude_field` (spec 6.4).

### Observe (phase `log`)

`Run::finish` returns an `Observer` holding every entry not in `off` mode
that declared `log` and was not skipped by `skip_engine`, also when its
`inspect` failed or never ran, together with the scratch state of its
earlier calls (contract C1). `Observer::run` calls `observe` in policy order
with the final `Outcome` and returns the configs whose `observe` panicked.
Run it on a runtime separate from the request path: `observe` may block.
The pipeline puts no deadline on it.

### Reasons

A decision whose reason does not start with the engine's kind
(`reason.engine() != kind`) is counted in `Report::foreign_reasons` and
fails a `debug_assert` (contract C1). The decision itself is kept.

## Performance

`cargo bench -p engine-noop --bench pipeline` measures `Site::start`, phase
`request_headers` and `Run::finish` with `noop` engines that answer at once,
so only the pipeline's overhead is measured (no normalisation: the view is
still empty before W3). Per transaction, on an Apple M2 (macOS, aarch64),
2026-12-07:

| Scenario | Median | p99 |
| --- | --- | --- |
| empty policy | 159 ns | 232 ns |
| 1 engine, detect, pass | 272 ns | 368 ns |
| 1 engine, block, block | 248 ns | 268 ns |
| 3 engines, pass | 515 ns | 546 ns |
| 3 engines, pass, 2 exceptions (no match) | 519 ns | 550 ns |

About 120 ns per engine call (the boxed `async_trait` future, the timer, two
clock reads, the record). The spec budget for the whole daemon is 1 ms
median, 3 ms p99 (spec 11.4); reference-machine numbers come with W9.

## Tests

- Unit tests: `crates/shrike-core/src/pipeline/tests.rs` (fixture engines;
  path and field exceptions with a hand-built view) and
  `crates/shrike-core/src/pipeline/exception.rs` (path matching).
- Integration tests with `engine-noop`: `crates/engine-noop/tests/pipeline.rs`.
  They cover failure cases 4 (at the level of the immutable snapshot), 5, 6
  and 7 of spec 11.2. Cases 1 to 3 belong to the connector (W8), 8 to the
  event store (W7), 9 to the protocol server (W5); W5 repeats 4 to 7 with a
  scripted connector.
- Exceptions on paths and fields and `marker` findings end to end need the
  normaliser (W3). Until it lands they are unit-tested only; integration
  tests follow with W3.
