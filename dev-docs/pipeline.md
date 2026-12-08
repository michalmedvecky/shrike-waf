# The pipeline

Owner: team 1. Work package W4, spec sections 3.5, 3.6 and 6.4. Code:
`crates/shrike-core/src/pipeline/` (spec 2.2 places the pipeline in
`shrike-core`), behind the default-on cargo feature `pipeline`, the only
part of `shrike-core` that needs tokio. Its rustdoc
(`cargo doc -p shrike-core --open`, module `pipeline`) is the reference;
this page explains the behaviour and the choices behind it.

## What the daemon does with it

The daemon (W5) turns each activated configuration into runtime objects,
once, off the request path:

| Resource | Runtime form |
| --- | --- |
| `Policy.engines[]` entry | `EngineEntry::new(config, kind, mode, Arc<dyn Engine>)` |
| `Policy` | `Policy::new(entries).with_body(inspect, max_bytes).with_block_status(status)` |
| `Exception` | `Exception::new(name, configs, ExceptionMatch { path, method, field }, action)` |
| `Site` | `Site::new(name, policy).with_fail_mode(..).with_deadline(..).with_exceptions(..)` |
| all sites | `Sites::new(revision, sites)`; `resolve(name)` falls back to `default` (spec 6.3 rule 4) |

All of them are immutable. A configuration change builds new ones and swaps
one pointer (`Arc<Sites>`). The revision lives inside `Sites`, so the swap
changes both at once. A transaction holds an `Arc<Site>` and its revision
from start to finish, across the wait for the body, so it runs entirely on
the old or entirely on the new configuration and its report carries that
revision (spec 4.1 rule 1, failure case 4 of spec 11.2). An instance that
did not change is shared between the old and the new `EngineEntry`.

`Exception::new` and `PathMatch::new` check only the rules of spec 6.4 and
the path value's form. The daemon validates resources against the C3 schema
first (method pattern, unique `configs`, names) and turns an
`InvalidException` into a 422 that names the resource; it never unwraps it.
`body.max_bytes` of 0 is rejected by the schema; `body.inspect: false` is
the one way to turn body inspection off.

Per transaction:

```rust
let Some(mut run) = sites.start(tx.site(), &tx, received_at) else {
    return send(allow);                          // no site: allow, count it
};
let outcome = match run.request_headers(&tx).await {
    Step::Done(outcome) => outcome,
    Step::NeedBody { max_bytes } => {
        // The deadline is paused until request_body (spec 3.6).
        // read_body waits at most BODY_WAIT for each body frame.
        match read_body(max_bytes, BODY_WAIT).await {
            Ok((body, state)) => run.request_body(&mut tx, body, state).await,
            Err(_) => run.expire(),              // idle for 60 s: deadline
        }
    }
};
send(outcome);
let (report, observer) = run.finish();           // report: event + metrics
if !observer.is_empty() {
    log_runtime.spawn(async move { observer.run(&tx).await });
}
```

Both phase methods need a tokio runtime with the time driver enabled.

`Outcome` (from `shrike-core`) carries the action, the status to send
(`block.status` for `block`, 503 for `fail_closed`), the config that
enforced the verdict, and the failure reason when a fail mode applied.
`Report` adds the revision, one `EngineRecord` per engine entry and phase
(config, engine kind, mode, phase, duration, decision or failure reason: the
C3 `EngineDecision`; exactly one of decision and failure is set),
`would_block`, the total duration and `foreign_reasons`. A record is written
for every engine that ran, and also for one that was due and could not run
(deadline passed, `failed` health, interrupted), so operators see which
engine was cut off.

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
- `health()` is read before **every** `inspect` call, on the request path,
  so it must be cheap (an atomic load). It can change mid-transaction: an
  engine that ran in `request_headers` and reports `failed` before
  `request_body` gets `engine_error` there. Engines must not assume their
  health is fixed for a transaction.

### Body (spec 3.5 rule 2)

`request_headers` answers `NeedBody { max_bytes }` only if the request has a
body (`Request::has_body`), the policy inspects bodies (`body.inspect`), and
an entry that is not `off` and not skipped by an exception declared
`request_body`. `request_body` sets the body on the transaction
(`Transaction::set_body`) and runs the phase.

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
- **The deadline measures engine time, not the client's upload.** From
  `Step::NeedBody` until `Run::request_body` the clock is paused: the body
  phase gets the budget that was left when the body was asked for, however
  long the upload took. The wait for the body is bounded separately by
  `BODY_WAIT` (60 s, fixed), an idle limit: the longest gap before the
  first body frame and between two body frames, like nginx's
  `client_body_timeout`. Past it the daemon calls `Run::expire` and the
  fail mode applies with reason `deadline`. While paused, `Run::deadline()` answers the deadline as if
  the body arrived now.
- **An answer that arrives after the deadline is discarded.** The pipeline
  can only stop waiting at an `.await`, so an engine that does long CPU work
  without yielding holds its thread past the deadline. When it finally
  answers, whatever its verdict (also `block` or `allow`, also as the last
  engine), its decision is dropped, its record gets reason `deadline`, and
  the fail mode applies, late. Engines must check `cx.remaining()` during
  long work, and return a budget decision (such as `ml.budget`) rather than
  a `Deadline` error when they can still answer (contract C1).
- Fail mode `open` gives action `fail_open`; `closed` gives `fail_closed`
  with status 503.

### Engine errors, panics, failed health (spec 3.6, 4.1 rule 8)

Decided in [decision 0007](decisions/0007-engine-failure-continues-the-pipeline.md),
written into spec 3.6:

- An engine that returns an error, panics, or whose `health()` is `failed`
  (it is then not called) gets a record with the failure reason
  (`EngineError::failure_reason()`: `engine_error`, `overloaded`; a panic is
  `engine_error`).
- **The chain goes on.** Later engines and phases still run and may enforce
  a verdict; only if none does is the fail mode applied, when the pipeline
  ends, with the first failure's reason.
- This holds for engines in `detect` mode too. With `fail_mode: open` a
  failing detect-mode engine turns the action into `fail_open`; **with
  `fail_mode: closed` it returns 503**, although its verdict would not have
  been enforced.
- Why: if a failure ended the pipeline, a request crafted to make one
  engine fail would, under the default fail mode `open`, skip every engine
  after it.
- Panics are caught around every call into an engine: `phases()`,
  `health()`, building the `inspect` future, every poll of it, dropping it
  (a timed-out future's locals may panic in `Drop`), and `observe`. After a
  panic the engine's future is dropped and never polled again, and **its
  scratch state is dropped** too, because it may be half-written: later
  phases and `observe` see none.
- **The daemon must keep `panic = "unwind"`** (the Rust default); with
  `panic = "abort"` nothing can be caught. The default panic hook prints the
  panic message to standard error; the daemon should install a hook that
  logs it in the JSON log format without request data.

### Cancellation

`request_headers` and `request_body` may be dropped mid-engine (the
connector went away, an outer `select!`). The engine's future is dropped
with them (guarded against panics), and its scratch state is lost. The run
remembers the interrupted call: the next `request_body`, `expire` or
`finish` records that engine with reason `deadline` (if the deadline has
passed) or `engine_error`, and applies the fail mode. An interrupted run
never reports `allow`.

### Exceptions (spec 6.4, C3 `Exception`)

Exceptions are given to the `Site` they belong to. Their `configs` name
engine configs; names that are not in the site's policy are ignored (the
daemon validates references). `Site::start` evaluates every exception's
path and method conditions once per transaction:

- `path` compares the decoded value of the normalised `path` field (spec
  3.2), never the raw target: `exact`, `prefix`, or `pattern` where `*`
  matches any run of bytes, `/` included. The value is at most 2048 bytes.
- **A path with a dot segment never matches** (C3, issue #49), so
  `prefix: /health/` cannot skip engines for `/health/../admin`. The rule is
  applied conservatively, so it only ever makes more requests inspected:
  segments are split at `/` and at `\` (Windows backends treat it as a
  separator: `/health/..\admin`), and each segment is cut at its first `;`
  before the check (Tomcat and Spring drop path parameters before they
  resolve dots: `/health/..;/admin`). Dots inside a segment (`/.well-known`,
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
  **Beware:** without a `path` condition, any request that carries the field
  skips the engine on any path, so a client can add `?callback=` to skip it.
  An operator who means "ignore this field" wants `exclude_field`. Whether
  C3 should forbid or warn about this is an open question for team 3 and
  the architect.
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
earlier calls (contract C1). An engine skipped by a field-conditioned
`skip_engine` in `request_body`, after it inspected `request_headers`, is
skipped: it gets no `observe` and its scratch is dropped. `Observer::run`
calls `observe` in policy order with the final `Outcome` and returns the
configs whose `observe` panicked. Run it on a runtime separate from the
request path: `observe` may block. The pipeline puts no deadline on it.

### Reasons

A decision whose reason does not start with the engine's kind
(`reason.engine() != kind`) is counted in `Report::foreign_reasons` and
fails a `debug_assert` (contract C1). The decision itself is kept.

## Performance

`cargo bench -p engine-noop --bench pipeline` measures `Site::start`, phase
`request_headers` and `Run::finish` with `noop` engines that answer at once,
so only the pipeline's overhead is measured (no normalisation: the view is
still empty before W3). Per transaction, on an Apple M2 (macOS, aarch64),
Rust 1.100.1, release profile, with the review fixes of PR #55 (late-answer
check, guarded drop, interrupted-run tracking):

| Scenario | Median | p99 |
| --- | --- | --- |
| empty policy | 97 ns | 120 ns |
| 1 engine, detect, pass | 307 ns | 313 ns |
| 1 engine, block, block | 316 ns | 325 ns |
| 3 engines, pass | 674 ns | 711 ns |
| 3 engines, pass, 2 exceptions (no match) | 664 ns | 740 ns |

About 190 ns per engine call (the boxed `async_trait` future, the timer,
three clock reads, the panic guards, the record); the first version without
the review fixes measured about 120 ns. The spec budget for the whole daemon is 1 ms
median, 3 ms p99 (spec 11.4); reference-machine numbers come with W9.

## Tests

- Unit tests: `crates/shrike-core/src/pipeline/tests.rs` (fixture engines,
  including a CPU-bound late answer, a panic in `Drop`, an interrupted run
  and scratch after a panic; path and field exceptions with a hand-built
  view), `pipeline/exception.rs` (path matching) and `pipeline/guard.rs`.
- Integration tests with `engine-noop`: `crates/engine-noop/tests/pipeline.rs`.
  They cover failure cases 4 (a run keeps its configuration and revision
  across a swap during the body wait, and under load), 5, 6 and 7 of spec
  11.2. Cases 1 to 3 belong to the connector (W8), 8 to the event store
  (W7), 9 to the protocol server (W5); W5 repeats 4 to 7 with a scripted
  connector.
- Exceptions on paths and fields and `marker` findings end to end need the
  normaliser (W3). Until it lands they are unit-tested only; integration
  tests follow with W3, including `/a/../b`, `/a/%2e%2e/b`, `/a/..;/b`,
  `/a/..%5cb` and `/a/%2e%2e;x/b`.
