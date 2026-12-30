# C1: core types and engine interface

Owner: team 1. Consumers: team 2 (engines), team 3 (local API, events).
Work package W1, spec sections 3 and 4.

## The contract

The rustdoc of the `shrike-core` crate is the contract
(`cargo doc -p shrike-core --open`). This page lists what it contains, the
JSON shapes other teams rely on, the compatibility rule, the rules the
pipeline and the normaliser must follow, and every point where the spec had
to be interpreted or completed.

## Public types and traits

| Module | Items |
| --- | --- |
| `transaction` | `Transaction`, `TransactionId`, `ParseTransactionIdError`, `Client`, `Request`, `Header`, `HttpVersion`, `BodyState` |
| `normalised` | `NormalisedView`, `Field`, `FieldRef`, `InvalidFieldRef`, `LocationKind`, `NORMALISER_VERSION`; `FieldSpan`, `SpanSource` (raw spans, C5 G13, proposed in PR #74) |
| `phase` | `Phase`, `PhaseSet` |
| `decision` | `Decision`, `Verdict`, `Score`, `InvalidScore`, `Reason`, `InvalidReason`, `Finding`, `InvalidFinding`, `InvalidTag` |
| `policy` | `Mode`, `FailMode`, `Action`, `FailureReason` |
| `prefilter` | `PREFILTER_VERSION` (re-exported at the root), `prefilter_clears` (spec 9.1 step 2, C6) |
| `window` | `Windows`, `Window`, `Sequence`, `windows` and the window and token constants (spec 9.1 step 4, 9.2, C6) |
| `engine` | traits `EngineFactory`, `Engine`; `EngineDeps`, `EngineCx`, `Outcome`, `Health`, `EngineError`, `EngineErrorKind`, `ConfigError`, `ConfigIssue` |
| `store` | traits `StateStore`, `ArtifactStore`, `MetricsRegistry`, `Counter`, `Gauge`, `Histogram`; `ArtifactRef`, `Sha256Digest`, `Artifact`, `InvalidArtifactRef`, `StoreError`, `MetricsError` |
| `pipeline` (default-on feature `pipeline`) | `EngineEntry`, `Policy`, `Site`, `Sites`, `Exception`, `ExceptionMatch`, `ExceptionAction`, `PathMatch`, `PathMatchKind`, `InvalidException`, `Run`, `Step`, `EngineRecord`, `Report`, `Observer` and the default constants (W4). Used by the daemon; engines never need it. Not re-exported at the root. Behaviour: [pipeline.md](../pipeline.md). |

The crate root re-exports all of them except `pipeline`, `window` and
`prefilter` (of which only `PREFILTER_VERSION`), plus `async_trait` and
`Bytes`. The `normaliser` module (W3) holds the normaliser's functions
and limits; what it produces is contract C5, [normaliser.md](normaliser.md).

## JSON shapes

Every enum serializes as its lowercase `snake_case` name (`request_headers`,
`query_name`, `fail_open`, `engine_error`). A decision, as events and the
local API carry it, is exactly:

```json
{"verdict":"block","score":0.97,"reason":"ml.sqli","message":"…",
 "findings":[{"field":{"kind":"query","name":"id"},"class":"sqli","score":0.97,
              "range":{"start":0,"end":12}}],
 "tags":["partial_inspection"]}
```

- `score` is a number from 0.0 to 1.0, held as a double; anything else is
  rejected.
- `reason` is always present and matches `^[a-z][a-z0-9_]*\.[a-z0-9_]+$`, at
  most 64 bytes.
- `message` is at most 512 bytes; longer messages are truncated at a
  character boundary, when built and when read.
- `tags` holds at most 16 entries of 1 to 64 bytes; more, empty or longer
  tags are rejected, when built and when read.
- `findings` and `tags` are always written, empty if there are none, and
  default to empty when read.
- A finding's `class` is not empty, and its `range` is a byte range into the
  field's decoded value with `start <= end`, `end` exclusive. Consumers clamp
  it to the value they hold.
- A field name is written as `name` when it is valid UTF-8 and as
  `name_base64` (standard base64 with padding) when it is not; exactly one of
  the two is present (conventions, "Binary data"). A name is at most 1024
  bytes; longer ones are rejected when built and when read. The name of a
  `path` or `body_raw` field is `""`.

Other shapes:

| Type | JSON |
| --- | --- |
| `FieldRef` | `{"kind":"query","name":"id"}` or `{"kind":"cookie","name_base64":"Yf9i"}` |
| `Health` | `{"state":"ready"}`, `{"state":"degraded","reason":"…"}`, `{"state":"failed","reason":"…"}`; the API adds `config`, `engine` and `phases` per instance |
| `ConfigIssue` | `{"path":"/thresholds/block","message":"…"}`, path relative to the config `spec` |
| `TransactionId` | `"01JF3Q8Z6V2K9X4T7R5N1M0B8C"` (canonical ULID, uppercase) |
| `ArtifactRef` | `"builtin:general"` or `"sha256:<64 lowercase hex>"` |

## Compatibility rule

Any change to a public item of `shrike-core` needs the approval of the leads
of teams 2 and 3, and of the product owner when it changes a public interface
(the JSON shapes above, which the local API exposes). Changes to spec
sections 3 and 4 also need the architect (spec 14.4). Additions that do not
break existing engines or JSON readers still need the team 2 and 3 leads'
review.

Types expected to grow are `#[non_exhaustive]`, so that an addition does not
break other crates: `Request` (build with `Request::new`), `Outcome`
(`Outcome::new`), `Health`, `EngineErrorKind`, `FailureReason`, `Action`,
`Verdict`, `LocationKind` and `Phase`. `Action` and `Verdict` are included
because spec 15.9 reserves a deceptive response. Plain data with a fixed
meaning (`Client`, `Header`, `Field`, `ConfigIssue`, `Mode`, `FailMode`,
`HttpVersion`, `BodyState`) is not marked, because that would only add
noise. `Decision` and `Finding` have private fields where they hold
invariants, so they can grow anyway.

## Rules for the pipeline (W4) and the daemon (W5, W6)

- **Detections.** A decision is a detection, worth an event (spec 6.7), when
  its verdict is not `pass` or it has at least one finding
  (`Decision::is_detection`). Engines add a finding for every field at or
  above their detect threshold. The ML engine's `ml.budget` decision (spec
  9.1) carries one finding on the first field it could not score, class
  `budget` (`Finding::BUDGET_CLASS`), range `0..0`, scored at the detect
  threshold, so the rule holds without a new field.
- **Budget findings are not evidence.** A finding of class `budget` names a
  field that was never inspected. Consumers that derive exceptions from
  findings (labelling an event as legitimate, spec 7.3 rule 4) skip it.
- **Observe.** The pipeline keeps each engine's `EngineCx` from the first
  `inspect` until `observe` returns, and runs `observe` after the verdict was
  sent, on a runtime or thread pool separate from the request path, where
  blocking calls such as `StateStore` are allowed. `observe` is called for
  every engine entry not in mode `off` that declared `log` (an engine in mode
  `off` is never called), except one skipped by a `skip_engine` exception;
  also when its `inspect` failed or never ran.
- **Engine kinds.** W5 rejects at registration a kind that does not match
  `^[a-z][a-z0-9_]{0,61}$` (`is_valid_engine_kind`), so `<kind>.<code>` fits
  the 64-byte reason. W4 counts decisions whose `reason.engine()` is not the
  engine's kind (a `debug_assert` and a counter, never a request failure).
- **Build.** `build` runs on a thread where blocking is allowed. An instance
  is rebuilt only when its own `EngineConfig` changes.
- **Metrics lifecycle.** A build registers into a registry scoped to that
  build. Its series appear in `/metrics` only when the instance is
  activated, and are removed when the instance is dropped, or at once if the
  build is not activated (dry run, rejected change set). A series registered
  again by the replacing instance continues. The daemon adds the label
  `config` to every engine series; names start with `shrike_<kind>_`.
- **Header names** compare without regard to ASCII case wherever field
  references are matched or deduplicated (`FieldRef`'s `matches`,
  `PartialEq` and `Hash` already do); all other names compare exactly.
- **Site.** `Transaction::site` is the name the connector sent. The pipeline
  resolves it (falling back to `default`, spec 6.3 rule 4), and events carry
  the resolved Site.
- **Logs.** `Debug` of `Header`, `Request`, `Transaction`, `Field`,
  `FieldRef` and `NormalisedView` prints lengths only, never request bytes:
  not the method, target or path, header names or values, field names or
  values, or the body (spec 6.9). `Decision::message` and engine error
  messages never contain request data.
- **Deadline.** When the deadline passes, the pipeline drops the `inspect`
  future and applies the fail mode with reason `deadline`. Engines MUST be
  cancel-safe: dropping the future at any `.await` leaves no broken state;
  work already handed to a worker pool may finish and is discarded (workers
  check the deadline before starting a job).
- **Budget, not deadline.** `cx.deadline()` is the transaction deadline,
  shared by all engines in order. An engine that runs short of time but can
  still answer returns a decision (for example `ml.budget`), not an
  `EngineErrorKind::Deadline` error: that error, like an answer after the
  deadline, ends the whole pipeline with the fail mode (decision 0007).
- **Runtime.** `inspect` runs on a multi-threaded tokio runtime but uses only
  runtime-agnostic async code (no tokio timers, spawning or I/O), except
  channels to the engine's own worker pool, for which tokio's `sync`
  channels are fine.

## Rules for the normaliser (W3)

W3 implements these; the full output rules are contract C5
([normaliser.md](normaliser.md)), and `NORMALISER_VERSION` is now 3 (fullwidth folding, decision 0021).

- The view built after the body arrives MUST start with exactly the fields
  of the headers-only view, in the same order, then the body's fields.
  `Transaction` passes the earlier view to the builder so it can reuse those
  fields instead of decoding them again.
- The normaliser, the prefilter and the windowing all live in `shrike-core`
  (spec 10.1; modules `normaliser`, `prefilter` and `window`, issue #88).
  The normaliser and the prefilter each have a version constant
  (`NORMALISER_VERSION`, `PREFILTER_VERSION`). The window parameters are
  fixed by bundle format 1 (C6, [model-bundle.md](model-bundle.md)), and
  changing one is a new format version, not a version constant. The API is
  in [normaliser.md](normaliser.md#prefilter-and-windowing).
- W3 adds public functions usable without a `Transaction` (to normalise a
  request from its parts, and to decode one value of a location kind), for
  the Python bindings and the training `extract` stage.
- Field names are at most 1024 bytes (`FieldRef::MAX_NAME_BYTES`, the API's
  `maxLength`). The normaliser truncates a longer name and sets
  `partial_parse`: at the last UTF-8 character boundary at or before 1024
  bytes when the name is valid UTF-8 (so it stays text, not `name_base64`),
  at 1024 bytes otherwise (`FieldRef::truncated_name_len`).
- `LocationKind` ids (`as_u8`, `from_u8`) are shared with the model's
  location tokens and the Python bindings, and are append-only: an id is
  never reused or renumbered. The normaliser golden vectors include them.
  The review of W3 (PR #56) added `cookie_name` (11), `multipart_name` (12)
  and `multipart_filename` (13), approved by team 2 as the consumer; the
  spec 3.2 table and the admin API's `LocationKind` enum list them.

## Interpretations and gaps

Each point below is a place where the spec was silent, ambiguous, or in
conflict with another section, and what the crate does about it. Points
marked **spec** should be written back into the spec by the architect.

1. **Engine version (spec).** Spec 7.2 has `GET /v1/engines` list engine
   kinds "with version", but the spec 4 `EngineFactory` has no version.
   Added `fn version(&self) -> &'static str`, normally the engine crate's
   `CARGO_PKG_VERSION`.
2. **Body arrives after the view is built (spec).** Spec 3.1 says the view is
   built at most once per transaction, but engines may read it in
   `request_headers`, before the body exists. `Transaction::set_body`
   (needs `&mut`, so only the pipeline calls it between phases) keeps the
   headers-only view aside; the next view is built once more and starts with
   its fields (see the W3 rules). The body sits on `Transaction`, not on
   `Request`, because it arrives in separate frames.
3. **Every decision has a reason.** Spec 3.4 does not say whether a `pass`
   has one. It is required, so events can always be filtered by reason; a
   pass names why (for example `ml.benign`).
4. **Reason format.** "Stable machine-readable code such as `ml.sqli`" is
   pinned as: engine kind (lowercase letter, then lowercase letters, digits,
   `_`), exactly one dot, a code of lowercase letters, digits and `_`, at
   most 64 bytes. The API adopts the same pattern and limit.
5. **`partial_inspection` is a tag** (spec 9.1 says the decision is
   "flagged"). The constant is `Decision::PARTIAL_INSPECTION`. Tags are the
   place for such conditions; no new decision field.
6. **Detection rule (spec).** Spec 6.7 writes an event when an engine
   "reported a score at or above its detect threshold", but the threshold is
   internal to the engine. The rule above (verdict not `pass`, or at least
   one finding) makes it visible without a new field.
7. **Engine error kinds.** Spec 3.6 and 9.2 name the failure reasons
   `deadline`, `engine_error` and `overloaded`. `EngineErrorKind` has
   `Deadline` (the engine saw the deadline pass and stopped), `Overloaded`
   and `Internal`; `EngineError::failure_reason()` maps them to the reason
   the pipeline records. A panic is the pipeline's to turn into
   `engine_error`.
8. **`failed` health carries a reason.** Spec 4.1 rule 8 gives a reason only
   to `degraded`. An operator needs to know why an engine failed too.
9. **Metrics registry shape.** Spec 4.1 says only "a metrics registry scoped
   to the engine". The trait registers one series (name, help, fixed label
   pairs) per call and returns a handle with no label lookup on the request
   path. Label values come from config or from artifacts the config
   references (spec 6.8), so they are known at build time. The lifecycle
   rule above keeps dry runs and replaced models out of `/metrics`. The
   `config` label is an addition to the spec 9.6 metrics.
10. **State store.** Synchronous get, put and delete on byte keys, scoped to
    the config name; allowed in `build` and `observe`, never in `inspect`
    (spec 4.1 rule 6). No listing or transactions until an engine needs them
    (M2 learning).
11. **Artifact names.** `builtin:<name>` names are RFC 1123 labels, like every
    operator-visible name (`dev-docs/conventions.md`). The store verifies the
    digest before returning contents (spec 12.1); a builtin's expected digest
    comes from the list installed with the packages. The API and metric
    labels spell digests `sha256:<hex>`.
12. **`observe` gets the engine's context (spec).** Spec 4 passes no
    `EngineCx` to `observe`. It now takes `cx: &mut EngineCx<'_>`, the same
    context `inspect` used, so a learning engine (spec 15.1) finds its own
    field scores and the excluded fields without scoring again. `Outcome` is
    non-exhaustive so M2 can add the response status.
13. **What `phases()` means for `log`.** `Phase::Log` in `phases()` means
    `observe` calls; `inspect` is never called with `Phase::Log`. The
    reserved response phases may be declared, and the API lists all five
    phases, but they are never called in the MVP.
14. **Request fields beyond spec 3.1.** `Request` carries `has_body` (the
    protocol's no-body flag, for pipeline rule 2 of spec 3.5) and
    `content_length` (`None` when the protocol sends -1). The server port of
    REQ_HEADERS is left out until something needs it.
15. **Client addresses.** `peer` and `address` are `Option<SocketAddr>`:
    `None` when the protocol sends address family 0 (the web server listens
    on a Unix socket; family 0 is defined in contract C2, PR #48); the API
    then shows the whole `client` (or `peer`) as `null`.
    `address` equals `peer` when the web server does no real-IP handling.
16. **HTTP version values** serialize as `http10`, `http11`, `http20`,
    `http30`, mirroring the protocol's 10, 11, 20, 30.
17. **Transaction id parsing** accepts only the canonical 26-character form
    (case-insensitive). The `ulid` crate alone would also accept values that
    overflow 128 bits and display differently.
18. **Config issue paths** are JSON Pointers relative to the engine config's
    `spec`; the daemon prefixes them with the resource path for the API's 422
    response. `ConfigError` always holds at least one issue.
19. **Final outcome.** `Outcome` holds the action, the status sent when
    blocked, the config that enforced the verdict (glossary name `config`),
    and the failure reason when a fail mode applied.
20. **Scores are `f64`,** so a score compares exactly with `f64` thresholds,
    API filters (`min_score=0.7`) and SQLite `REAL` columns. `-0.0` is stored
    as `0.0` so that equality and ordering agree.
21. **Header names are case-insensitive** (RFC 9110 section 5.1) in field
    references; the spec does not say. Names keep their original case.
22. **Decision size limits.** Spec 3.4 sets none. `message` (512 bytes) and
    `tags` (16 of at most 64 bytes) are capped so event pages stay
    memory-bounded. A long message is truncated rather than rejected, so an
    engine's decision is never lost for its wording; a bad tag is rejected
    (`add_tag` returns an error), because silently dropping a filter value
    would hide it.
23. **Field name length.** Spec 3.2 sets no limit. Names are capped at 1024
    bytes, the API's limit, so an exception created from a finding (spec
    7.3.4) always passes validation.
24. **Cancellation (spec).** Spec 3.6 says the daemon "stops waiting" at the
    deadline. That is pinned as dropping the `inspect` future, which makes
    cancel safety part of the engine contract.
25. **Artifact size before reading (W12, additive).** `ArtifactStore::size`
    returns an artifact's size without reading it (default `Ok(None)`: not
    known), so the ML engine refuses a bundle over its 64 MiB limit (C6
    step 2) without reading up to the 256 MiB upload limit into memory. The
    daemon's store answers from the file's metadata. Existing stores need
    no change.
