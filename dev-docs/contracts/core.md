# C1: core types and engine interface

Owner: team 1. Consumers: team 2 (engines), team 3 (local API, events).
Work package W1, spec sections 3 and 4.

## The contract

The rustdoc of the `shrike-core` crate is the contract
(`cargo doc -p shrike-core --open`). This page lists what it contains, the
JSON shape other teams rely on, the compatibility rule, and every point where
the spec had to be interpreted or completed.

## Public types and traits

| Module | Items |
| --- | --- |
| `transaction` | `Transaction`, `TransactionId`, `ParseTransactionIdError`, `Client`, `Request`, `Header`, `HttpVersion`, `BodyState` |
| `normalised` | `NormalisedView`, `Field`, `FieldRef`, `LocationKind`, `NORMALISER_VERSION` |
| `phase` | `Phase`, `PhaseSet` |
| `decision` | `Decision`, `Verdict`, `Score`, `InvalidScore`, `Reason`, `InvalidReason`, `Finding` |
| `policy` | `Mode`, `FailMode`, `Action`, `FailureReason` |
| `engine` | traits `EngineFactory`, `Engine`; `EngineDeps`, `EngineCx`, `Outcome`, `Health`, `EngineError`, `EngineErrorKind`, `ConfigError`, `ConfigIssue` |
| `store` | traits `StateStore`, `ArtifactStore`, `MetricsRegistry`, `Counter`, `Gauge`, `Histogram`; `ArtifactRef`, `Sha256Digest`, `Artifact`, `InvalidArtifactRef`, `StoreError`, `MetricsError` |

The crate root re-exports all of them, plus `async_trait` and `Bytes`.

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

- `score` is a number from 0.0 to 1.0; anything else is rejected.
- `reason` is always present (see below) and matches `<engine>.<code>`.
- `findings` and `tags` are always written, empty if there are none, and
  default to empty when read.
- `range` is a byte range into the field's decoded value, `end` exclusive.
- Field names are byte strings. They serialize as JSON strings with invalid
  UTF-8 replaced by U+FFFD, so such a name does not round-trip unchanged.
  The name of a `path` or `body_raw` field is `""`.

Other shapes:

| Type | JSON |
| --- | --- |
| `FieldRef` | `{"kind":"query","name":"id"}` |
| `Health` | `{"state":"ready"}`, `{"state":"degraded","reason":"…"}`, `{"state":"failed","reason":"…"}` |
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
   (needs `&mut`, so only the pipeline calls it between phases) drops the
   cached view; it is then built once more with the body. In effect, at most
   once per phase input. The body sits on `Transaction`, not on `Request`,
   because it arrives in separate frames.
3. **Every decision has a reason.** Spec 3.4 does not say whether a `pass`
   has one. It is required, so events can always be filtered by reason; a
   pass names why (for example `ml.benign`).
4. **Reason format.** "Stable machine-readable code such as `ml.sqli`" is
   pinned as: engine kind (lowercase letter, then lowercase letters, digits,
   `_`), exactly one dot, a code of lowercase letters, digits and `_`, at
   most 64 bytes. Stricter than needed on purpose: loosening later is
   compatible, tightening is not.
5. **`partial_inspection` is a tag** (spec 9.1 says the decision is
   "flagged"). The constant is `Decision::PARTIAL_INSPECTION`. Tags are the
   place for such conditions; no new decision field.
6. **Engine error kinds.** Spec 3.6 and 9.2 name the failure reasons
   `deadline`, `engine_error` and `overloaded`. `EngineErrorKind` has
   `Deadline` (the engine saw the deadline pass and stopped), `Overloaded`
   and `Internal`; `EngineError::failure_reason()` maps them to the reason
   the pipeline records. A panic is the pipeline's to turn into
   `engine_error`.
7. **`failed` health carries a reason.** Spec 4.1 rule 8 gives a reason only
   to `degraded`. An operator needs to know why an engine failed too.
8. **Metrics registry shape.** Spec 4.1 says only "a metrics registry scoped
   to the engine". The trait registers one series (name, help, fixed label
   pairs) per call and returns a handle with no label lookup on the request
   path. Because label values come only from config (spec 6.8), they are
   known at build time. Rules: names start with `shrike_<kind>_`; the daemon
   adds a `config` label to every engine series so that two configs of one
   kind do not collide (this adds a label to the spec 9.6 metrics);
   registering an existing series returns it, because every config change
   rebuilds the instance. W6 implements it.
9. **State store.** Synchronous get, put and delete on byte keys, scoped to
   the config name; allowed in `build` and `observe`, never in `inspect`
   (spec 4.1 rule 6). No listing or transactions until an engine needs them
   (M2 learning).
10. **Artifact names.** `builtin:<name>` names are RFC 1123 labels, like every
    operator-visible name (`dev-docs/conventions.md`). The store verifies the
    digest before returning contents (spec 12.1).
11. **`observe` cannot see scratch state (spec).** Spec 4 passes no `EngineCx`
    to `observe`, so an engine that wants its own `inspect` result in the
    `log` phase must keep it itself. Fine for the MVP (no MVP engine uses
    `log`); M2 learning may want the signature changed. Not changed here.
12. **What `phases()` means for `log`.** `Phase::Log` in `phases()` means
    `observe` calls; `inspect` is never called with `Phase::Log`. The
    reserved response phases are never called in the MVP.
13. **Transaction fields beyond spec 3.1.** The protocol's REQ_HEADERS frame
    also carries the server port and the content length. They are not in
    spec 3.1 and are left out until something needs them.
14. **Client addresses.** Both `peer` and `address` are socket addresses with
    a port, as the protocol encodes them. `address` equals `peer` when the
    web server does no real-IP handling.
15. **HTTP version values** serialize as `http10`, `http11`, `http20`,
    `http30`, mirroring the protocol's 10, 11, 20, 30.
16. **Transaction id parsing** accepts only the canonical 26-character form
    (case-insensitive). The `ulid` crate alone would also accept values that
    overflow 128 bits and display differently.
17. **Config issue paths** are JSON Pointers relative to the engine config's
    `spec`; the daemon prefixes them with the resource path for the API's 422
    response. `ConfigError` always holds at least one issue.
18. **Final outcome.** `Outcome` holds the action, the status sent when
    blocked, the config that enforced the verdict (glossary name `config`),
    and the failure reason when a fail mode applied.
19. **Scores are `f32`.** Enough for a probability; `-0.0` is stored as
    `0.0` so that equality and ordering agree.
