# Shrike product specification

Accepted by the product owner on 2026-11-25. Imported into the repository on
2026-12-02 (work package X1 of [the plan](../plan.md)). **From now on this file
is the contract**; the original document outside the repository is no longer
maintained.

Changes made on import, and nothing else:

- Product and component names follow [decision 0001](../decisions/0001-product-names.md)
  (for example `wafd` is now `shriked`, `smartwaf_` is now `shrike_`).
- Section 1 links to an architecture proposal that lives outside the
  repository. It is background only; nothing in it overrides this file.

How to read it in this repository:

- Where the text says **architect**, read the lead of the team that owns the
  section (see [AGENTS.md](../../AGENTS.md) and the plan, section 4), escalating
  to the product owner for changes to sections 3, 4, 5 and 7 that alter a
  public interface.
- Where the text and the plan disagree about where a file lives (for example
  the plan puts the admin API contract in `dev-docs/contracts/admin-api/`
  while section 2.2 says `api/openapi.yaml`), the owning team decides when it
  creates the file and records the choice in `dev-docs/decisions/`.
- Changes to this file go through a pull request approved by the lead of every
  team that depends on the changed section.

## 1. Purpose and status

This document specifies Shrike so that coding agents can build it without further design decisions. The MVP (sections 2 to 14) is specified in build-ready detail. Later milestones (section 15) are specified to the level where their interfaces are fixed, so the MVP does not have to be reworked to admit them.

The words MUST, SHOULD and MAY are used in their usual normative sense. Where a number is a target that has not been measured yet, it is marked as an initial gate; the product owner may adjust it once the first measurements exist.

Background and rationale are in the [architecture proposal](https://claude.ai/artifact/49U1kW3AwxrYLF2iwE8PLs). The decisions below were agreed by the product owner on 24 November 2026 and are not reopened here.

| # | Decision |
| --- | --- |
| 1 | One daemon, `shriked`, holds all engines. Each web server gets a thin connector that talks to it over a Unix socket. |
| 2 | Rust for `shriked` and the nginx connector. Go for the OpenTofu provider and the control plane service. |
| 3 | The ML engine is a general model trained by us plus a per-site learned profile. The general model is in the MVP; learning mode follows directly after. |
| 4 | No IP list engine in the MVP. |
| 5 | The local API requires a generated token by default. An operator can turn authentication off. |
| 6 | Open source, free for everyone. |
| 7 | The MVP ships as Linux packages for virtual machines. No container image yet. |
| 8 | Live traffic may be used for training, but only on local infrastructure with local models. |
| 9 | Added latency on CPU: under 1 ms at the median and under 3 ms at the 99th percentile, to be validated by benchmark. |

### MVP in one paragraph

An operator installs two packages on a Linux VM that runs nginx: the daemon and the nginx module. They add one line to the nginx configuration. From then on every request is scored by a small ML classifier on CPU. The engine starts in detect mode and writes an event for every suspicious request. The operator reads events and metrics through the local API, marks false positives as legitimate, and switches the engine to block mode when satisfied.

## 2. System overview

### 2.1 Components

| Component | Language | Milestone | Role |
| --- | --- | --- | --- |
| `shriked` | Rust | MVP | Daemon: engines, policy pipeline, local API, metrics, event store. |
| nginx connector | Rust | MVP | Dynamic nginx module. Forwards request data, applies verdicts. |
| ML engine | Rust runtime, Python training | MVP | General attack classifier on CPU. |
| Training pipeline | Python | MVP | Builds, evaluates and exports models on the DGX Spark. |
| `shrike-bench` and test harness | Rust | MVP | Detection, false positive and performance measurement. |
| `shrikectl` and AI skill | Rust, Markdown | M2 | Command line client and agent instructions. |
| Site profile (learning mode) | Rust | M2 | Per-site learned model of normal traffic. |
| ModSecurity engine, IP filter engine | Rust with C++ library | M3 | Rule-based engines. |
| GPU tier | Rust, Python | M4 | Larger model with batching. |
| Control plane service `shrike-cp` | Go | M5 | Registry, config distribution, events, gateway. |
| Dashboard | TypeScript | M6 | Traffic analysis and reclassification. |
| OpenTofu provider | Go | M7 | Declarative configuration. |
| HAProxy, Traefik, Apache connectors | varies | M8 | Further web servers. |

### 2.2 Repository layout

One repository, `shrike-waf`, so that contracts and their implementations change together.

```
api/openapi.yaml            the local API contract, source of truth
crates/shrike-core/            transaction model, engine interface, pipeline, normaliser
crates/shrike-proto/           connector protocol codec, no_std compatible
crates/shriked/                the daemon binary
crates/engine-ml/           ML engine runtime
crates/engine-noop/         test engine with configurable delay and verdict
crates/shrike-bench/           load and replay tool
connectors/nginx/           nginx dynamic module
training/                   Python training pipeline
testdata/                   shared golden vectors (protocol frames, normaliser, model)
tests/e2e/                  end-to-end tests against real nginx
packaging/                  deb packaging, systemd unit, default config
docs/                       operator and developer documentation
```

Later milestones add `crates/shrikectl/`, `crates/engine-modsec/`, `crates/engine-ipfilter/`, `skill/`, `controlplane/` (Go), `provider/` (Go) and `connectors/<server>/`.

### 2.3 Licence and dependencies

All code is released under Apache-2.0. Every dependency MUST have a licence compatible with Apache-2.0 distribution. CI runs a licence check (`cargo-deny` for Rust, an equivalent for Python and Go) and fails on an unapproved licence. Training data sources are tracked separately, see section 10.

### 2.4 Supported platforms for the MVP

- Operating systems: Debian 12 and 13, Ubuntu 24.04 and 26.04.
- Architectures: x86-64 and ARM64. Both are built and tested in CI.
- nginx: the version packaged by each supported distribution, plus the current stable and mainline packages from nginx.org. The exact versions are pinned in `packaging/nginx-versions.toml`, and a module package is built for each.
- Minimum CPU features for x86-64: AVX2. `shriked` MUST detect a CPU without it at start and exit with a clear message.

## 3. Core model

Everything in this section lives in `crates/shrike-core` and is shared by the daemon and all engines.

### 3.1 Transaction

A transaction is one HTTP request and, later, its response. It carries:

- `id`: a ULID generated by `shriked`. It is also the event id and is returned to the connector.
- `site`: the site name sent by the connector.
- `client`: the socket peer address and the client address as the web server resolved it (after any real-IP handling).
- `request`: method, raw request target, HTTP version, TLS flag, headers in received order with original case, and the body when it was requested.
- `parsed`: a lazily built, cached, normalised view (section 3.2). It is built at most once per transaction and shared by all engines.
- `body_state`: none, complete, or truncated at the configured limit.

### 3.2 Normalised view and fields

The normaliser turns a request into a flat list of fields. A field has a location kind, a name, the raw bytes and the decoded bytes.

| Location kind | Source |
| --- | --- |
| `path` | The request path as one field. |
| `query` | Each query parameter value. The parameter name is a separate field with kind `query_name`. |
| `header` | Each header value, except those on the fixed skip list (`Host`, `Content-Length`, `Connection`, `Accept-Encoding`, and similar transport headers). |
| `cookie` | Each cookie value. The cookie name is a separate field with kind `cookie_name`. |
| `form` | Each parameter of an `application/x-www-form-urlencoded` body, names as `form_name`. |
| `json` | Each string leaf of a JSON body, named by its path, such as `user.address[0].city`. Keys as `json_name`. |
| `multipart` | Each text part of a `multipart/form-data` body. The part name is a separate field with kind `multipart_name`, and a file part's filename has kind `multipart_filename`. File contents are not inspected in the MVP, except where parsers could disagree on whether a part is a file. |
| `body_raw` | The body as one field when its content type is none of the above. |

Each kind has a numeric id, shared with the model's location tokens and the training data: `path` 0, `query` 1, `query_name` 2, `header` 3, `cookie` 4, `form` 5, `form_name` 6, `json` 7, `json_name` 8, `multipart` 9, `body_raw` 10, `cookie_name` 11, `multipart_name` 12, `multipart_filename` 13. Ids are append-only and never reused.

Decoding rules. There is exactly one implementation, in Rust; the training code calls it through bindings (section 10.1):

1. Percent-decode repeatedly until the value stops changing, at most three rounds. Invalid escapes are kept literally.
2. In `query` and `form` kinds, `+` becomes a space before percent-decoding.
3. Bytes are never case-folded and never Unicode-normalised, except that fullwidth ASCII (U+FF01 to U+FF5E, and U+3000) is folded to ASCII after percent-decoding (decision 0021). Invalid UTF-8 is kept as bytes.
4. Limits: at most 512 fields per request, JSON depth at most 32. When a limit is hit, the remaining data becomes one `body_raw` field and the transaction is flagged `partial_parse`.

Behaviour is pinned by golden vectors in `testdata/normaliser/`: request inputs with the exact expected field list. The normaliser carries a version number that is raised on any change to its output, and model bundles record the version they were trained with.

### 3.3 Phases

| Phase | When | MVP |
| --- | --- | --- |
| `request_headers` | Request line and headers are available. | Yes |
| `request_body` | The body, or its inspected prefix, is available. | Yes |
| `response_headers`, `response_body` | Reserved. Present in the interface and protocol, not implemented. | No |
| `log` | After the verdict is sent. Off the request path. For engines that learn. | Yes |

### 3.4 Decision

An engine returns one decision per phase:

- `verdict`: `pass` (no opinion), `block`, or `allow` (stop the chain and let the request through, for allow lists).
- `score`: 0.0 to 1.0, the engine's confidence that the request is an attack.
- `reason`: a stable machine-readable code such as `ml.sqli` or `modsec.942100`.
- `message`: one human-readable sentence.
- `findings`: zero or more entries, each with the field location, attack class, score and the byte range that triggered it.
- `tags`: free-form strings for filtering.

### 3.5 Policy and pipeline

A policy is an ordered list of engine entries. Each entry names an engine config and a mode.

| Mode | Effect |
| --- | --- |
| `off` | The engine is not called. |
| `detect` | The engine is called. Its decision is recorded. A `block` is logged as `would_block` and not enforced. An `allow` does not stop the chain. |
| `block` | The engine is called and its `block` or `allow` is enforced. |

Pipeline rules:

1. For each phase, engines run in policy order. The first enforced `block` or `allow` ends the transaction's pipeline for all remaining phases.
2. After `request_headers`, `shriked` requests the body only if the request has one, the policy enables body inspection, and at least one active engine declared the `request_body` phase.
3. If no engine enforces a verdict, the request is allowed.
4. Exceptions (section 6.4) are applied by the pipeline before an engine is called: they either skip an engine for the transaction or remove specific fields from what that engine sees.
5. After the verdict is sent, the `log` phase runs for every engine that declared it, with the final outcome attached.

### 3.6 Deadlines and fail behaviour

- Each transaction has a deadline inside `shriked`, default 20 ms from receipt of the headers, configurable per site.
- The deadline measures engine time, not the client's upload. While `shriked` waits for the request body after asking for it (`NEED_BODY`, section 5), the deadline is paused, the same way the connector pauses its own timeout while it reads the body. The connector sends the body as soon as it holds the body limit (or the whole body, if shorter), so the wait depends on the limit, not on the size of the upload (8.3). The wait is bounded by a fixed idle limit of 60 s, the longest gap before the first body frame and between two body frames (like nginx's `client_body_timeout`); when it passes, the fail mode applies with reason `deadline`. See decision 0007.
- When the deadline passes, `shriked` stops waiting for engines and answers according to the site's fail mode: `open` (allow, default) or `closed` (block with status 503). The event records reason `deadline`.
- An engine that returns an error, panics, or reports `failed` health is recorded with reason `engine_error` (or `overloaded`), and the pipeline continues, so a later engine can still enforce a verdict. If none does, the site's fail mode applies when the pipeline ends, with the first failure's reason. This holds for engines in `detect` mode too. An answer that arrives after the deadline is discarded and treated as `deadline`. A panic in one engine MUST NOT take down the daemon. See decision 0007.
- The connector has its own, longer timeout for the case that `shriked` does not answer at all (section 8).

## 4. Engine interface

Engines are Rust crates compiled into `shriked`. Out-of-process engines are not part of this specification. The contract is given here as signatures; they define the interface and are not an implementation.

```rust
/// Registered once per engine kind at daemon start.
pub trait EngineFactory: Send + Sync {
    /// Stable kind name: "ml", "modsec", "ipfilter", "noop".
    fn kind(&self) -> &'static str;
    /// JSON Schema of this engine's config `spec`. Served by the API.
    fn config_schema(&self) -> serde_json::Value;
    /// Validate a config and build an immutable engine instance from it.
    fn build(&self, spec: &serde_json::Value, deps: &EngineDeps)
        -> Result<Arc<dyn Engine>, ConfigError>;
}

#[async_trait]
pub trait Engine: Send + Sync {
    /// Phases this instance wants to be called in.
    fn phases(&self) -> PhaseSet;
    /// Inspect one phase of one transaction. Must respect `cx.deadline`.
    async fn inspect(&self, phase: Phase, tx: &Transaction, cx: &mut EngineCx)
        -> Result<Decision, EngineError>;
    /// Called off the request path after the verdict, if `log` is in phases().
    async fn observe(&self, tx: &Transaction, outcome: &Outcome) {}
    /// Liveness and readiness of this instance.
    fn health(&self) -> Health;
}
```

### 4.1 Rules of the contract

1. **Instances are immutable.** A config change builds a new instance and the pipeline swaps the pointer. Transactions in flight finish on the old instance. This is the only reload mechanism, and it makes every config change atomic.
2. **Build validates.** `build` MUST fail on any invalid config, including a missing or corrupt artifact. A failed build leaves the running instance untouched.
3. **State that outlives an instance** (learned profiles, counters) is kept in the `StateStore` passed in `EngineDeps`, keyed by engine config name. Engines MUST NOT write files anywhere else.
4. **`EngineDeps`** provides: the state store, the artifact store (read-only access to models and rulesets by digest), a metrics registry scoped to the engine, and a logger.
5. **`EngineCx`** provides: the deadline, per-transaction scratch state that persists between phases of the same transaction, and the list of fields the pipeline has excluded for this engine.
6. **No blocking calls** inside `inspect`. CPU work up to the deadline is allowed. Engines that batch (GPU) await a channel.
7. **Engines never see redacted data.** Redaction applies only to what is stored in events.
8. **Health** is one of `ready`, `degraded` (working with reduced capability, with a reason) or `failed`. A `failed` engine is skipped and treated as an engine error under the site's fail mode.

### 4.2 The no-op engine

`engine-noop` is a test engine and is not shipped in release packages. Its config sets a fixed verdict, a fixed or randomised delay, and an error rate. It exists so that the pipeline, the protocol and the performance of the link can be tested and benchmarked without any real engine.

## 5. Connector protocol

The protocol is version 1. It is implemented once, in `crates/shrike-proto`, and used by both the daemon and the nginx connector. The crate MUST build without the standard library so that it can be linked into a web server module.

### 5.1 Transport

- A Unix stream socket at `/run/shrike/shriked.sock`, mode 0660, owner `shrike`, group `shrike`. The web server's user is added to that group by the module package.
- A loopback TCP listener MAY be enabled in the daemon config for connectors that cannot use Unix sockets. It is off by default.
- Connections are persistent and multiplexed: many transactions share one connection, each identified by a stream id. A connector opens one connection per worker process by default.
- The protocol makes no assumption about the transport beyond an ordered byte stream, so the transport can be replaced later.

### 5.2 Framing

All integers are little-endian. Every frame has a 16-byte header followed by the payload.

```
offset  size  field
0       4     payload length in bytes (max 1 MiB)
4       1     frame type
5       1     flags
6       2     reserved, must be zero
8       8     stream id (0 for connection-level frames)
```

String encodings: `str16` is a 2-byte length followed by bytes, `str32` a 4-byte length followed by bytes. An address is one family byte (4 or 6), then 4 or 16 address bytes, then a 2-byte port.

### 5.3 Frame types

| Type | Name | Direction | Payload |
| --- | --- | --- | --- |
| 0x01 | HELLO | connector to daemon | magic `SWAF`, protocol version (u16), connector kind (str16), connector version (str16), web server version (str16), process id (u32) |
| 0x02 | HELLO\_ACK | daemon to connector | protocol version (u16), daemon version (str16), instance id (str16), max concurrent streams (u32) |
| 0x10 | REQ\_HEADERS | connector to daemon | site (str16), peer address, client address, server port (u16), HTTP version (u8: 10, 11, 20, 30), method (str16), request target (str32), content length (i64, -1 if unknown), header count (u16), then per header: name (str16), value (str32) |
| 0x11 | REQ\_BODY | connector to daemon | raw body bytes, at most 64 KiB per frame |
| 0x20 | VERDICT | daemon to connector | action (u8), HTTP status (u16), transaction id (16 bytes), score (u8, 0 to 100), reason (str16), body limit (u32) |
| 0x30, 0x31 | RESP\_HEADERS, RESP\_BODY | reserved | Not used in version 1. |
| 0x40 | ABORT | connector to daemon | none. The client went away or the connector timed out. |
| 0x50, 0x51 | PING, PONG | either | 8 opaque bytes, echoed. |
| 0x7F | ERROR | either | code (u16), message (str16). On stream 0 it is fatal for the connection. |

Flags: on REQ\_HEADERS, bit 0 means the request has no body and bit 1 means TLS. On REQ\_BODY, bit 0 marks the last frame and bit 1 means the connector stopped at the body limit while more body exists.

VERDICT actions: 0 `ALLOW`, 1 `BLOCK`, 2 `NEED_BODY`. `NEED_BODY` is only valid as the answer to REQ\_HEADERS and carries the body limit in bytes. Action 3, DECEIVE, is reserved for deceptive responses (section 15.9). A connector that receives an action it does not implement MUST treat it as BLOCK with the status given, so the MVP module stays compatible when the feature arrives.

### 5.4 Stream lifecycle

1. The connector sends HELLO on a new connection and waits for HELLO\_ACK. A version the daemon does not support is answered with ERROR and the connection is closed.
2. For each request the connector picks a new stream id, increasing within the connection, and sends REQ\_HEADERS.
3. The daemon answers with a VERDICT. `ALLOW` and `BLOCK` end the stream.
4. On `NEED_BODY` the connector sends REQ\_BODY frames up to the limit, the last one flagged, and the daemon answers with a final `ALLOW` or `BLOCK`.
5. The connector MAY send ABORT at any time. The daemon then drops the stream and sends nothing more for it.
6. If the daemon is over its stream limit or is shedding load, it answers a stream with ERROR code `OVERLOADED`, and the connector applies its fail mode.

### 5.5 Compatibility rules

- Frame types 0x80 and above are extensions. A receiver MUST ignore extension types it does not know.
- New fields are only ever appended to a payload. A receiver MUST ignore trailing bytes it does not understand.
- Any other change requires a new protocol version.

### 5.6 Conformance

`testdata/proto/` holds golden frames: byte sequences with their decoded meaning, and invalid sequences with the expected error. The codec MUST pass them, and it MUST be fuzz-tested (section 11). A decoder MUST never read beyond a frame, allocate more than the declared limits, or panic on any input.

## 6. The daemon, `shriked`

### 6.1 Process model

- One process, running as the unprivileged user `shrike`, managed by systemd with readiness notification.
- An asynchronous multi-threaded runtime. The number of worker threads defaults to the number of CPU cores and is configurable.
- `SIGTERM` stops accepting new streams, finishes transactions in flight for up to 5 seconds, then exits. `SIGHUP` reloads file-origin resources.
- The daemon makes no outbound network connections in the MVP.
- Memory MUST stay bounded under any input: every queue, buffer and cache has a configured maximum.

### 6.2 Daemon configuration

One file, `/etc/shrike/shriked.yaml`, read at start. It configures the process, not security behaviour. Unknown keys are an error.

```yaml
instance:
  name: web-01                 # default: hostname
  labels: {env: prod}
connector:
  socket: /run/shrike/shriked.sock
  tcp_listen: null             # e.g. 127.0.0.1:7481, off by default
  max_streams_per_connection: 4096
api:
  listen: 127.0.0.1:7480
  auth: token                  # token | none
  token_file: /etc/shrike/api-token
  tls: null                    # {cert_file, key_file}
  metrics_public: true         # /metrics and /healthz without token
runtime:
  worker_threads: auto
resources_dir: /etc/shrike/resources
state_dir: /var/lib/shrike
events:
  max_bytes: 1073741824        # 1 GiB
  max_age_days: 7
  capture_body_bytes: 8192
  clean_sample_ratio: 0.0      # fraction of clean requests stored
  redaction: default           # see 6.7
```

Start-up rules: if `api.token_file` does not exist and `auth` is `token`, the daemon generates a 256-bit random token and writes it with mode 0600. The daemon MUST refuse to start if `api.listen` is not a loopback address and either `auth` is `none` or `tls` is not set.

### 6.3 Resources

Security behaviour is described by four kinds of declarative resources. The same schema is used in YAML files and in the API's JSON.

| Kind | Fields | Meaning |
| --- | --- | --- |
| `Site` | `name`, `policy`, `fail_mode` (`open` or `closed`), `deadline_ms` | Binds a connector's site name to a policy. |
| `Policy` | `name`, `body.inspect`, `body.max_bytes`, `block.status`, `engines[]` with `config` and `mode` | The ordered engine list, see 3.5. |
| `EngineConfig` | `name`, `engine` (kind), `spec` | Engine-specific settings, validated against the engine's schema. |
| `Exception` | `name`, `site`, `engines[]`, `match`, `action`, `reason`, `source_event` | A scoped exemption, see 6.4. |

```yaml
kind: EngineConfig
name: ml-default
engine: ml
spec:
  model: builtin:general
  sensitivity: medium
---
kind: Policy
name: default
body: {inspect: true, max_bytes: 131072}
block: {status: 403}
engines:
  - {config: ml-default, mode: detect}
---
kind: Site
name: default
policy: default
fail_mode: open
deadline_ms: 20
```

Rules:

1. Every resource has an origin. Resources loaded from `resources_dir` have origin `file`; they are read-only through the API and are re-read on reload. Resources created through the API have origin `api` and are stored under `state_dir`.
2. Names are unique per kind across both origins. On a clash the file wins and the daemon logs an error.
3. A change set is validated as a whole: references resolve, every engine config builds. Only then is it activated, atomically. An invalid change set is rejected and the running configuration stays.
4. A request for a site name that does not exist uses the site named `default`. If there is none, the request is allowed and counted in a metric.
5. The packages install the three resources shown above, so a fresh installation works in detect mode with no editing.

### 6.4 Exceptions

An exception narrows what an engine inspects. `match` may combine: `path` (exact, prefix or a pattern with `*`), `method`, and `field` (location kind and name). `action` is either `skip_engine` (the listed engines are not called for matching requests) or `exclude_field` (the matching fields are hidden from the listed engines). An exception without a `field` MUST use `skip_engine`. Exceptions are evaluated by the pipeline, so they work the same for every engine.

### 6.5 Revisions

Every activated change produces a revision: a monotonically increasing number and a full snapshot of the active resources. The daemon keeps the last 50. Rolling back activates an earlier snapshot of the `api`-origin resources as a new revision. The current revision number is attached to every event and exported as a metric.

### 6.6 Artifacts

An artifact is an immutable file addressed by its SHA-256 digest: a model bundle in the MVP, a ruleset bundle later. Packaged artifacts live in `/usr/share/shrike/artifacts/` and are referenced as `builtin:<name>`. Uploaded artifacts live in `state_dir/artifacts/` and are referenced as `sha256:<digest>`. An artifact that is referenced by any revision still kept MUST NOT be deleted.

### 6.7 Events

An event is written when at least one engine reported a score at or above its detect threshold, when a verdict was enforced, when the fail mode was applied, or when the request was picked by clean sampling.

An event holds: id, time, site, client address, method, request target, headers, the body prefix up to `capture_body_bytes`, each engine's decision with findings, the final action, timings per engine, the config revision, flags such as `partial_parse`, and a label (`none`, `legit` or `attack`).

- **Storage** is an embedded SQLite database under `state_dir`, written by a dedicated thread in batches. The request path hands events over through a bounded queue. If the queue is full the event is dropped and a counter is incremented; the request is never delayed.
- **Retention** is enforced by size and age, oldest first. Labelled events are kept twice as long.
- **Redaction** happens before an event is queued. The default rule set replaces the values of `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie` and `X-Api-Key` headers, and of any parameter whose name matches `pass`, `pwd`, `secret`, `token`, `card`, `cvv` or `ssn` (case-insensitive), with a placeholder that records only the length. A field that triggered a finding keeps the 256 bytes around the triggering range, because that is the evidence an operator needs. Operators can extend the rule set.

### 6.8 Metrics

Prometheus text format at `/metrics`. All names start with `shrike_`. The MVP set:

| Metric | Type | Labels |
| --- | --- | --- |
| `requests_total` | counter | `site`, `action` (allow, block, fail\_open, fail\_closed) |
| `transaction_duration_seconds` | histogram | `site` |
| `engine_decisions_total` | counter | `site`, `engine`, `mode`, `verdict` |
| `engine_inspect_duration_seconds` | histogram | `engine`, `phase` |
| `engine_health` | gauge | `engine`, `config` |
| `failures_total` | counter | `site`, `reason` (deadline, engine\_error, overloaded) |
| `connector_connections` | gauge | `kind` |
| `streams_in_flight` | gauge | none |
| `events_written_total`, `events_dropped_total` | counter | none |
| `config_revision` | gauge | none |
| `build_info` | gauge | `version`, `commit` |

Histogram buckets for durations run from 50 microseconds to 100 ms. Label values come only from configuration, never from request data, so cardinality stays bounded.

### 6.9 Logging

Structured JSON lines to standard output, collected by journald. Request payloads MUST NOT appear in logs at any level below `trace`, and `trace` MUST NOT be the default in any shipped configuration.

## 7. Local API

### 7.1 Principles

- `api/openapi.yaml` (OpenAPI 3.1) is the contract and is written before the implementation. The server is tested against it, and all later clients (`shrikectl`, the provider, the gateway) are generated from it.
- HTTP/1.1 with JSON bodies. All paths are under `/v1`. Additive changes stay in `/v1`; a breaking change needs `/v2`.
- Authentication is a bearer token in the `Authorization` header, compared in constant time. There is no authorization: a valid token may do everything. With `auth: none`, no header is needed.
- Errors use the problem details format (`application/problem+json`, RFC 9457) with a stable `type` and, for validation errors, a list of failing paths.
- Every resource response carries an `ETag`. Writes accept `If-Match`, and a mismatch returns 412, so that two clients cannot silently overwrite each other.
- List endpoints are paginated with an opaque `cursor` and a `limit` of at most 1000.

### 7.2 Endpoints

| Method and path | Purpose |
| --- | --- |
| `GET /healthz` | 200 when the daemon can serve verdicts. No token when `metrics_public` is true. |
| `GET /metrics` | Prometheus metrics. Same token rule. |
| `GET /v1/status` | Version, instance name and labels, uptime, current revision, connected connectors, health per engine instance. |
| `GET /v1/engines` | Registered engine kinds with version. |
| `GET /v1/engines/{kind}/schema` | JSON Schema of that engine's config `spec`. |
| `GET /v1/sites`, `GET, PUT, DELETE /v1/sites/{name}` | Site resources. |
| `GET /v1/policies`, `GET, PUT, DELETE /v1/policies/{name}` | Policy resources. |
| `PATCH /v1/policies/{name}/engines/{config}` | Change only the mode of one engine entry. Body: `{"mode": "block"}`. |
| `GET /v1/engine-configs`, `GET, PUT, DELETE /v1/engine-configs/{name}` | Engine config resources. |
| `GET /v1/exceptions`, `GET, PUT, DELETE /v1/exceptions/{name}` | Exception resources. |
| `POST /v1/apply` | Apply several resources of any kind as one atomic change set. `?dry_run=true` validates only. |
| `POST /v1/reload` | Re-read file-origin resources. Same effect as `SIGHUP`. |
| `GET /v1/revisions`, `GET /v1/revisions/{n}` | Revision history and snapshots. |
| `POST /v1/revisions/{n}/rollback` | Activate an earlier snapshot as a new revision. |
| `GET /v1/artifacts`, `POST /v1/artifacts` | List artifacts; upload one as a binary body. The response contains its digest. |
| `GET, DELETE /v1/artifacts/{digest}` | Artifact metadata; delete if unreferenced. |
| `GET /v1/events` | Query events. Filters: `since`, `until`, `site`, `action`, `engine`, `reason`, `min_score`, `label`, `client`, `path`. Newest first. |
| `GET /v1/events/{id}` | One event in full. |
| `POST /v1/events/{id}/label` | Set the label. Body: `{"label": "legit", "create_exception": true}`. |
| `GET /v1/events/summary` | Counts grouped by a chosen dimension (`reason`, `path`, `client`, `site`) over a time range. |

### 7.3 Behaviour that needs spelling out

1. **Writes are whole-resource.** `PUT` replaces the resource. A `PUT` or `DELETE` on a file-origin resource returns 409 with a message naming the file.
2. **Validation before activation.** Every write goes through the change set validation in 6.3. A failure returns 422 and changes nothing.
3. **Deleting something in use** (a policy referenced by a site, a config referenced by a policy) returns 409 and names the referrer.
4. **Labelling an event as legitimate with `create_exception`** creates an `Exception` with origin `api`, derived from the event: the site, the exact path, and one `exclude_field` entry per finding, scoped to the engine that produced it. The response contains the created exception so the caller can show or adjust it. Without findings, no exception is created and the response says so.
5. **Responses to write operations** include the new revision number.
6. **Rate limiting.** Failed authentication attempts are limited to 10 per second for the whole API, after which the daemon answers 429. This bounds token guessing from a local process.
7. **The API never returns the token**, and no endpoint changes daemon configuration from `shriked.yaml`.

## 8. nginx connector

### 8.1 Form

A dynamic module, `ngx_http_shrike_module`, loaded with `load_module`. It is written in Rust on the official `ngx` bindings and uses `shrike-proto` for the wire format. It contains no security logic. If the bindings turn out not to support the non-blocking body handling described below, the fallback is a C module of the same behaviour, using a C header generated from `shrike-proto`; that switch needs the architect's sign-off because it changes the build.

### 8.2 Directives

| Directive | Context | Default | Meaning |
| --- | --- | --- | --- |
| `shrike on \| off` | http, server, location | `off` | Enable inspection. |
| `shrike_site <name>` | http, server, location | `default` | Site name sent to the daemon. |
| `shrike_socket <path>` | http | `unix:/run/shrike/shriked.sock` | Where the daemon listens. |
| `shrike_fail_mode open \| closed` | http, server, location | `open` | What to do when the daemon gives no answer. |
| `shrike_timeout <time>` | http, server, location | `50ms` | How long to wait for a verdict. |
| `shrike_connections <n>` | http | `1` | Connections to the daemon per worker. |

The operator's whole configuration is one line, `shrike on;` in the `http` block: the module package installs the `load_module` snippet where the distribution's `nginx.conf` already includes it (13.1).

### 8.3 Behaviour

1. The module registers a handler in the access phase. It acts on main requests only; subrequests and internal redirects are not inspected again.
2. It sends REQ\_HEADERS and suspends the request without blocking the worker. All socket I/O uses nginx's event loop.
3. On `NEED_BODY` it reads the client body through nginx's normal body reader and sends the first bytes up to the body limit as soon as it has them (the whole body if it is shorter), flagged truncated if more follows; it does not wait for the rest of the upload. A `BLOCK` (or fail mode `closed`) is answered at once, even while the upload continues. On `ALLOW` the request continues once nginx has the whole body, which is passed to the upstream unchanged.
4. On `ALLOW` the request continues. On `BLOCK` the module finishes the request with the status from the verdict. The response body is a short built-in page showing the transaction id; operators can replace it with nginx's own `error_page`.
5. It sets the variables `$shrike_action`, `$shrike_id`, `$shrike_score` and `$shrike_reason` for use in access logs.
6. The client address it sends is the one nginx holds after real-IP processing; the peer address is the socket's.
7. If the client disconnects while a verdict is pending, the module sends ABORT.

### 8.4 Failure handling

- No verdict within `shrike_timeout`: apply the fail mode, send ABORT, and count it.
- No connection to the daemon: apply the fail mode immediately without waiting, and reconnect in the background with exponential backoff from 100 ms to 1 s, so that inspection resumes within about a second of the daemon's return (14.3 step 6).
- The module logs at `error`, rate-limited, when it cannot reach the daemon, when the daemon is ready again, and how many requests got the fail mode: nginx's default `error_log` level is `error`, and inspection being off is something the operator must act on.
- A stream ERROR or `OVERLOADED`: apply the fail mode.
- In fail mode `closed` the module answers 503.
- A reload or restart of nginx or of the daemon MUST NOT cause requests to hang. Each case is an end-to-end test.

### 8.5 Known limits, to be documented for operators

- When the policy asks for the body, the module has nginx buffer it before the request continues (memory, then `client_body_temp_path`), also under `proxy_request_buffering off`. A client that streams its body and waits for answers before finishing it stalls until `client_body_timeout`. Use `shrike off` in such locations. gRPC requests (`content-type: application/grpc*`) are inspected on headers only: the module answers `NEED_BODY` with an empty body flagged truncated.
- A WebSocket connection is inspected at its handshake only.
- Bodies longer than the policy's limit are inspected up to the limit, and the event is flagged.
- A client that sends nothing for 60 s while its body is awaited gets the fail mode (3.6); the inspection never depends on how long a large upload takes in total.
- HTTP/2 and HTTP/3 need no special handling; the module sees requests after nginx has decoded them.

## 9. ML engine

The MVP ML engine is the general attack classifier, tier 1, on CPU. It scores each field of a request and reports the worst one. The site profile and the GPU tier are later milestones (section 15) and plug into the same engine.

### 9.1 Scoring path

1. **Take the fields** from the normalised view (3.2), minus those excluded by exceptions and those of location kinds switched off in the config.
2. **Prefilter.** A field is cleared without scoring when its decoded value is empty, or is at most 256 bytes long, consists only of ASCII letters, digits and the characters `_ - . , @ :`, and does not contain `..`. Values with whitespace are always scored.
3. **Cache.** The remaining fields are looked up in a score cache keyed by location class and a hash of the decoded bytes. Repeated values such as user agents and cookies are scored once. The cache holds 65,536 entries per engine instance, least recently used first out, and starts empty for every new instance.
4. **Window.** Each uncached field is cut into windows of 256 bytes with a stride of 192, at most 8 windows per field, taking the first 4 and the last 4 when the field is longer. Each window is prefixed with a token for its location class.
5. **Infer.** All windows of the request go through the model in one batch.
6. **Aggregate.** A field's score is the highest score among its windows. The request's score is the highest field score. The decision's reason is `ml.<class>` of that field, and every field at or above the detect threshold becomes a finding.

A request may use at most `max_windows` windows, 32 by default. When a request needs more, the engine scores the first 32, flags the decision `partial_inspection`, and reports reason `ml.budget` at the detect threshold. This closes the evasion path of padding a request with many fields, without making inference time unbounded.

### 9.2 Model

- **Input:** a sequence of up to 257 tokens from a vocabulary of 256 byte values, 16 location class tokens and one padding token.
- **Output:** probabilities over 8 classes: `benign`, `sqli`, `xss`, `cmdi`, `traversal`, `ssti`, `xxe`, `other_attack`. A window's score is one minus the `benign` probability.
- **Baseline architecture:** a byte embedding of width 64, four residual blocks of depthwise-separable one-dimensional convolutions (128 channels, kernel 7, dilations 1, 2, 4, 8), global max and mean pooling, one hidden layer of 128, and the output layer.
- **Constraints:** at most 3 million parameters, 8-bit quantised, exported as ONNX. The ML agents MAY replace the baseline architecture with another one, provided it stays within these constraints and passes every gate in section 11.
- **Runtime:** ONNX Runtime with the CPU provider, one thread per inference call. Inference MUST NOT starve the API or the connector I/O; the implementation uses a bounded worker pool, and a full pool is an engine error of kind `overloaded`.

### 9.3 Model bundle

A model is shipped as one artifact, a tar file with the extension `.swm`:

| File | Content |
| --- | --- |
| `manifest.json` | Name, version, bundle format version, normaliser version, prefilter version, window parameters, class list, calibrated thresholds, evaluation metrics, hash of the training data manifest, source commit, licence. |
| `model.onnx` | The quantised model. |
| `vectors.jsonl` | At least 200 golden inputs with expected class probabilities. |
| `MODEL_CARD.md` | What the model was trained on, how it was evaluated, known weaknesses. |

When the engine builds an instance it MUST check that it supports the bundle format, that the bundle's normaliser and prefilter versions equal its own, and that running the golden vectors reproduces the expected probabilities within 0.02. Any failure fails the build, so a model that the runtime would interpret differently from the training code can never become active.

### 9.4 Thresholds and sensitivity

The manifest carries a detect and a block threshold for each of three sensitivities. They are calibrated on the benign validation set to these request-level false positive rates:

| Sensitivity | Block threshold calibrated to | Detect threshold calibrated to |
| --- | --- | --- |
| `low` | 0.001% | 0.01% |
| `medium` (default) | 0.01% | 0.1% |
| `high` | 0.1% | 1% |

A config MAY give explicit `thresholds` instead of a sensitivity. To be plain about what these numbers mean: at 0.01%, a site with a million requests a day would still see about a hundred false blocks a day from the general model alone. Exceptions, and from M2 the site profile, are what bring that down for a specific site, and this is why detect mode is the default.

### 9.5 Engine config

```yaml
kind: EngineConfig
name: ml-default
engine: ml
spec:
  model: builtin:general        # or sha256:<digest>
  sensitivity: medium           # low | medium | high
  thresholds: null              # or {detect: 0.62, block: 0.97}
  locations: all                # or a list of location kinds
  max_windows: 32
  runtime:
    provider: cpu               # cuda and tensorrt are reserved for M4
    workers: auto
```

### 9.6 Engine-specific metrics

`shrike_ml_fields_total` with label `outcome` (`prefiltered`, `cached`, `scored`), `shrike_ml_windows_per_request` (histogram), `shrike_ml_inference_duration_seconds` (histogram), `shrike_ml_model_info` (gauge with labels `name`, `version`, `digest`).

## 10. Training pipeline and data

### 10.1 Environment

The pipeline lives in `training/`, is written in Python with PyTorch, and runs on the DGX Spark. Dependencies are pinned in a lock file. It MUST also run on a CPU-only Linux VM with a tiny dataset, so that CI can exercise every stage end to end in a few minutes.

The pipeline does not reimplement request parsing. It calls the Rust normaliser, prefilter and windowing from `shrike-core` through Python bindings, so that training and serving cannot drift apart.

### 10.2 Stages

Each stage is a command with declared inputs and outputs, and `make model` runs them all.

| Stage | Does |
| --- | --- |
| `ingest` | Reads every source in the data manifest, verifies its hash, converts it to the common record format: a full HTTP request or a single field value, with class label, source and licence. |
| `extract` | Runs requests through the normaliser, prefilter and windowing. Deduplicates. |
| `split` | Assigns train, validation and test by source, never by random row (10.4). |
| `augment` | Applies encoding and obfuscation variants to training attacks: URL and double URL encoding, case changes, SQL comments, whitespace variants, Unicode escapes. |
| `train` | Trains the model with fixed seeds. Logs to a local experiment tracker. |
| `calibrate` | Fits the thresholds of 9.4 on the validation set, at request level, by replaying requests through the real Rust engine. |
| `export` | Exports to ONNX, quantises, checks that quantisation costs at most 0.5 percentage points of detection at the medium block threshold, generates golden vectors. |
| `evaluate` | Produces the evaluation report against the test set (section 11.3). |
| `bundle` | Builds the `.swm` artifact and the model card. |

### 10.3 Data sources

Every source is listed in `training/data/manifest.yaml` with its origin, licence, hash, and whether it may be used for training or for evaluation only. A source with an unclear licence is evaluation-only until cleared.

**Attack data**

- Public payload collections, such as PayloadsAllTheThings, SecLists and FuzzDB.
- The OWASP Core Rule Set regression tests.
- Traffic generated by running attack tools (for example sqlmap, commix, XSStrike, tplmap) against deliberately vulnerable applications (for example DVWA, Juice Shop, WebGoat) in an isolated network, recorded through `shriked`.
- Public research datasets such as CSIC 2010 and ECML/PKDD 2007, subject to the licence check.

**Benign data**

- Live traffic from the product owner's sites, captured by `shriked` with clean sampling switched on (10.5).
- Scripted use of open-source web applications installed locally.
- Hard negatives, generated locally: ordinary text that looks dangerous to a naive model. Names with apostrophes, prose that mentions SQL or shell commands, code snippets in forum posts, Markdown, mathematical expressions, long URLs, Base64 and JSON blobs.

The benign test set MUST contain at least one million requests, because a false positive rate of 0.01% cannot be measured on less.

### 10.4 Splits

The test set exists to measure generalisation, so it MUST contain attack tools, payload families and benign applications that are absent from training. It also contains an evasion subset: attacks transformed by obfuscations that are not in the training augmentation list. Test data MUST NOT be used for training, calibration or model selection, and the pipeline enforces this by source name.

### 10.5 Handling live traffic

Live traffic is the most valuable input and the most sensitive. These rules implement decision 8.

1. Captured events are exported from an instance with `shriked events export` to a file and moved to the Spark by the operator. Nothing is uploaded automatically.
2. Live traffic, and anything derived from it that could reveal its content, MUST stay on infrastructure the product owner controls. It MUST NOT be sent to any cloud API, including for labelling or analysis.
3. Event redaction (6.7) applies at capture, before data leaves the instance.
4. On the Spark, live data is stored on an encrypted volume with a retention period set in the data manifest.
5. Live traffic is unlabelled and will contain attacks. Requests flagged by the current model are held out of the benign set and placed in a review queue. Unflagged requests enter the benign set marked `presumed_benign`. Review is done by a person, optionally assisted by a language model running locally on the Spark.
6. There are two model lines. The public model, shipped in the packages, is trained only on public and synthetic data; live traffic MUST NOT be used to train it or to distil into it, and the pipeline enforces this through a per-source flag in the data manifest. The private model is trained on live traffic as well, is never published, and is installed on the product owner's instances as an uploaded artifact. Live traffic MAY be used to evaluate the public model, since only aggregate numbers are reported. Both lines are built by the same pipeline and must pass the same gates.

### 10.6 Building on existing models

Tier 1 is small enough to train from scratch. Building on existing work applies to tier 2: an open pre-trained encoder with an Apache-2.0 or MIT licence, fine-tuned on our data. Candidates are evaluated by experiment, with byte-level or character-level encoders preferred because attacks live in punctuation that subword tokenisers handle poorly. Once tier 2 exists, tier 1 is retrained by distillation from it. In the MVP, tier 2 is optional; tier 1 MUST pass its gates on supervised training alone.

## 11. Testing and performance

Every number in this section is an initial gate. It is a release blocker as written, and it is revisited once after the first full measurement on the reference machine, with the product owner deciding any change.

### 11.1 Test levels

| Level | Scope | Runs |
| --- | --- | --- |
| Unit | Every crate. Line coverage of `shrike-core` and `shrike-proto` at least 85%. | Every pull request |
| Golden vectors | Protocol frames, normaliser output, model outputs. | Every pull request |
| Fuzzing | Protocol decoder, URL decoding, JSON and multipart parsing, API request parsing. | 5 minutes per target on every pull request, 1 hour nightly |
| API contract | The running daemon is checked against `openapi.yaml`, including generated negative cases. | Every pull request |
| Integration | `shriked` driven by a scripted connector: pipeline rules, deadlines, reload, revisions, events, exceptions. | Every pull request |
| End to end | Real nginx, real module, real daemon, a stub upstream, on every supported OS and nginx version. | Every pull request for one combination, nightly for all |
| Failure injection | See 11.2. | Nightly |
| Model evaluation | See 11.3. | Every model build |
| Performance | See 11.4. | Nightly on the reference machine |
| Package | Install, upgrade and removal on fresh systems. State and config survive an upgrade. | Nightly |

The nginx module is additionally run under AddressSanitizer in the end-to-end suite.

### 11.2 Failure injection cases

Each is an automated test with a pass condition.

1. The daemon is killed under load. No request waits longer than `shrike_timeout`; the fail mode is applied; service resumes within 5 seconds of the daemon's restart.
2. The daemon is stopped before nginx starts. nginx starts and serves traffic under the fail mode.
3. nginx reloads under load. No request fails because of the module.
4. A config change is applied under load. No request is dropped, and every event carries exactly the old or the new revision.
5. An invalid config or a corrupt model is applied. It is rejected, and the running configuration keeps serving.
6. An engine exceeds the deadline (no-op engine with a delay). The fail mode is applied at the deadline.
7. An engine panics. The daemon stays up and the transaction gets the fail mode.
8. The event store's disk is full. Verdicts continue; dropped events are counted.
9. The connector sends malformed frames. The daemon closes that connection only.

### 11.3 Model release gates

Measured on the test set of 10.4, through the real engine, at `medium` sensitivity.

| Gate | Threshold |
| --- | --- |
| False positive rate at the block threshold, benign test set | at most 0.02% of requests |
| Detection rate at the block threshold, all attack classes together | at least 90% |
| Detection rate per class with 500 or more test samples | at least 80%; for `cmdi` on all its requests and also without commix's (decision 0017) |
| Detection rate on the evasion subset | at least 70% |
| Attack fields cleared by the prefilter | at most 0.1% |
| Regression against the previous released model, detection at equal false positive rate | at most 1 percentage point worse |

The evaluation report also states, for information, how the OWASP Core Rule Set at its default paranoia level scores on the same test set, so that the ML engine can be compared with the established baseline. This comparison becomes a required part of the report in M3.

### 11.4 Performance gates

**Reference machine.** An x86-64 VM with 8 dedicated vCPUs with AVX2 and 16 GB of memory runs nginx and `shriked`. The load generator and the stub upstream run on a second VM on the same network. ARM64 is measured on the DGX Spark and reported, without gates, in the MVP.

**Method.** `shrike-bench` sends load at a constant rate, measures latency without coordinated omission, and reports added latency as the difference to scenario P1 at the same rate.

| Scenario | Setup | Gate |
| --- | --- | --- |
| P1 Baseline | nginx to upstream, module not loaded | Reference only |
| P2 Link, headers only | No-op engine, GET requests | Added latency at most 0.1 ms median and 0.5 ms at the 99th percentile at 20,000 requests per second; 40,000 requests per second sustained without errors |
| P3 Link, with bodies | No-op engine that requests the body, 4 KiB POST bodies | Added latency at most 0.2 ms median and 1 ms at the 99th percentile at 10,000 requests per second |
| P4 ML, realistic mix | ML engine, replay of a sample of the benign test set | Added latency at most 1 ms median and 3 ms at the 99th percentile at 5,000 requests per second |
| P5 ML, worst case | Every request needs the full 32 windows | No deadline failures at 500 requests per second |
| P6 Overload | Twice the highest sustained rate of P4 | Memory stays bounded; excess is shed as `OVERLOADED`; normal service within 5 seconds after load drops |
| P7 Soak | Half the P4 rate for 24 hours | No errors; memory growth after the first hour at most 5% |

Memory gate: `shriked` uses at most 300 MB of resident memory in P4 with the default model.

P2 is the direct answer to whether the daemon link is fast enough. It is built and measured before the ML engine exists (work package order in section 14), so a problem with the approach would show up in the first weeks.

A nightly run that is more than 10% worse than the last release on any gated figure fails and opens an issue.

### 11.5 What every engine must deliver

This applies to the ML engine now and to every later engine: a config schema; unit tests; a detection and false positive measurement on a fixed corpus with a stated gate; results for the performance scenarios with that engine in the policy, on CPU, and on GPU where the engine supports one; engine metrics; a test of its behaviour at the deadline; and operator documentation.

## 12. Security and privacy

The WAF parses hostile input by design and holds sensitive request data. These requirements apply to every component.

### 12.1 Threats the design must withstand

| Threat | Requirement |
| --- | --- |
| A crafted request crashes or exhausts the WAF | All parsers are fuzzed. Every limit in sections 3 and 5 is enforced. Memory is bounded. A crash leads to the fail mode, never to a hung web server. |
| A request is crafted so the WAF and the application parse it differently | The normaliser documents its choices for ambiguous input (duplicate parameters, mixed encodings, malformed JSON). Ambiguous input sets the `partial_parse` flag, and engines may treat that flag as a signal. |
| The protected application is tricked into calling the local API (request forgery) | Token authentication is on by default. The API rejects requests carrying an `Origin` header or a `Host` header that is not its own listen address. |
| A local unprivileged user tampers with the WAF | The socket, token file, state directory and resources directory are owned by `shrike` and are not world-accessible. |
| A malicious or corrupt model or ruleset is loaded | Artifacts are addressed by digest and verified on load. Model files are data for the inference runtime only, and nothing in a bundle is executed. Release artifacts are signed (section 13). |
| Attackers probe the model for blind spots | No engine is the only defence by design; the policy can stack engines. Scores are not returned to the client. The block page shows only the transaction id. |
| Poisoning of learned data | From M2: requests flagged by the general model never enter a site profile. In training: live data flagged by the current model is reviewed before use (10.5). |
| Supply chain | Dependencies are pinned and audited in CI (`cargo-audit`, `cargo-deny`). Builds are reproducible from a tagged commit. |

### 12.2 Data handling

1. Request data is stored only in events, only after redaction, and only within the configured retention.
2. The daemon sends request data nowhere. From M5 it sends events to the control plane the operator configured, and nowhere else.
3. Live traffic never goes to a cloud API (10.5).
4. Cloud language models may receive only: text the operator typed, synthetic examples, and requests that passed the anonymiser defined in 15.3 and were shown to the operator before sending.
5. No telemetry. The software does not contact its authors.

### 12.3 Process hardening

The systemd unit runs the daemon without privileges and with a restricted view of the system: no new privileges, read-only system directories, private temporary directory, write access only to the state and runtime directories, and a system call filter. The exact directives are in `packaging/`, and the package test verifies with `systemd-analyze security` that the exposure score stays at or below 2.0.

### 12.4 Vulnerability handling

The repository contains a `SECURITY.md` with a private reporting address and a statement of which versions receive fixes. This needs an address from the product owner (section 16).

## 13. Packaging and release

### 13.1 Packages

| Package | Contents |
| --- | --- |
| `shrike` | The `shriked` binary, the bundled inference runtime library, the systemd unit, default `shriked.yaml`, default resources, the built-in model, the `shrike` user and group. |
| `shrike-nginx-<version>` | The module built for exactly one nginx version, and a configuration snippet that loads it. One package per supported nginx version; the package depends on that nginx's module ABI (on Debian, the `nginx-abi-*` virtual package that Debian's nginx provides), so a mismatch cannot be installed. |

Installing `shrike` starts the daemon in detect mode. Installing the module package adds the web server's user to the `shrike` group and installs the snippet that loads the module where the distribution's stock `nginx.conf` includes it (Debian and Ubuntu: `/usr/share/nginx/modules-available/mod-http-shrike.conf`, linked from `/etc/nginx/modules-enabled/`, as the `libnginx-mod-*` packages do). Loading the module changes nothing, because `shrike` is `off` by default. The package then prints the one line to add to the nginx configuration, `shrike on;` in the `http` block, and `nginx -t && systemctl reload nginx`. It does not otherwise edit the nginx configuration and does not reload nginx.

File locations: binary in `/usr/sbin/shriked`, configuration in `/etc/shrike/`, state in `/var/lib/shrike/`, socket in `/run/shrike/`, built-in artifacts in `/usr/share/shrike/artifacts/`.

### 13.2 Build and release

- Packages are built in CI for each supported OS and both architectures, from a tagged commit, and attached to a GitHub release together with checksums and a signature.
- Versioning follows semantic versioning. The protocol version, the API version and the model bundle format version are independent of the product version and each has its own compatibility rule (5.5, 7.1, 9.3).
- A daemon MUST work with a module one minor version older or newer, so the two packages can be upgraded in either order.
- A signed APT repository is not part of the MVP; it follows in M2.

### 13.3 Documentation shipped with the MVP

An operator guide (install, configure, read events, handle a false positive, go from detect to block, upgrade, troubleshoot), an API reference generated from the OpenAPI document, the model card, and a developer guide for building, testing and adding an engine.

## 14. MVP work packages

Each package is sized for one coding agent and ends in a pull request. A package is done when its acceptance criteria pass in CI, its code has tests at the levels section 11.1 names for it, and its part of the documentation is written. Contracts come first so that the remaining packages can run in parallel.

### 14.1 Packages

| ID | Package | Depends on | Acceptance criteria |
| --- | --- | --- | --- |
| W0 | Repository bootstrap | none | Workspace layout of 2.2. CI on x86-64 and ARM64 with formatting, lints, tests, licence and audit checks. Contribution guide and `SECURITY.md` placeholder. |
| W1 | Core contracts | W0 | `shrike-core` types and traits of sections 3 and 4, compiled and documented, with no engine logic. `openapi.yaml` complete for section 7 and passing a linter. Reviewed by the architect before W3 to W7 start. |
| W2 | Protocol codec | W0 | `shrike-proto` implements section 5 without the standard library. Golden frames in `testdata/proto/` pass. Fuzz target runs clean for one hour. |
| W3 | Normaliser | W1 | Field extraction and decoding of 3.2 with all limits. Golden vectors pass. Fuzz targets for URL, JSON and multipart run clean for one hour. Python bindings build and return the same output as the Rust API. |
| W4 | Pipeline and no-op engine | W1 | Rules of 3.5 and 3.6 including exceptions, deadlines and panic isolation, proven by integration tests using `engine-noop`. |
| W5 | Daemon | W2, W4 | `shriked` serves the protocol on the Unix socket, loads `shriked.yaml` and file resources, validates and activates change sets atomically, keeps revisions, reloads on `SIGHUP`, shuts down gracefully. Failure cases 4 to 7 and 9 of 11.2 pass with a scripted connector. |
| W6 | Local API and metrics | W5 | Every endpoint of 7.2 except events. Token handling and start-up rules of 6.2. Contract tests against `openapi.yaml` pass. Metrics of 6.8 are exported. |
| W7 | Event store | W5 | Events of 6.7 with redaction, retention and the bounded queue. Event endpoints of 7.2, labelling with exception creation, and `shriked events export`. Failure case 8 passes. |
| W8 | nginx connector | W2 | Section 8 in full. End-to-end tests pass on one OS and nginx combination, including failure cases 1 to 3 and a run under AddressSanitizer. |
| W9 | Benchmark tool and link benchmark | W5, W8 | `shrike-bench` implements the method of 11.4. Scenarios P1 to P3 run on the reference machine and the results are published in the repository. Gates P2 and P3 pass, or the shortfall is reported to the architect with a profile. |
| W10 | Data pipeline | W3 | Stages `ingest`, `extract`, `split`, `augment` of 10.2. Data manifest with licences for every source. Isolated lab for generating attack traffic. Benign test set of at least one million requests, or a written statement of what is missing to reach it. |
| W11 | Model training | W10 | Stages `train`, `calibrate`, `export`, `evaluate`, `bundle`. `make model` reproduces a bundle from the manifest. The CPU-only CI run with the tiny dataset passes. |
| W12 | ML engine runtime | W3, W4 | Section 9 in full: prefilter, cache, windowing, inference, aggregation, bundle verification, config schema, metrics. Tested with a small fixture model before the real model exists. |
| W13 | First model release | W11, W12 | A bundle that passes every gate of 11.3, with evaluation report and model card, trained on public and synthetic data only. The private, live-trained model is built by the same pipeline once capture data exists. The public bundle is shipped as `builtin:general`. |
| W14 | ML performance | W9, W13 | Scenarios P4 to P7 and the memory gate pass on the reference machine. ARM64 results from the Spark are reported. |
| W15 | Packaging | W6, W7, W8 | Packages of section 13 for every supported OS, nginx version and architecture. Install, upgrade and removal tests pass. Hardening check of 12.3 passes. Signed release artifacts. |
| W16 | End-to-end matrix and documentation | W13, W15 | Nightly end-to-end run across the full matrix is green. The scenario of 14.3 passes on a fresh VM using only the operator guide. Documentation of 13.3 is complete. |

### 14.2 Order

1. W0, then W1 and W2 in parallel. These are the contracts.
2. In parallel: W3, W4, W8. Then W5.
3. In parallel: W6, W7, W9 on the systems side; W10, W11, W12 on the ML side. The two sides share only W3 and the bundle format.
4. W13 and W14, W15, then W16.

W9 is the early checkpoint for the daemon approach: it measures the link with nothing else in the way. If P2 fails by a wide margin the architect is called in before more is built on it.

### 14.3 MVP acceptance scenario

The MVP is accepted when the following works on a fresh, supported VM, following only the operator guide.

1. Install nginx from the distribution, then the two Shrike packages. Add the configuration lines and reload nginx.
2. Send ordinary requests to a test application behind nginx. They pass, and `shrike_requests_total` counts them.
3. Send a SQL injection and a cross-site scripting request. They pass, because the engine is in detect mode, and each appears in `GET /v1/events` with a finding that names the right field and class.
4. Send a legitimate request that the model flags (the test kit contains one). Label its event as legitimate with `create_exception`. Send it again: no event.
5. Switch the engine to block mode with one API call. The two attacks now get status 403 with a transaction id that matches their events. The excepted request still passes.
6. Stop the daemon. Requests still pass, and nginx's log shows the fail mode. Start it again; blocking resumes within 5 seconds.
7. Apply an invalid config through the API. It is rejected with a message naming the error, and blocking continues unchanged.
8. Roll back to the first revision. The engine is in detect mode again.

### 14.4 Rules for agents

- The specification is the contract. An agent that finds it wrong or incomplete raises the point with the architect and does not silently diverge. Changes to sections 3, 4, 5 and 7 need the architect's approval, because other packages depend on them.
- Every pull request states which acceptance criteria it satisfies and how that was verified.
- No test may be disabled or loosened to make a gate pass.
- No real traffic data, token or key is ever committed. Test fixtures are synthetic.
- Performance claims come with the `shrike-bench` output and the machine they were measured on.

## 15. Milestones after the MVP

These are specified to the level that fixes their interfaces. Each gets its own work package breakdown, in the style of section 14, when it is scheduled. The order follows the agreed roadmap; M8 items can be pulled forward if a deployment needs one.

### 15.1 M2: learning mode, `shrikectl`, AI skill

**Site profile.** A second component inside the ML engine, enabled per engine config with `profile.enabled`. It keeps, per site and per route, what normal looks like.

- A route is a method plus a path template. Templates are derived by replacing path segments that are numeric, UUIDs, or otherwise high in cardinality with a placeholder. At most 2,000 routes per site; beyond that the least used are merged into a catch-all.
- Per route and field it records: how often the field is present, a value type histogram (integer, decimal, UUID, email, date, token, free text, other), length quantiles, and the distribution of character classes.
- A field is *learned* once it has been seen at least 200 times from at least 20 distinct client addresses. Only requests that the general model scored below the detect threshold, and that the application answered without a server error, are counted. The second condition needs response status, which the connector reports from M2 on using the reserved response frame.
- Profiles live in the state store, are updated with exponential decay so they follow application changes, and can be exported, imported and reset through the API.

**Site states.** `learning` (the profile is built, nothing is enforced from it), `protective` (the profile influences scores). The switch is an explicit operator action, with an API endpoint that reports how much of the traffic is covered by learned routes so the operator can judge readiness.

**How the profile changes a score.** In the first version the profile never blocks on its own.

- A value that conforms to its learned field (type and length within the learned range) and has a model score below a high-confidence threshold is treated as below the block threshold. This removes false positives.
- A value that deviates from its learned field has its block threshold lowered by a configured margin. This catches attacks the general model was unsure about.
- Unlearned fields and routes are scored by the general model alone.

Gates: on a replay of a site's held-out traffic, the false positive rate with the profile MUST be at least five times lower than without it, at equal or better detection.

**`shrikectl`.** A single binary generated around the OpenAPI client. Every API operation is a subcommand. Output is human-readable by default and JSON with `--output json`. It reads the endpoint and token from flags, environment or a config file, and works unchanged against the gateway of M5. Commands that reduce protection (switching to detect or off, creating a `skip_engine` exception, rollback) ask for confirmation unless `--yes` is given.

**AI skill.** A skill directory with instructions and worked procedures for an agent using `shrikectl`: summarise recent activity, explain a block, handle a reported false positive, move a site from learning to protective, move an engine from detect to block with a check of recent `would_block` events, draft a rule (from M3). The skill instructs the agent to show the intended change and obtain the user's confirmation before any protection-reducing command. It is tested with scripted scenarios against a daemon with seeded events.

Also in M2: the signed APT repository.

### 15.2 M3: ModSecurity engine and IP filter

**ModSecurity engine**, kind `modsec`. It wraps libmodsecurity version 3 through its C interface. One transaction object per request, fed in our phases: request headers map to ModSecurity phase 1, request body to phase 2. Phases 3 and 4 follow when response inspection is implemented.

- Config `spec`: a ruleset artifact (a bundle of rule files with a manifest naming the entry file and the ruleset version), paranoia level, inbound anomaly threshold, a list of rule ids to remove, and inline custom rules.
- A ModSecurity intervention becomes a `block` decision. The anomaly score maps to our score, each matched rule becomes a finding with reason `modsec.<rule id>`. The engine's own audit log is off; our events replace it.
- The engine's mode is ours (3.5). Rules are always evaluated in ModSecurity's detection-only setting, and enforcement is done by the pipeline, so detect and block behave the same as for every other engine.
- The OWASP Core Rule Set is shipped as a built-in ruleset artifact, updated with its upstream releases.
- Gates: the Core Rule Set regression suite passes at the same rate as the reference ModSecurity and nginx setup, with any difference listed and explained. Performance scenarios P4 to P7 are run with this engine, and its gates are set from the first measurement, since rule engines are slower than our tier 1 model and the honest number is not known yet.

**IP filter engine**, kind `ipfilter`. Allow and deny lists of addresses and networks, and from a second step country and network operator lookup from a database file supplied as an artifact. Lists are a new resource kind, `List`, with bulk and incremental update endpoints. Lookup is a longest-prefix match and MUST stay under 5 microseconds. An allow-list match returns `allow`, which lets trusted sources skip later engines.

### 15.3 M3: natural-language rule authoring

The daemon gains two endpoints, neither of which calls a language model:

- `POST /v1/engines/modsec/validate` compiles a candidate rule and runs it against supplied test requests, returning compile errors or per-test results.
- `POST /v1/replay` runs a candidate engine config in shadow against stored events and clean samples from a time range, and returns how many requests it would have blocked, with examples.

The authoring loop runs in `shrikectl` (and later the dashboard), outside the daemon:

1. The operator gives a description and, optionally, example requests.
2. The tool asks the language model for a rule, an explanation, and positive and negative test requests.
3. It calls `validate`. Errors and failing tests go back to the model, for at most five rounds.
4. It calls `replay` and shows the operator the rule, the explanation, the test results and the replay outcome.
5. On approval the rule is added to the engine config in detect mode. Moving it to block is a separate, later step.

The language model sits behind a provider setting: a local endpoint (for example a model served on the Spark) or a cloud API. With a cloud provider, operator-supplied example requests pass through the **anonymiser** first: host names, addresses, e-mail addresses, cookie and token values, identifiers and personal names are replaced by typed placeholders while structure and the attack-relevant characters are kept. The tool shows exactly what will be sent and sends only after confirmation. Replay results and stored events are never sent to a cloud provider.

Gates: on a fixed set of 50 rule descriptions with hidden tests, at least 80% produce a rule that passes its hidden tests within five rounds. The anonymiser has its own test corpus and MUST leak none of the seeded secrets.

### 15.4 M4: GPU tier

- The ML engine's `runtime.provider` accepts `cuda` and `tensorrt`. A separate package variant carries the GPU build of the inference runtime.
- A tier 2 model is a second bundle named in the engine config. It is called only for windows whose tier 1 score lies in a configured grey zone.
- Requests are micro-batched across transactions: a batch is dispatched when it reaches 64 windows or when the oldest window has waited 200 microseconds, both configurable.
- The deadline always wins. If tier 2 has not answered in time, the tier 1 score stands and the event is flagged.
- On installations without a GPU, tier 2 MAY run out of band: it re-scores stored events in the background and annotates them, adding no latency.
- If the GPU is lost at runtime the engine reports `degraded` and continues on tier 1.
- Gates: tier 2 improves detection at the medium block threshold by a margin set when it is first measured; P4 latency gates hold with tier 2 active at 5,000 requests per second. The reference GPU is the DGX Spark until another is available.

### 15.5 M5: control plane service

`shrike-cp` is one Go binary with a PostgreSQL database (SQLite for small single-node setups). It is never in the request path: an instance that cannot reach it keeps serving with its last configuration indefinitely.

**Instance link.** The daemon gets an optional `control_plane` block in `shriked.yaml` with a URL and a one-time enrolment token. It opens an outbound TLS connection and keeps it open; no inbound port is needed on the WAF host. Enrolment exchanges the token for a per-instance credential stored in the state directory. The link carries heartbeats and status, configuration delivery, event upload in redacted batches, and tunnelled API calls.

**Configuration delivery.** A *config set* is a named collection of resources and artifacts. It is assigned to instances by label selector. Delivered resources get a third origin, `control-plane`, and are read-only locally, like file-origin resources. The instance validates a delivered set exactly as in 6.3 and reports the activated revision or the validation error. A rollout can be staged: a subset of instances first, the rest after a hold time without errors.

**Gateway.** `/v1/instances/{id}/api/...` forwards a call through the link to that instance's local API and returns its answer unchanged. The local OpenAPI document therefore also describes the gateway. Fleet-level endpoints are added beside it: instances, config sets and their assignments, artifacts, and events aggregated across instances.

**Access.** Tokens for automation and single sign-on for people. Whether the control plane needs roles is an open item (section 16); the local API stays without authorization as specified.

**Events.** Uploaded events are stored with the same schema and retention controls. Labels set centrally are pushed back to the instance, and the labelled set can be exported for training.

### 15.6 M6: dashboard

A web application served by `shrike-cp`, written in TypeScript. It uses only the public control plane API, so everything it does can also be automated.

- **Overview:** requests, blocks, would-blocks and fail-mode events over time, per site and per engine.
- **Event explorer:** filters matching the events API, and a detail view that highlights the finding inside the request.
- **Grouping:** similar events are grouped by route, field and attack class, so that an operator can reclassify a hundred occurrences of one false positive in a single action. A bulk reclassification creates the exceptions and stores the labels.
- **Learning:** state and coverage per site, with the switch between learning and protective.
- **Policy:** engine order and modes, revision history, rollback.
- **Inventory:** instances with version, health, active revision, model and ruleset versions.
- **Rule authoring:** the loop of 15.3 with a review screen.

### 15.7 M7: OpenTofu provider

Written in Go on the standard plugin framework, published to the OpenTofu registry, and usable from Terraform as well.

- **Provider configuration:** endpoint, token, and optionally an instance id. Pointed at a daemon it manages that instance; pointed at the gateway with an instance id it manages that instance through the gateway; pointed at the gateway without one it manages fleet resources.
- **Resources:** `shrike_site`, `shrike_policy`, `shrike_engine_config`, `shrike_exception`, `shrike_list`, `shrike_artifact` (uploads a local file, identified by digest), and for the fleet `shrike_config_set` and `shrike_config_set_assignment`.
- **Data sources:** instances, engine kinds and their schemas.
- All resources support import. The provider uses `ETag` and `If-Match` to detect changes made outside it. Exceptions created by reclassification are not in its state and are left alone.
- Acceptance tests run against a real daemon in CI.

### 15.8 M8: further connectors

Every connector MUST pass the same end-to-end suite as nginx, which is written to be independent of the web server, and scenarios P2 and P3 with gates set per connector.

| Web server | Approach | Notes |
| --- | --- | --- |
| HAProxy | No code inside HAProxy. The daemon gains a listener for HAProxy's own offload protocol and maps it to the pipeline. | Body inspection is limited by HAProxy's buffer size. |
| Traefik | A middleware plugin that talks to the daemon, over the loopback TCP listener if the plugin sandbox does not permit Unix sockets. | Starts with a short feasibility spike of the plugin runtime. |
| Apache | A native module with the behaviour of section 8. |  |
| Envoy (optional) | An adapter for Envoy's external processing interface. | Opens the way to Kubernetes gateways; a container image and chart would come with it. |

### 15.9 M9: deceptive responses

Added on 25 November 2026 at the product owner's request. It can be scheduled any time after M2 and does not depend on M3 to M8.

**What it is.** A configurable alternative to the plain block response. When a request is blocked and the client is a confirmed attacker, the WAF can answer with something that wastes the attacker's time or misleads them, instead of a 403.

| Response action | What the client gets |
| --- | --- |
| `status` | The plain block response. The default, and the fallback for every other action. |
| `drop` | The connection is closed without a response. |
| `tarpit` | A response that arrives very slowly, a few bytes at a time, up to a time limit. |
| `decoy` | A plausible but fake response with status 200, shaped to what was asked for: fake table rows for SQL injection, a fake file for path traversal, a fake configuration file or credential list for secret probing, a fake admin page. Optionally long and slowly delivered. |

**Who gets it.** Deception is never triggered by a single request. It requires both of these:

1. The request is blocked by an engine in block mode with a score at or above a separate, higher `deceive` threshold.
2. The client is marked hostile. A new pipeline component, the offender table, counts enforced blocks per client address and marks a client hostile after a configured number within a time window (default 5 blocks in 10 minutes), for a configured duration. The table is bounded in size and lives in memory.

A real user hit by one false positive therefore still gets the ordinary block page. Clients on an allow list, and verified search engine crawlers once the IP filter engine can identify them, are never deceived. An engine in detect mode never causes deception.

Recognising an attack that is coordinated across many addresses, for example the same payload arriving from a hundred sources, needs a view across clients and instances. The first version marks each address on its own behaviour. Campaign-level detection is added with the control plane (M5), which can push a hostile marking to all instances.

**Where the content comes from.** Nothing is generated while a request waits.

- Decoys are built from a *decoy pack*, an artifact containing templates and word lists per attack class and content type. Bodies are produced by a cheap streaming generator seeded by client and path, so the same attacker asking twice gets the same answer, which is more convincing and costs no storage.
- Packs are authored offline. A language model may be used to write them, including a cloud model, since no real data is involved. A default pack ships with the product, and operators can supply their own that resembles their application.
- No language model runs in the request path, on CPU or GPU.

**How it is served.** The connector stays thin. On a `DECEIVE` verdict the nginx module makes an internal redirect to a location that proxies to a decoy listener in `shriked` on a second Unix socket, passing the transaction id. The daemon streams the response and nginx's own proxy handles pacing and client disconnects. Other connectors use their server's equivalent.

**Configuration.** The policy's `block` section gains `action` (default `status`), `deceive_threshold`, `decoy_pack`, and limits. The offender table is configured per site.

**Honey tokens.** Fake credentials, keys and record identifiers placed in decoys are derived from a secret held by the instance, so the daemon can recognise them later without storing them. Any request that presents one is marked hostile at once and logged with reason `deception.honeytoken`. This turns the decoy into a detector, and it lets the operator prove that data an attacker later publishes is fake.

**Risks and how the design answers them**

| Risk | Answer |
| --- | --- |
| A false positive shows fake data to a real customer | The two conditions above. Deception is off by default and must be enabled per policy. Every decoy is recorded in the event, so support can see what a client was shown. |
| Tarpits and long decoys hold connections and bandwidth, and an attacker could use that against us | Hard limits: concurrent deceptive responses overall (default 256) and per client (default 2), maximum duration (default 60 seconds), maximum bytes (default 1 MiB). When a limit is reached the action falls back to `status`. Deceptive responses run at lowest priority and are the first thing shed under load. |
| CPU cost | Template streaming only. Gate: serving decoys at the concurrency limit adds no more than 5% to the latency figures of scenario P4 for normal traffic. |
| Search engines index fake pages | Verified crawlers are never deceived, and every decoy carries a no-index header. |
| Legal exposure | Decoys contain only synthetic data: no real person's details, no real credentials, nothing copied from the protected application. Active countermeasures are out of scope: no decompression bombs, no exploit code, no content meant to damage the client. Fake personal-looking records can raise questions under data protection and breach rules, so the operator guide tells operators to get legal advice before enabling `decoy` and explains the honey token evidence trail. |
| Skewed monitoring | Decoys return 200. They are counted separately in `shrike_requests_total` with action `deceive`, and the nginx variable `$shrike_action` marks them in access logs. |
| Attackers recognise the deception | Likely for skilled attackers. This feature raises the attacker's cost and gathers intelligence; it is not a protection layer, and nothing else in the product depends on it. |

**Gates.** In a replay of benign traffic with deception enabled, no benign client receives a deceptive response. All limits hold under an attack simulation that tries to exhaust them. The honey token round trip works end to end.

## 16. Assumptions and open items

### 16.1 Assumptions made in this specification

These were not explicitly decided. They stand unless the product owner changes them.

1. The licence is Apache-2.0.
2. The MVP supports Debian and Ubuntu only. RPM-based distributions follow on request.
3. Names: the product is Shrike, the daemon `shriked`, the CLI `shrikectl`, the packages `shrike*`.
4. The code is hosted in a public GitHub repository with GitHub Actions for CI, plus one self-hosted runner on the reference machine for performance runs.
5. Detect mode is the default for every engine on a new installation.

### 16.2 Decisions still needed from the product owner

1. **Publishing models trained on live traffic.** A model can retain fragments of its training data. Since the project is open source, the built-in model would be public. Either the published model is trained only on public and synthetic data, with models trained on live traffic kept for your own installations, or you accept the residual risk for redacted data. Decided on 25 November 2026: two models. The public one uses public and synthetic data only, and the live-trained one stays private (10.5, rule 6).
2. **Roles in the control plane.** The local API has no authorization by design. For a multi-user control plane, a read-only role beside the full one is the usual minimum. Needed before M5.
3. **A contact address** for security reports.

### 16.3 Resources needed to start

- The GitHub repository, with access for the agents.
- Two Linux VMs for the reference performance setup of 11.4, kept free of other load, and development VMs for the agents.
- A way for the ML agents to run jobs on the DGX Spark.
- At least one site where `shriked` may run in detect mode with clean sampling, to start collecting benign traffic. This can begin as soon as W7 and W8 are done, well before the first model is finished.

### 16.4 Risks to watch

| Risk | Where it shows | Response |
| --- | --- | --- |
| The Rust bindings for nginx do not support the body handling we need | W8 | Fall back to a C module, as allowed in 8.1. |
| The link is slower than gate P2 | W9 | Profile, then consider more connections per worker or a shared-memory transport. The protocol does not change. |
| Not enough realistic benign traffic for a million-request test set | W10 | Start capture early; state the measured confidence interval of the false positive rate honestly in the model card. |
| The first model misses a gate of 11.3 | W13 | Ship in detect mode only, with the measured numbers published, and iterate. The gate is not lowered silently. |
| Evasion through parser differences | Ongoing | Extend the normaliser's golden vectors with every discrepancy found; keep the rule engine as a second layer from M3. |
