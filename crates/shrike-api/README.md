# shrike-api

The local admin API and the Prometheus metrics of `shriked` (spec 6.8,
7.1 to 7.3). Owner: team 3 with team 1. Contracts:
[C3 admin API](../../dev-docs/contracts/admin-api/openapi.yaml) and its
[README](../../dev-docs/contracts/admin-api/README.md),
[C8 metrics](../../dev-docs/contracts/metrics.md).

The crate is HTTP only. It knows nothing about resources, revisions or the
pipeline: it calls a [`Backend`](src/backend.rs) trait that `shriked`
implements in `crates/shriked/src/api.rs` (shriked depends on this crate,
so the trait points the other way). The event endpoints (`/v1/events*`,
W7b) read the event store of contract C7 (`shrike_events::EventStore`,
from `Backend::events`) and write derived exceptions through
`Backend::label_exceptions`.

## Parts

```
server.rs      Config, serve(), accept loop, connection limits
handlers.rs    routing, query parameters, ETags, preconditions, bodies
auth.rs        token file, bearer check, rate limit, Host check
problem.rs     RFC 9457 problem bodies (the C3 problem types)
backend.rs     the Backend trait and the types it exchanges
events.rs      the event endpoints: filters, list, get, summary, label
artifacts.rs   uploaded and packaged artifacts on disk; packaged ones checked
               against builtin-artifacts.sha256 (C9)
metrics.rs     the metrics registry and the text format 0.0.4 encoder
process.rs     process_* metrics, read from /proc (Linux only)
```

## Security defaults

- Listens on `127.0.0.1:7480` (`api.listen` in `shriked.yaml`).
- Token auth by default. On first start a 256-bit random token is written
  hex-encoded to `api.token_file` (default `/etc/shrike/api-token`), mode
  0600, its directory 0700. An existing file is used as is; if other
  users can read it, an error is logged at start (spec 6.2 does not say
  to refuse it, and refusing would stop a running install).
- Failed authentication is limited to 10 attempts per second in total;
  after that the API answers 429 with `Retry-After: 1`. Each failure is
  logged with the peer address; rate-limited ones at most once per second,
  with their count.
- Requests with an `Origin` header, or a `Host` that is not the listen
  address, `localhost:<port>` or `[::1]:<port>`, are refused with 403
  before authentication (cross-site requests and DNS rebinding).
- `api.tls` is an invalid `shriked.yaml` (refused at start and by
  `shriked --check`): TLS is not implemented yet, and without it the daemon
  does not listen on a non-loopback address.

### Known limit: connection slots

At most 64 API connections are served at once, authenticated or not. A
client must send its request headers within 10 seconds, also on an idle
keep-alive connection, so a slot frees after at most 10 seconds. A local
user who keeps reconnecting can still hold all 64 slots and starve the
operator and health probes. This cannot reach the request path (connector
traffic has its own listener and limits), so it is accepted for the MVP.

## Writes and preconditions

`If-Match` and `If-None-Match: *` are checked by the backend under the same
lock as the write ([`Precondition`](src/backend.rs)), so no other write can
come between the check and the write, even when the client disconnects and
the write finishes without it. `PATCH` reads the Policy, changes the entry,
and writes it back only if the Policy is unchanged, retrying a few times.

## Dependencies

| Crate | Why |
| --- | --- |
| `hyper` (server, http1) | HTTP/1.1 parsing and connection handling. The smallest widely used server stack; writing an HTTP parser ourselves would be riskier. |
| `hyper-util` (tokio) | The tokio adapters for hyper (`TokioIo`, `TokioTimer`), so the crate needs no `unsafe`. |
| `http-body-util` | Body size limits and collecting bodies. |
| `bytes` | The body buffer type hyper uses. |
| `sha2` | ETags and artifact digests (`sha256:`), no default features. |

No router or framework: the routes are a match over path segments in
`handlers.rs`.

## Metrics

`metrics::Registry` holds series weakly: a series exists while a handle to
it exists. Engines get handles through `EngineMetrics` (the
`shrike_core::MetricsRegistry` of their `EngineDeps`), which enforces the
`shrike_<kind>_` prefix and adds the `config` label; the daemon creates the
per-site handles in its `Stats` when a configuration is activated, so every
Site's series exist at zero from the start. When an engine instance or a Site is
dropped, its series leave `/metrics` (C8 "Series of removed resources").

## Tests

```sh
cargo test -p shrike-api      # unit tests: encoder, auth, queries, ETags
cargo test -p shriked --test api
```

`crates/shriked/tests/api.rs` runs every operation of C3 against a daemon
with the `noop` engine and an event store, and checks each response
(status, media type, required headers, body schema) against
`openapi.yaml`; it fails if an operation is never exercised. The event
operations are in `event_endpoints` (every filter, the cursor, each
summary dimension, labelling with exception creation, replacement,
operator-owned exceptions and removal).

## Event endpoints

- **List** (`GET /v1/events`): newest first by `time`, then `id`. The
  cursor carries the last `(time, id)`, the resolved `since` and `until`
  of the first page (so `since=1h` keeps its window while paging), and a
  digest of the filters as sent; it is refused with other filters. A page
  ends at `limit` or at the 8 MiB memory budget (`PAGE_BUDGET`), whichever
  comes first; reading stops at the budget. A page also ends after 2 s
  (`READ_BUDGET`), possibly empty, with a cursor after the last row read.
  Rows are read without headers and body, on the store's read-only
  connection.
- **Get** (`GET /v1/events/{id}`): the stored record with the `ETag` the
  store keeps for it (it changes only with the label). The id must be the
  canonical upper-case ULID.
- **Summary** (`GET /v1/events/summary`): `since` defaults to `24h` and
  `until` to now; both are returned resolved. Keys are cut to their first
  512 bytes; at most `limit` groups. A `path` key that is not UTF-8 is
  `key_base64`. `group_by=field` and `path,field` return `field` (and
  `path` or `path_base64`) instead of `key`; every group has `clients`,
  the count of distinct client addresses (never the addresses, except
  as the keys of `group_by=client`). A summary that does not finish
  within `SUMMARY_BUDGET` (10 s) is `422 query-too-broad`.
- **Filters**: besides the C3 list, `flag` (only the five C7 flags, so a
  typo is a `400`, not an empty preflight) and `config`; see
  `crates/shrike-events/README.md` for their cost.
- **Label** (`POST /v1/events/{id}/label`): under the store's labelling
  lock (label calls are serialised), `If-Match` is checked against the
  event's `ETag` (`412`). With `legit` and `create_exception`, one
  exception per distinct field of an allow-listed kind (never `body_raw`)
  named by the findings (header names in lower case; `budget` findings and
  fields whose stored name is a redaction placeholder left out), on the
  event's method and exact decoded path, with `configs` the configs that
  named the field. The backend (`ConfigManager::label`, under the
  configuration lock) replaces or deletes the exceptions earlier labels
  created that are unchanged since (by `ETag`), keeps any other existing
  exception of a derived name (`kept_exceptions`), and creates the rest,
  in one revision with cause `label`; a site or config that no longer
  exists is a `422` naming it. Order: the change is computed as a dry
  run, the label is stored with the bookkeeping it will leave, the change
  is committed, and if that fails the old label, its `ETag` and the
  bookkeeping are put back (C3). Findings on names at the 1024-byte cut
  are not derived either (they are stored uncut only under
  `events.redaction: none`). When placeholder-named fields are all that
  could be derived and the path is matchable, the call is a `422` at
  `/create_exception` that changes nothing: `errors[0]` says why and what
  to do (also with `shrikectl`), and one more entry per field kind gives
  the exception to `PUT` by hand with the real name (`names_not_stored`,
  issue #166).
- Without an event store (none configured, or it could not open) every
  event operation answers `500` saying so.
