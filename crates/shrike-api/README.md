# shrike-api

The local admin API and the Prometheus metrics of `shriked` (spec 6.8,
7.1 to 7.3). Owner: team 3 with team 1. Contracts:
[C3 admin API](../../dev-docs/contracts/admin-api/openapi.yaml) and its
[README](../../dev-docs/contracts/admin-api/README.md),
[C8 metrics](../../dev-docs/contracts/metrics.md).

The crate is HTTP only. It knows nothing about resources, revisions or the
pipeline: it calls a [`Backend`](src/backend.rs) trait that `shriked`
implements in `crates/shriked/src/api.rs` (shriked depends on this crate,
so the trait points the other way). The event endpoints (`/v1/events*`)
belong to the event store (W7) and answer 404 until it lands.

## Parts

```
server.rs      Config, serve(), accept loop, connection limits
handlers.rs    routing, query parameters, ETags, preconditions, bodies
auth.rs        token file, bearer check, rate limit, Host check
problem.rs     RFC 9457 problem bodies (the C3 problem types)
backend.rs     the Backend trait and the types it exchanges
artifacts.rs   uploaded and packaged artifacts on disk
metrics.rs     the metrics registry and the text format 0.0.4 encoder
process.rs     process_* metrics, read from /proc (Linux only)
```

## Security defaults

- Listens on `127.0.0.1:7480` (`api.listen` in `shriked.yaml`).
- Token auth by default. On first start a 256-bit random token is written
  hex-encoded to `api.token_file` (default `/etc/shrike/api-token`), mode
  0600, its directory 0700. An existing file is used as is.
- Failed authentication is limited to 10 attempts per second in total;
  after that the API answers 429 with `Retry-After: 1`.
- Requests with an `Origin` header, or a `Host` that is not the listen
  address, `localhost:<port>` or `[::1]:<port>`, are refused with 403
  before authentication (cross-site requests and DNS rebinding).
- `api.tls` is refused at start: TLS is not implemented yet, and without it
  the daemon does not listen on a non-loopback address.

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
`shrike_<kind>_` prefix and adds the `config` label; the daemon keeps
per-site handles in its `Stats`. When an engine instance or a Site is
dropped, its series leave `/metrics` (C8 "Series of removed resources").

## Tests

```sh
cargo test -p shrike-api      # unit tests: encoder, auth, queries, ETags
cargo test -p shriked --test api
```

`crates/shriked/tests/api.rs` runs every non-event operation of C3 against
a daemon with the `noop` engine and checks each response (status, media
type, required headers, body schema) against `openapi.yaml`; it fails if an
operation is never exercised.
