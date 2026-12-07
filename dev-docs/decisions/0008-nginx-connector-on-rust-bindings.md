# 0008 The nginx connector is written in Rust on the ngx bindings

Status: accepted (2026-12-07, W8).

## Context

Spec 8.1 asks for the nginx module in Rust on the official `ngx` bindings,
with a C module as the fallback if the bindings cannot do the non-blocking
body handling the connector needs (plan, risk table). W8 had to settle this
before building on either.

The connector needs, inside an nginx worker and without blocking it: a
suspended access-phase handler that is resumed from another event, a
non-blocking connection to the daemon driven by nginx's event loop, timers,
reading the client body through nginx's own body reader (memory buffers and
temporary files), pool cleanups, variables and configuration directives.

## Decision

The module is written in Rust on `ngx` 0.5.1 and `nginx-sys` 0.5.0 (both
Apache-2.0, nginxinc/ngx-rust), pinned exactly.

- `nginx-sys` is generated with bindgen from a configured nginx source
  tree, so it exposes the whole C API, including
  `ngx_http_read_client_request_body`, `ngx_event_connect_peer`,
  `ngx_add_timer` and `ngx_pool_cleanup_add`. Everything spec 8.3 and 8.4
  need is reachable; nothing needed a C shim.
- The module uses the raw FFI for the request path and the event loop, and
  the `ngx` crate's helpers for the module table, logging and strings. The
  higher-level `ngx` APIs (async runtime, `HttpModule` traits) are not used:
  they change between releases and add no safety on the paths that matter.
- `shrike-proto` encodes and decodes frames, as for every other user of C2.

The C fallback is not needed.

## Consequences

- The build needs libclang and a configured nginx tree of the exact nginx
  version the module is loaded into, configured with flags that give the
  same module signature as the target nginx (see `scripts/check nginx`).
  Packaging (W15) builds one module per nginx version anyway.
- `ngx` is pre-1.0. An upgrade is an explicit change of the pinned version,
  checked by the end-to-end and AddressSanitizer runs.
- Most of the module is `unsafe` FFI. It is kept to small functions with
  the invariants written next to them, and covered by the end-to-end suite
  under AddressSanitizer and LeakSanitizer in CI.
- The module's crate cannot run its own unit tests (a test binary would
  need nginx's symbols), so its nginx-free helpers are tested through
  `tests/e2e`.
