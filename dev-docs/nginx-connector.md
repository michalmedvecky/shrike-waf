# nginx connector: behaviour notes and known limits

Owner: team 1. Source for the operator docs (W15/X10) on the nginx module.
The module is specified in spec section 8; the code is in
[connectors/nginx](../connectors/nginx/README.md), the language choice in
[decision 0008](decisions/0008-nginx-connector-on-rust-bindings.md).

## Configuration

The operator's configuration is one line, `shrike on;` in the `http`
block (spec 8.2, 13.1). The module package installs
`/usr/share/nginx/modules-available/mod-http-shrike.conf` (one
`load_module` line) and links it from `/etc/nginx/modules-enabled/`, which
the stock Debian and Ubuntu `nginx.conf` includes. Loading the module
changes nothing until `shrike on;` is set. Linking the snippet from the
package is team 5's part (issue #64); until it lands, the internal package
prints the `ln -s` command, and `docs/install-internal-deb.md` has it.

## Directives

| Directive | Context | Default |
| --- | --- | --- |
| `shrike on \| off` | http, server, location | `off` |
| `shrike_site <name>` | http, server, location | `default` |
| `shrike_socket <address>` | http | `unix:/run/shrike/shriked.sock` |
| `shrike_fail_mode open \| closed` | http, server, location | `open` |
| `shrike_timeout <time>` | http, server, location | `50ms` |
| `shrike_connections <n>` | http | `1` (1 to 16) |

- `shrike_fail_mode` matches `fail_mode` everywhere else (conventions
  page, issue #41); spec 8.2 was renamed from `shrike_fail` with it.
- `shrike_site` must be an RFC 1123 label (conventions page); `nginx -t`
  rejects anything else.
- `shrike_socket` takes `unix:/path` or `host:port` (a local TCP port, for
  hosts without unix sockets).
- `shrike_timeout 0` is rejected: a request would never wait for a verdict.
- `shrike_connections`: why it exists. Each connection carries at most the
  daemon's `max_streams` requests at a time; past that, requests get the
  fail mode at once with `$shrike_reason` `overloaded`. Raise it when a
  worker sees `overloaded` while the daemon still has spare capacity; leave
  it at 1 otherwise.
- `$shrike_action` is `allow`, `block`, `fail_open` or `fail_closed`.
  `$shrike_reason` is the reason the daemon sent in the VERDICT, with an
  `allow` as with a `block`, or the failure reason under a fail mode:
  `timeout`, `unavailable` (no ready connection), `overloaded` (daemon said
  OVERLOADED, or the connection's send buffer is full) or `error` (stream
  ERROR or a protocol violation). These four words name the module's fail
  mode only together with `fail_open` or `fail_closed`. When the daemon
  applies its own fail mode, its failure reason (`deadline`,
  `engine_error` or `overloaded`) arrives with `allow` or `block`. The
  daemon's reason `unknown_site` means the site name has no Site and there
  is no Site `default`, so the request was allowed uninspected; such
  requests still carry `$shrike_id` and `$shrike_reason` (C2, VERDICT).
  Today `shriked` sends a reason on `allow` only when an engine's enforced
  verdict, a fail mode or `unknown_site` decided the request, so a request
  allowed because no engine objected logs `allow -`, while its event shows
  the engine's reason (such as `noop.pass`; issue #86).
  `$shrike_id` is the ULID of the transaction, `$shrike_score` the
  verdict's score. A variable without a value is not found (`-` in an
  access log): all four under `shrike off`, where the module does not ask
  the daemon; `$shrike_id` and `$shrike_score` under a fail mode, where no
  verdict arrived; and `$shrike_reason` when the verdict's reason is empty.

## Known limits (spec 8.5)

Each of these is behaviour operators should find in the docs.

1. **Request bodies are buffered when the daemon asks for them, even with
   `proxy_request_buffering off`.** On `NEED_BODY` the module has nginx's
   normal reader buffer the body (memory up to `client_body_buffer_size`,
   then `client_body_temp_path`), and an `ALLOW` lets the request continue
   only once the whole body is there; the upstream then gets it unchanged.
   A client that streams its body and waits for answers before finishing
   it (streaming uploads, bidirectional protocols) stalls until
   `client_body_timeout` (60 s by default) and fails. Use `shrike off` in
   such locations. Requests the daemon decides on headers alone are not
   affected. (Team 1 lead decision on PR #58; spec 8.5.)
2. **gRPC is inspected on headers only.** For a request whose
   `content-type` starts with `application/grpc`, the module answers
   `NEED_BODY` with an empty body flagged truncated, without reading the
   body: nginx streams `grpc_pass` bodies, and the daemon cannot inspect
   protobuf messages in the MVP. There is no setting for this.
3. **The body is inspected up to a limit, and as soon as that much has
   arrived.** The module sends the first bytes up to the limit the daemon
   asks for in `NEED_BODY` (never more than 1 MiB) as soon as nginx has read
   them, or the whole body if it is shorter, flagged truncated when more
   follows. The verdict does not wait for the rest of the upload:
   `shrike_timeout` runs from the moment the body was sent. A `BLOCK` or
   fail mode `closed` is answered at once, even mid-upload (the rest of the
   upload is drained and the connection closed, as for nginx's own early
   errors). Under an `ALLOW` or fail mode `open` the upstream gets the
   request once the whole body has arrived. Until the limit is reached, a
   slow upload is bounded by nginx's `client_body_timeout`.
4. **WebSocket connections are inspected at the handshake only.** The
   upgrade request is an ordinary request to the module; frames after it
   are not seen.
5. **HTTP/2 and HTTP/3 need no special handling.** The module sees
   requests after nginx has decoded them. The host, which these protocols
   carry as `:authority`, is sent to the daemon as a `host` header when the
   request has none. HTTP/2 is covered by the end-to-end tests; HTTP/3 is
   not tested yet.
6. **The peer address is the socket's.** With `real_ip_header`, the client
   address sent is the one after real-IP processing and the peer address is
   the address of the TCP connection (the proxy in front of nginx). On a
   Unix-socket listener, and for HTTP/3, there is no IP peer: the peer is
   sent as "no address".
7. **Subrequests and internal redirects are not inspected again.** An
   `error_page` that redirects internally keeps the variables of the
   original verdict.
8. **The block page.** On `BLOCK` the module answers the verdict's status
   (403 if it is not 400 to 599, or is 444) with a short built-in page that
   shows the transaction id and asks the visitor to contact the site's
   operator and quote it. An `error_page` for that status in the
   location replaces it. Under `satisfy any` a blocked request is not let
   through by access modules that run after this one (nginx's own, and
   dynamic modules loaded before it); a dynamic access module loaded after
   it runs first and can let a request through unchecked, so load
   `ngx_http_shrike_module` after other access modules. Fail mode `closed`
   answers 503.

## Bounds in the request path

- No call blocks a worker: the daemon connection, its timers and the body
  reader all run on nginx's event loop. The body sent to the daemon is
  copied as nginx reads it from the client; only when nginx had read the
  body before the module asked for it is it read back from the temporary
  file, with a plain `pread` of at most 1 MiB, as nginx's own static file
  reads without aio.
- A request waits at most `shrike_timeout` for a verdict (plus the body
  upload, see limit 3). Without a ready connection it does not wait at all.
- Memory per worker connection: one receive frame (at most 1 MiB + 16
  bytes, C2) plus a 4 MiB send buffer; a request that does not fit gets the
  fail mode, counted as `overloaded`. Per request: the body sent, at most
  1 MiB, copied once.
- Lost connections reconnect with backoff from 100 ms to 1 s (spec 8.4),
  so inspection resumes at most about 1 s after the daemon is back, also
  after a long outage (spec 14.3 step 6 allows 5 s, daemon start
  included). A connect attempt to a local socket once a second per
  connection costs nothing, and the outage is logged once. Handshake and
  partial frames time out after 5 s.
- Inspection being off is logged at `error`, nginx's default `error_log`
  level, so a stock install shows it (X7 M2). Each line is rate-limited:
  - once per outage and connection:
    `shrike: connection N cannot connect to the daemon at ADDR: ERR;
    requests get the fail mode until it is reachable (is shriked running?
    see shrike_socket)`; nginx's own line for each failed attempt is not
    logged;
  - when it is back: `shrike: connection N to the daemon at ADDR ready
    (max streams M) after Ns unreachable`;
  - at most every 10 s per worker, when a request got the fail mode:
    `shrike: fail mode applied to N requests since TIME (daemon at ADDR):
    a timeout, b unavailable, c overloaded, d error`. TIME is the RFC 3339
    UTC time of the previous line (or of the worker's start): the line is
    written by the first fail-mode request after 10 s, so after a quiet
    spell the count covers a longer time than 10 s.
  A connection that closes while it was ready is logged at `warn`: it
  reconnects at once, and the lines above report a longer outage.

## What the daemon (W5) must do for the module

- Answer HELLO with HELLO_ACK within 5 s, with `max_streams` of at least 1
  (0 is treated as 1).
- Send SHUTTING_DOWN before closing; the module stops opening streams on
  that connection, lets the open ones finish and reconnects.
- The module answers the daemon's PINGs with PONG and sends none itself.
- After NEED_BODY, expect the REQ_BODY frames (64 KiB each, the last one
  flagged) as soon as the module has `max_bytes` of the body, flagged
  truncated when more follows, while the client may still be uploading.
  gRPC requests get a single empty REQ_BODY flagged last and truncated.
- The test peer in `tests/e2e/src/peer.rs` speaks the daemon side and is a
  working reference.
