# nginx connector: behaviour notes and known limits

Owner: team 1. Source for the operator docs (W15/X10) on the nginx module.
The module is specified in spec section 8; the code is in
[connectors/nginx](../connectors/nginx/README.md), the language choice in
[decision 0008](decisions/0008-nginx-connector-on-rust-bindings.md).

## Directives

| Directive | Context | Default |
| --- | --- | --- |
| `shrike on \| off` | http, server, location | `off` |
| `shrike_site <name>` | http, server, location | `default` |
| `shrike_socket <address>` | http | `unix:/run/shrike/shriked.sock` |
| `shrike_fail_mode open \| closed` | http, server, location | `open` |
| `shrike_timeout <time>` | http, server, location | `50ms` |
| `shrike_connections <n>` | http | `1` (1 to 16) |

- `shrike_fail_mode` is the spec's `shrike_fail`, renamed per the naming
  conventions (issue #41) so the directive matches `fail_mode` everywhere
  else.
- `shrike_site` must be an RFC 1123 label (conventions page); `nginx -t`
  rejects anything else.
- `shrike_socket` takes `unix:/path` or `host:port` (a local TCP port, for
  hosts without unix sockets).
- `shrike_timeout 0` is rejected: a request would never wait for a verdict.
- `$shrike_action` is `allow`, `block`, `fail_open` or `fail_closed`.
  `$shrike_reason` is the verdict's reason, or the failure reason under a
  fail mode: `timeout`, `unavailable` (no ready connection), `overloaded`
  (daemon said OVERLOADED, or the connection's send buffer is full) or
  `error` (stream ERROR or a protocol violation). `$shrike_id` is the ULID
  of the transaction, `$shrike_score` the verdict's score. All are not
  found (`-` in an access log) when the request was not inspected.

## Known limits (spec 8.5)

Each of these is behaviour operators should find in the docs.

1. **Request bodies are buffered when the daemon asks for them, even with
   `proxy_request_buffering off`.** The spec expected header-only inspection
   in such locations. In nginx the module's access-phase handler runs before
   the proxy module decides to stream, so on `NEED_BODY` the module reads
   the body through nginx's normal reader (memory up to
   `client_body_buffer_size`, then a temporary file) and only then lets the
   request continue. The body still reaches the upstream unchanged, but it
   is not streamed. Requests the daemon decides on headers alone are
   streamed as before. To be confirmed with the architect; called out in
   the W8 pull request.
2. **Bodies are inspected up to a limit.** The module sends at most the
   body limit the daemon asks for in `NEED_BODY`, and never more than
   1 MiB, whatever the daemon asks. A longer body is sent up to the limit
   with the truncated flag set, so the daemon can flag the event. The
   upstream always gets the whole body.
3. **While the client body is read, `shrike_timeout` is paused.** A slow
   upload is bounded by nginx's own `client_body_timeout`, not by
   `shrike_timeout`; the verdict deadline restarts once the body has been
   sent to the daemon.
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
   the address of the TCP connection (the proxy in front of nginx).
7. **Subrequests and internal redirects are not inspected again.** An
   `error_page` that redirects internally keeps the variables of the
   original verdict.
8. **The block page.** On `BLOCK` the module answers the verdict's status
   (403 if it is not 400 to 599, or is 444) with a short built-in page that
   shows the transaction id. An `error_page` for that status in the
   location replaces it. `satisfy any` cannot let a blocked request through.
   Fail mode `closed` answers 503.

## Bounds in the request path

- No call blocks a worker: the daemon connection, its timers and the body
  reader all run on nginx's event loop.
- A request waits at most `shrike_timeout` for a verdict (plus the body
  upload, see limit 3). Without a ready connection it does not wait at all.
- Memory per worker connection: one receive frame (at most 1 MiB + 16
  bytes, C2) plus a 4 MiB send buffer; a request that does not fit gets the
  fail mode, counted as `overloaded`. Per request: the body sent, at most
  1 MiB, copied once.
- Lost connections reconnect with backoff from 100 ms to 5 s. Handshake and
  partial frames time out after 5 s. Fail-mode counts are logged at most
  every 10 s per worker, at `warn`.

## What the daemon (W5) must do for the module

- Answer HELLO with HELLO_ACK within 5 s, with `max_streams` of at least 1
  (0 is treated as 1).
- Send SHUTTING_DOWN before closing; the module stops opening streams on
  that connection, lets the open ones finish and reconnects.
- The module answers the daemon's PINGs with PONG and sends none itself.
- The test peer in `tests/e2e/src/peer.rs` speaks the daemon side and is a
  working reference.
