# shrike-e2e

`control-plane.sh` is the end-to-end test of the control plane link (C10):
`shriked` against the real `shrike-cp`, both built from this tree. Run it
with `scripts/check control-plane` (needs cargo, Go, openssl, curl, jq, python3;
no root); CI runs it in the `control-plane` job. It enrols, links, checks
`shrike-cp instance list` (online, a stored status) and the C8 gauge,
restarts `shriked` (no second enrolment) and revokes the instance
(`credential_rejected`). On failure it keeps its directory and prints both
logs.

The rest of this crate: end-to-end tests of the nginx connector (spec 11.1, 11.2): real nginx, the
real module, a test peer in place of `shriked`, and a stub upstream.

Owner: team 1. Never shipped.

## Run

```sh
scripts/check nginx       # against the distribution nginx 1.24.0
scripts/check nginx-asan  # nginx and the module built with AddressSanitizer
```

Both need Linux, a C toolchain, libclang, curl and the headers nginx's
`configure` needs; on Ubuntu 24.04:

```sh
sudo apt-get install nginx curl clang libclang-dev libpcre2-dev zlib1g-dev libssl-dev
```

Without root, set `NGINX_CC_OPT` / `NGINX_LD_OPT` (`-I` / `-L` options) to
headers and libraries unpacked elsewhere; bindgen then also needs
`BINDGEN_EXTRA_CLANG_ARGS` with the same `-I`.

The test binary is only built with the `nginx` feature. It reads
`SHRIKE_NGINX_BIN` (nginx binary), `SHRIKE_NGINX_MODULE` (the module's
`.so`), `SHRIKE_E2E_DIR` (where each test gets its prefix directory; keep it
short, unix socket paths are limited) and `SHRIKE_E2E_SLACK_MS` (timing
allowance, default 300). `cargo test -p shrike-e2e` without the feature
runs the unit tests of the peer, the HTTP client and the connector's
nginx-free helpers (`connectors/nginx/src/util.rs`), on any platform.

Each test fails if nginx logs an `[alert]` or `[emerg]`, a worker exits on
a signal, or a sanitizer reports anything.

## Test peer

`src/peer.rs` speaks the daemon side of the connector protocol with
`shrike-proto`. Each request is scripted by its `x-shrike-test` header, a
comma-separated list:

| Token | Effect |
| --- | --- |
| `allow` (default), `block` | The verdict. |
| `action=<n>` | Raw action byte (unknown actions). |
| `status=<n>`, `score=<n>`, `reason=<text>` | Verdict fields. |
| `body=<n>` | Answer NEED_BODY with a body limit of `n`, then decide on the body. |
| `delay=<ms>` | Wait before answering. |
| `silent` | Never answer. |
| `error=<code>`, `error0=<code>` | Stream ERROR; on stream 0 (connection error). |
| `close` | Close the connection. |
| `garbage`, `partial` | Send an invalid frame; send half a frame and stall. |
| `ping` | Send a PING first. |

`PeerConfig` sets the HELLO_ACK behaviour (normal, never, wrong version,
error) and `max_streams`. `x-test-id` names a request so a test can look up
what the peer received.
