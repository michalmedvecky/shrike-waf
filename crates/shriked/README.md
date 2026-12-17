# shriked

The Shrike daemon. It serves the connector protocol on a Unix socket, runs
each request through the pipeline of `shrike-core`, and answers with a
verdict. Resources (sites, policies, engine configs, exceptions) configure
what it does; each activated change is a revision that can be rolled back.

Owner: team 1. Specified in section 6 of the
[spec](../../dev-docs/spec/spec.md). Design notes:
[dev-docs/daemon.md](../../dev-docs/daemon.md). Daemon configuration and
fixed limits: [dev-docs/contracts/daemon-config.md](../../dev-docs/contracts/daemon-config.md)
(draft C4).

## Run it

```sh
cargo build -p shriked
target/debug/shriked                         # reads /etc/shrike/shriked.yaml if it exists
target/debug/shriked --config ./shriked.yaml # this file must exist
```

With no config file every setting has its default: socket
`/run/shrike/shriked.sock`, resources in `/etc/shrike/resources/`, state in
`/var/lib/shrike/`. For a run as an unprivileged developer, point the three
paths somewhere writable (the socket path must stay under 100 bytes):

```yaml
connector:
  socket: /tmp/shrike/shriked.sock
resources_dir: /tmp/shrike/resources
state_dir: /tmp/shrike/state
api:
  token_file: /tmp/shrike/api-token
```

The admin API listens on `127.0.0.1:7480`. On first start it writes a
random token to `api.token_file` (mode 0600):

```sh
curl -H "Authorization: Bearer $(cat /tmp/shrike/api-token)" http://127.0.0.1:7480/v1/status
curl http://127.0.0.1:7480/metrics
```

A resource file with a `noop` engine, for trying the protocol before the
real engines exist:

```yaml
kind: EngineConfig
name: noop
engine: noop
spec: {verdict: allow}
---
kind: Policy
name: default
engines:
  - {config: noop, mode: detect}
---
kind: Site
name: default
policy: default
```

`shriked --check [--config <path>]` validates `shriked.yaml`, the resources
and the engines they build, then exits: 0 when valid, 1 with one error per
line on standard error. It writes nothing and binds no socket.

Signals: `SIGHUP` re-reads the resource files (an invalid set is rejected
and the running configuration stays, and under systemd the unit's status
shows `reload rejected:` and the first error until a reload, by signal
or by `POST /v1/reload`, succeeds),
`SIGTERM` or `SIGINT` stop gracefully.
Logs are JSON lines on standard output. Exit codes: 0 after a clean stop,
1 when it cannot start (the reason is on standard error or in the log),
2 for a wrong command line.

`shriked events export --out DIR [--since TIME] [--until TIME] [--config FILE] [--output json]`
writes the event store's events committed in the range to a new directory
(`manifest.json` and `events.jsonl.gz`, contract C7). TIME is RFC 3339 or a
duration back from now (`24h`). Chain exports with `--since` set to the
previous manifest's `until`. Client addresses are truncated to their
network (IPv4 /24, IPv6 /48), also in `X-Forwarded-For`, `X-Real-IP`,
`True-Client-IP`, `CF-Connecting-IP`, `X-Client-IP`, `X-Cluster-Client-IP`,
`Fastly-Client-IP`, `X-Envoy-External-Address`, `X-Original-Forwarded-For`,
`Client-IP` and `Forwarded`, and findings carry no evidence. Exit codes: 0 success, 1 error, 2 usage error.

`events.redaction: none` stores events without redaction or withholding.
It is only for lab and honeypot instances where no real user's data flows:
the daemon logs an error at every start and reload while it is set, and
the gauge `shrike_events_redaction_disabled` reads 1. Every event stored
meanwhile carries the flag `unredacted`, and an export's manifest counts
them in `redaction.unredacted_count`.

## Library

The crate is also a library, used by `main.rs`, by the integration tests
and, later, by the event store (W7). The admin API (W6) is mounted from
`api.rs`; its HTTP side is the [shrike-api](../shrike-api) crate.

| Item | Use |
| --- | --- |
| `Daemon::start(&config, Options)` | Starts the listeners; `reload()`, `stop()`, `manager()`, `stats()`. |
| `ConfigManager` | Resources and revisions: `list`, `get`, `put`, `apply`, `delete`, `reload`, `rollback`, `revisions`. The seam for the resource endpoints of the API. |
| `Stats` | Counters and per-site metric series, exported at `/metrics`. |
| `api::start` | Starts the admin API on `api.listen` (spec 7.2, C3). |
| `ReportSink` | Receives every finished transaction with its `Report`. The seam for the event store. |
| `events::Events` | The event store of a running daemon ([shrike-events](../shrike-events)): `sink()`, `store()` for the event endpoints (W7b), `counters()` for metrics (W6). |
| `Registry` | Engine kinds compiled in. `Registry::builtin()` has `noop` with the default feature. |

## Features

- `noop` (default): compiles in the `noop` test engine
  ([engine-noop](../engine-noop)). Release packages build without it.

## Tests

```sh
cargo test -p shriked
```

- unit tests next to the code (config, resources, manager, logging);
- `tests/protocol.rs`: the connector protocol through a scripted connector
  (`tests/common`), including malformed frames, timeouts, disconnects and
  graceful stop;
- `tests/failures.rs`: failure cases 4 to 7 of spec 11.2 (config swap under
  load, invalid config, slow engine, panicking engine);
- `tests/binary.rs`: the built binary with `SIGHUP`, `SIGTERM`, its log
  output and its generated API token;
- `tests/api.rs`: every operation of the admin API, the event operations
  included, each response checked against `openapi.yaml` by
  `tests/contract`.
