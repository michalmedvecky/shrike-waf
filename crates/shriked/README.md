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

Signals: `SIGHUP` re-reads the resource files (an invalid set is rejected
and the running configuration stays), `SIGTERM` or `SIGINT` stop gracefully.
Logs are JSON lines on standard output. Exit codes: 0 after a clean stop,
1 when it cannot start (the reason is on standard error or in the log),
2 for a wrong command line.

## Library

The crate is also a library, used by `main.rs`, by the integration tests
and, later, by the admin API (W6) and the event store (W7):

| Item | Use |
| --- | --- |
| `Daemon::start(&config, Options)` | Starts the listeners; `reload()`, `stop()`, `manager()`, `stats()`. |
| `ConfigManager` | Resources and revisions: `list`, `get`, `put`, `apply`, `delete`, `reload`, `rollback`, `revisions`. The seam for the resource endpoints of the API. |
| `Stats` | Atomic counters (verdicts, failures, connections). The seam for metrics. |
| `ReportSink` | Receives every finished transaction with its `Report`. The seam for the event store. |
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
- `tests/binary.rs`: the built binary with `SIGHUP`, `SIGTERM` and its log
  output.
