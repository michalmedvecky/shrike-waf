# The daemon, `shriked`

How `crates/shriked` is built and why. Owner: team 1. The behaviour is
specified in spec section 6 and contracts C2 (connector protocol) and C3
(admin API, resource shapes). The daemon configuration file and the fixed
session limits are in the draft contract
[contracts/daemon-config.md](contracts/daemon-config.md) (C4).

## Parts

```
main.rs        command line (`--check`), signals, sd_notify, runtime
daemon.rs      Daemon: listeners, accept loops, reload, graceful stop
conn.rs        one connector connection: frames, streams, verdicts
manager.rs     ConfigManager: resources, change sets, revisions, activation
resource.rs    typed resources (C3 shapes), validation, references
revision.rs    revisions and their store on disk
registry.rs    engine kinds compiled in, and their EngineDeps
report.rs      ReportSink (events seam) and the observer thread
events.rs      the event store wiring (shrike-events) and `events export`
stats.rs       counters and per-site metric series
connections.rs open connector connections, for the API status
api.rs         the admin API backend (shrike-api) over the parts above
config.rs      shriked.yaml
parse_error.rs key path, value and rule of a YAML or JSON parse error
log.rs         JSON log lines and the panic hook
```

### Request path

1. `daemon.rs` accepts a connection on the Unix socket (or the optional
   loopback TCP listener) if fewer than 256 are open; otherwise it closes
   it at once.
2. `conn.rs` waits up to 5 s for `HELLO`, answers `HELLO_ACK` with
   `min(version, 1)`, then reads frames. The frame header is validated
   before the payload is read. The payload is cut from the read buffer
   without copying (`Bytes`), and the transaction keeps those bytes.
3. Each `REQ_HEADERS` starts a stream task. It loads the active `Sites` with
   one atomic pointer read (`ArcSwap`), calls `Sites::start`, and runs the
   pipeline. A site name that does not resolve is allowed and counted
   (`unknown_site`).
4. When the policy inspects bodies, the task sends `NEED_BODY` and collects
   `REQ_BODY` frames until the last one, up to `max_bytes` (the rest is
   cut and the body marked truncated). The transaction deadline is paused
   during this wait (spec 3.6: it measures engine time, not the upload),
   which is bounded instead by a fixed idle limit of 60 s, restarted by
   every `REQ_BODY` frame. Past it the task calls `Run::expire`, which
   applies the fail mode with reason `deadline`.
5. The verdict goes back on the connection's writer task. Then the
   transaction and its `Report` go to the `ReportSink`, and the `Observer`
   (log-phase engines) goes to a bounded queue served by a separate thread
   with its own runtime, so log-phase work never delays verdicts. A full
   queue drops the observer and counts it.

A malformed frame, a frame that stays incomplete for 5 s (the clock restarts
with every complete frame), or a write that makes no progress for 5 s (the
connector stopped reading) closes only that connection; extension frame
types are ignored. A panic in a stream task is
caught and answered with `ERROR INTERNAL` on that stream; engine panics are
already caught by the pipeline and become `engine_error` (decision 0007).

The verdict maps the pipeline outcome to C2: `fail_closed` becomes
`BLOCK 503`; the reason is the failure reason (`deadline`, `engine_error`,
`overloaded`) or the enforcing engine's reason; the score is the highest
engine score times 100.

### Configuration path

`ConfigManager` holds the full resource set behind a mutex and the active
`Sites` behind an `ArcSwap`. Every change (file reload, API write, apply,
delete, rollback) goes through one function, `commit`:

1. validate every resource and every reference (all errors at once, each
   with a JSON pointer, and a file and line for file resources);
2. build the engines. An `EngineConfig` whose spec and kind did not change
   keeps its running instance; only changed ones are built again, each
   build under `catch_unwind`;
3. compute the change list against the active set; no change, no revision;
4. write the revision to disk (temporary file, `fsync`, rename, directory
   `fsync`), then swap the pointer.

A transaction started before the swap finishes on the old `Sites`; one
started after it runs on the new one. No transaction mixes the two, and
each `Report` records its revision (`tests/failures.rs` checks this under
load).

Origins: resources from files have origin `file` and cannot be changed
through the API (`ReadOnly`). API resources have origin `api`. If a file
and an API resource share a name, the file wins and an error is logged.

### Checking a configuration: `shriked --check`

`shriked --check [--config <path>]` validates without starting, the way
`nginx -t` does (#60 T5-3). It reads `shriked.yaml`, then
`ConfigManager::check` (through `Daemon::check`) validates and builds the
set a start would activate: the resource files with the api-origin
resources of the newest revision, or with the defaults when there is no
revision (defaults that cannot be built are left out, as at start, and
the first such error is printed as `shriked: warning: default resources
left out: ...`; the exit code stays 0). Every engine is built, so a bad
`EngineConfig.spec` or a missing model fails the check. An existing
`api.token_file` that the admin API would refuse (empty, unreadable) fails
it too; a missing one does not, since the start generates it.

Every rule a start enforces before it binds belongs in
`DaemonConfig::validate` or `Daemon::check`, so `--check` cannot say ok
for a config the daemon refuses. The admin API's start-up rules (no
`api.tls` in this build, `api.listen` on loopback only) are in `validate`;
`api::start` calls `validate` again for configs built in code.

It creates and writes nothing: no state directory, no revision, no
socket, no event store. Revisions are read with
`RevisionStore::read_latest`, which does not create or prune the
directory, and artifacts with `Artifacts::read_only`. Run it as a user
that can read `state_dir` (usually `sudo -u shrike shriked --check`, the service account): a revisions
directory it cannot look into is an error (`cannot read
/var/lib/shrike/revisions: Permission denied`), never a silent check
against the defaults.

Exit 0 prints `shriked: configuration ok: ...` on stdout. Exit 1 prints
one error per line on stderr, then `shriked: configuration invalid: N
errors`. Usage errors exit 2.

### Validation messages

Config, resource-file and API resource errors share one shape: the key
path, the value as written, and what is allowed (X7 M5, #60 T4-3):

```text
invalid config /etc/shrike/shriked.yaml line 2: api.listn: unknown key (did you mean api.listen?)
invalid config /etc/shrike/shriked.yaml: events.redaction: "detct" is not one of: default, none
/etc/shrike/resources/a.yaml line 5: /engines/0/mode: "detct" is not one of: off, detect, block (did you mean detect?)
```

`parse_error.rs` makes them. `serde_path_to_error` records the key path
while serde-saphyr (YAML) or serde_json (API) parse, and the parser's
message is reworded without serde terms (`variant`, backquotes, Rust
type names). For YAML the value is cut from the input at the error's
span, quoted if it was a string. `shriked.yaml` messages use the dotted
path; resource messages carry a JSON Pointer in `ValidationError.path`,
which the API returns as `errors[].path` in a `422`. These strings are
part of what API clients see: the unit tests in `parse_error.rs`,
`yaml.rs`, `config.rs` and `resource.rs` pin one per error class, so
change them on purpose only.

### Revisions and restarts

Revisions are files `state_dir/revisions/<number>.json` (20 digits) in the
C3 `Revision` shape, with a full snapshot of the resources. The newest 50
are kept. A corrupt revision file stops the start: it is never silently
replaced.

- **First start** (no revisions): the default resources (`defaults.yaml`,
  spec 6.3) are seeded with origin `api`, together with the files, as
  revision 1 (cause `start`, issue #46). If only the files are invalid, the
  defaults start alone. If the defaults themselves cannot be built, they
  are not seeded; this is the case today, because the `ml` engine does not
  exist yet (W12).
- **Later starts**: the API resources come from the newest revision, the
  file resources from disk. A difference becomes a new revision with cause
  `start`. If that set is invalid, the newest revision runs unchanged and
  the errors are logged; if even that cannot be built, the daemon starts
  with no sites and allows everything (fail open).

## Seams for later work packages

| Work package | Seam | Today |
| --- | --- | --- |
| W7b event endpoints | `api::start(config, daemon, Some(events))`: the backend hands `Events::store()` to `shrike-api` and implements `label_exceptions` with `ConfigManager::label` | Served. `main.rs` starts `Events`, passes `Events::sink()` as `Options::sink` and the `Events` to the API. Library users and tests keep `NoEvents` and pass `None` unless they want events; the event operations then answer `500`. |
| W12 ML engine, artifacts | `Registry::register`, `registry::deps` (`ArtifactStore`, `StateStore`) | Artifact and state stores return errors. |
| W3 normaliser | `Transaction::parsed()` in `shrike-core` | Empty view until W3 lands; no change needed here. |

The TCP connector listener (`connector.tcp_listen`) exists because spec 6.2
lists it; it refuses non-loopback addresses.

## Logging

One JSON object per line on standard output: `time` (RFC 3339 UTC with
milliseconds), `level`, `msg`, then span fields and event fields. The level
is fixed at `info`. The daemon logs no request content: no target, header,
body or client address (`tests/binary.rs` checks a marker in the request
target never reaches the log). The panic hook logs the location and thread
of a panic, never its payload, at most 10 lines per second.

## Process hardening

Spec 12.3 hardening is done by the systemd unit (W15, packaging). The daemon
itself:

- creates the state directory with mode 0700 and its files with 0600;
- creates the socket with mode 0660 and its directory with 0750, refuses to
  start when another process listens on the socket, and replaces a stale
  socket file;
- reads no environment variables except `NOTIFY_SOCKET` (systemd
  readiness). It sends `READY=1`, `RELOADING=1` around a `SIGHUP`,
  `STOPPING=1`, and after every reload that is not a dry run (`SIGHUP` or
  `POST /v1/reload`, through `ConfigManager::on_reload`) a `STATUS=`:
  `reload rejected: <first error>` when the reload was refused, empty
  (clearing it) when it succeeded, so `systemctl status shriked` shows a
  refused reload and does not keep showing it after a good one (#60 T5-1,
  #172). Other API writes leave it alone: they do not re-read the files. Any local user can read that status, and the error
  carries a file path and may quote a value from it (cut at 64
  characters). So never put secrets in values that a message could echo:
  the API token is a separate file and never appears in one, and resource
  and config values must stay non-secret. The unit is `Type=notify`, not
  `Type=notify-reload`: the reload is driven by `ExecReload` (first
  `shriked --check`, so `systemctl reload` fails on an invalid file, then
  `SIGHUP`), so the daemon does not send `MONOTONIC_USEC=` with
  `RELOADING=1`, on purpose;
- refuses to start on x86-64 without AVX2 (spec 2.4);
- caps every file it reads at 4 MiB and every frame at the C2 limit.

## Known limits

- **Today's build allows every request** unless resources configure an
  engine: there is no `ml` engine yet, so the defaults are not seeded.
  Once file resources have created revision 1, the defaults are never
  seeded later.
- A graceful stop drains for 5 s; streams still waiting for a body then
  get the connector's fail mode (503 under `closed`).
- When a file resource takes the name of an API resource, the API
  resource is replaced and does not come back when the file goes away.
- Memory is bounded per frame and per body, not per process.
- The socket mode is set right after `bind`, so for a moment the socket has
  the mode the umask gives. The systemd unit's `UMask` closes the gap.
- The log level cannot be changed.
- Release builds must turn off the `noop` feature
  (`--no-default-features`).

## Admin API and metrics (W6)

The HTTP side is the `shrike-api` crate; `api.rs` implements its `Backend`
trait over `ConfigManager`, `Stats`, `Connections` and the engine registry.
The in-process tests start it with `api::start_with`.

Start and stop order (`main.rs`): the configuration file, then the event
store (`Events::start`), then `Daemon::open` (resources and engines, no
listener yet), then the admin API, then `Daemon::listen` (the connector
listeners), then `READY=1`. The stop order is the reverse: the connectors
with their drain (`Daemon::stop`), the admin API, and the event store last,
through `spawn_blocking` because `Events::shutdown` waits for the writer
thread (at most 5 s). A start failure stops what already started, in the
same order. Library users and tests call `Daemon::start`, which is `open`
then `listen`.

Metric series follow the lifetime of what they describe. `registry.rs`
hands each engine instance an `EngineMetrics` scoped to its kind and
config. `stats.rs` keeps per-site series (requests, durations, failures,
decisions per policy entry) in a table keyed by `Site` instance. The
manager calls `Stats::activate` with the new Sites before it publishes
them, so the series exist (at zero) before the first transaction. A
rebuilt Site registers the same labels while the instance it replaces still
holds them, so its counters continue; a removed Site's series are dropped at
the next activation or scrape after its last transaction. The request path
records them in one call, `Stats::record`, at the end of each transaction:
an `ArcSwap` load and a hash lookup by pointer, no lock. Measured on the dev
VM (`stats::bench`, release build): about 90 ns per call on one thread; with
four threads on one Site the shared series cache lines dominate (about
0.9 us per call).

API writes check `If-Match` and `If-None-Match` inside the manager's lock
(`ConfigManager::put_if`, `delete_if`), so the check and the write are one
step for every writer, including a client that disconnected meanwhile. A
`SIGHUP` reload re-merges the api-origin resources unchanged, so it cannot
overwrite an API write.
