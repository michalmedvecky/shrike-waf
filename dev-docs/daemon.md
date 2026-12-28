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
site_notices.rs log lines for site names without a Site of their own
connections.rs open connector connections, for the API status
api.rs         the admin API backend (shrike-api) over the parts above
link/          the control plane link (C10): credential, transport, session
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
   pipeline. A site name without a Site runs on Site `default`; the first
   such request per name logs `info` (`site does not exist; using Site
   "default"`). If there is no Site `default` either, the request is
   allowed with verdict reason `unknown_site`, counted
   (`shrike_unknown_site_requests_total`), and logged as `warn` once per
   name per minute. At most 1024 names (cut to 64 bytes) are remembered
   per kind of line; the check is one lock-free map read (`site_notices`
   bench: about 60 ns on one thread, about 120 ns with four, on a loaded
   4-core VM).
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
and an API resource share a kind and name, the file wins and **shadows**
the API resource (#60 R5): it is kept, read-only while shadowed, not shown
by the API, and active again when no file defines that name (the change
list then says `updated`, because the active definition changed). A
shadowed built-in default logs `info` (customising a default in a file is
intended); any other clash logs `error`. Each revision keeps its shadowed
resources (see below), and a rollback restores exactly those of the
target revision: a shadowed resource created after it is gone (C3). A
change that alters only the shadowed resources (such a rollback) writes
a revision with no changes. A shadowed resource that comes back invalid
when its file goes says so in the error: `Site "shop" /policy: API
resource shadowed by <file> until now: Policy "old" does not exist`
(the reload is refused, or at start the newest revision stays active).

Every activation logs `sites` (the count) and warns when there is no Site
`default`: `no Site "default": requests for site names without a Site are
allowed uninspected`, or, with no Site at all, `no Site is configured:
every request is allowed uninspected`. At start the warning comes once,
after the configuration is settled.

### Checking a configuration: `shriked --check`

`shriked --check [--config <path>]` validates without starting, the way
`nginx -t` does (#60 T5-3). It reads `shriked.yaml`, then
`ConfigManager::check` (through `Daemon::check`) validates and builds the
set a start would activate: the resource files with the api-origin
resources of the newest revision (active and shadowed, from its
`internal` object) and the defaults that `ConfigManager::seeds` picks,
the same decision as at start. Defaults that cannot be built, or that
make the set invalid, are left out as at start; the first such error is
printed as `shriked: warning: default resources left out: ...` (for
defaults that cannot be built only when no Site `default` exists), and
the exit code stays 0. When the revision a start works from does not
build (see "Repair at start" below), the check runs the same repair and
fails, listing what a start would leave out, one line each (the invalid
resources with their errors, then each dependent as `Site "shop": depends
on Policy "strict", which is left out`), after a warning naming the
revision: the operator sees it before restarting. If the newest revision
is already that repair, nothing would change: the lines are warnings and
the check passes. Every engine is built, so a bad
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
`RevisionStore::read_only`, which does not create or prune the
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
C3 `Revision` shape, with a full snapshot of the active resources, plus an
`internal` object that the API never serves (`revision::Internal`):

- `shadowed`: the api-origin resources that file resources shadow;
- `seeded_defaults`: the kind and name of every built-in default ever
  seeded, carried forward by every later revision (a rollback keeps it).

Both are left out when empty; files without them (written before they
existed) load as holding nothing. So each revision is a complete snapshot
of the API state, written in one atomic step, with no other state file.
The newest 50 are kept. A corrupt revision file, `internal` included,
stops the start: it is never silently replaced.

- **Seeding, once per default** (issues #46, #63 M4; one helper,
  `ConfigManager::seeds`, for start and `--check`): at start, each
  built-in default (`defaults.yaml`, spec 6.3: EngineConfigs `ml-default`
  and `rules-default`, Policy `default`, Site `default`) is added with origin `api` if its name
  was never seeded and no resource, file or api (active or shadowed), has
  that kind and name. Of those, a default whose references resolve to
  neither a resource nor another seed is left out (`info`). The seeded
  names are recorded in the revision that creates them. From then on a
  default is an ordinary api-origin resource: `DELETE`, a rollback or a
  change sticks across restarts. A default a file defines is not seeded
  and not recorded; the first start after no file defines it seeds it.
  Before seeding, the defaults are built alone; if they cannot be
  built (no `ml` engine in the build, or `builtin:general` cannot be
  opened), none is seeded and each start says so: `info` when a Site
  `default` exists anyway (the capture build's file), `warn` otherwise
  (then also the "no Site `default`" warning). If seeding makes an
  otherwise valid set invalid, the start goes on without the seeds and a
  `warn` gives the errors.
- **First start** (no revisions): the seeded defaults and the files
  become revision 1 (cause `start`). If only the files are invalid, the
  defaults start alone.
- **Later starts**: the API resources come from the newest revision (plus
  the shadowed ones), the file resources from disk, plus any seeds. A
  difference becomes a new revision with cause `start`. If that set is
  invalid, the newest revision runs unchanged and the errors are logged.
- **Repair at start** (#170): if the revision a start works from cannot
  be built (an upgrade tightened a rule, dropped an engine kind, or an
  engine's `build` fails, for example a missing model), `repair_start`
  leaves out what fails and, transitively, every resource that references
  it (a Policy using a left out EngineConfig, every Site using that
  Policy, their Exceptions; file resources too), and the rest becomes a
  new revision with cause `start_repair` whose `source_revision` is the
  revision repaired (C3). A shared Policy or EngineConfig left out can
  take many Sites with it; their requests go to Site `default`, or pass
  uninspected if that is left out too, and the log line of each Site says
  which.
  - What to leave out is found in the revision's own snapshot
    (`repair`), never in the files on disk; it is then applied to the
    start set (the revision's api-origin resources with the files on
    disk), so that the files apply. If that set does not build (a file
    changed or disappeared), the snapshot repaired as it is becomes
    active: a file change never makes an api-origin resource left out.
    Errors in a file-origin resource of the snapshot are not repaired:
    files keep their own rule. Only when the snapshot cannot be repaired
    does the daemon start with no sites and allow everything (fail open).
  - Errors are classified: validation and reference errors are
    deterministic (`no longer validates; ... fix it and write it again`);
    errors from `EngineFactory::build` (an `Err` or a panic) are possibly
    transient (`its engine could not be built; retried at the next start
    or reload`). Both are left out the same way.
  - **Recovery.** While the newest revision is a `start_repair`, a start
    works from its `source_revision` instead (`base_of`): what builds again
    comes back, all of it as a revision with cause `start`, part of it as
    a new `start_repair` against the same source; if nothing changes,
    the repair revision stays active and no revision is written. A reload
    tries the source's api-origin resources with the files first and,
    if they build, commits them with cause `reload`; else it goes on as
    usual. Once anything else writes a revision, the newest is no longer a
    repair and what was left out stays only in the source revision: the
    operator writes it again (or rolls back to it).
  - Each resource left out is logged at `error` with its errors (or what
    it depends on) and the revision that keeps it. A file resource left
    out takes the api-origin resource it shadowed with it; that one is
    logged too (`revision N keeps it`). A file resource left out comes
    back with a reload once what it needs exists. Seeding is unchanged:
    the repaired revision carries `seeded_defaults` forward, so a default
    left out is not seeded again, and seeds that would be new wait for
    the next start. A parse error in a revision file (as opposed to a
    validation error) is still a corrupt revision and stops the start.
  - `shriked --check` (and so `ExecReload`) runs the same repair only
    when the revision itself does not build. When the revision builds,
    errors come from the files on disk and the check fails, as a reload
    refuses them.
  - **Downgrade.** A `shriked` older than C3 1.4.0 reads a newest
    revision with cause `start_repair` as corrupt (as C10 versioning rule
    4 says for unknown causes) and does not start. Before downgrading,
    write any change (the newest revision then has another cause) or move
    that revision file out of the way.

## The control plane link (C10)

With a `control_plane` block, `Daemon::open` starts `link::Link`: a thread
`shriked-link` with its own current-thread runtime, like the observer.
TLS, JSON, the state file writes and the status it sends all run there;
the request path never reads link state, and nothing the link does can
block or fail a verdict (`tests/link.rs` serves verdicts in every failure
case). Without the block nothing starts and nothing goes outbound. The
link is built in pieces, issue #241: parts A (the link) and B
(configuration delivery) are in, so `hello` announces the capability
`config` only; `event_label` and `api_request` get `error`
`unsupported` until events, labels and the gateway come.

```
link/mod.rs         thread, start decision, enrolment loop, link loop, close-code reactions
link/credential.rs  token file, credential.json, the start decision (rules 3 to 13)
link/transport.rs   TCP, CONNECT proxy, TLS 1.3, POST /v1/enrol, the WebSocket upgrade
link/session.rs     hello/hello_ack, ping, silence, status, offers one at a time, error unsupported, close
link/delivery.rs    config_offer: fetches, bundle parsing, activation, delivery.json, config_result
link/backoff.rs     full jitter, wide windows, hourly
link/status.rs      Status.control_plane, last_error codes, C8 metrics, peer text
```

**Start.** `Link::start` reads `state_dir/control-plane/credential.json`
and the token file and decides (`credential::decide`, C10 enrolment rule
5): link with the active credential when it is for the configured
origin (host lowercased, port defaulting to 443) and the token file is
absent or holds the token it was enrolled with; otherwise enrol. No
credential and no token, or a token file refused (`token_file_missing`,
`token_file_permissions`, `token_invalid` for an empty or over-512-byte
file), is `enrol_failed` at once, which waits for a restart. A refused
token file next to a usable credential is reported in `last_error` and
the link goes on. The first attempt waits 0 to 1 s. A link failure never
stops the daemon from starting (C10 principle 1): a
`state_dir/control-plane` that cannot be created or set to 0700 (owned by
another user, or not a directory) is logged at `error` and leaves the
link off with `enrol_failed` and `last_error` `state_dir_permissions`,
naming the directory and the `chown`/`chmod` that fix it; the daemon
serves. Only a failure to start the link thread is fatal.

**State files.** `state_dir/control-plane/` is set to 0700 at every
start; `credential.json` is written 0600 through `credential.json.tmp` (a
leftover one is removed first and the new one created with `O_EXCL`, so
it never keeps a wider mode), `fsync`, rename and a directory `fsync`. Before `POST /v1/enrol` the new
secret is written as `pending` `{url, secret, token_sha256}`; a retry
(lost answer, `5xx`, `429`, restart) with the same token and origin sends
the same secret. Only a `201` makes it the active credential (`url`,
`instance_id`, `secret`, `token_sha256`, `enrolled_at`) and clears
`pending`. A file that does not parse, or has the wrong shape (half an
active credential, a secret that is not 43 base64url characters), is
logged at `error`, renamed `credential.json.corrupt` and read as absent.
`delivery.json` is written the same way (below).

**Transport.** rustls with the `ring` provider (rustls marks it
deprecated for lacking post-quantum key exchange; aws-lc-rs is not
allowed by `deny.toml`), TLS 1.3 only, ALPN `http/1.1` only, roots from
`ca_file` alone or from the system store (`rustls-native-certs`, loaded
at each attempt). Note: `rustls-native-certs` honours `SSL_CERT_FILE`
and `SSL_CERT_DIR` when set, the one exception to "no environment
variables" below; systemd does not set them. The proxy gets `CONNECT
host:port` with the control plane's name unresolved. The upgrade uses
`tokio-tungstenite` over that TLS stream: bearer credential,
`Sec-WebSocket-Protocol: shrike-link.1`, no `Origin`, no extensions, 2
MiB per frame and message (over it: close `1009`). Redirects are never
followed. Each step (TCP, proxy and TLS together; the upgrade; each
HTTPS request) has the 10 s limit, which covers the whole step: a peer
that sends nothing, or drips one byte at a time, cannot stretch it.

**Session.** `hello` first, `hello_ack` within 10 s or close `4003`;
`hello_ack` must carry `reply_to` with the `hello`'s id (required by the
schema, always sent by `shrike-cp`), else `4003`.
Then a ping every 15 s; any frame (pongs included) counts as contact,
and 45 s without one drops the socket (`1006`, `last_error` `network`).
`status` carries the C3 `Status` with `control_plane`; it is built every
5 s on the link thread and sent when it changed, or at the last tick
that keeps the gap within 60 s (so at about 55 s). Late ticks are
delayed, never burst. "Changed"
ignores `connectors[].streams_in_flight` and
`control_plane.last_contact_at`, which change all the time. Messages are
written one at a time from the session loop, so the outbound queue is one
message (far below C10's 8 MiB) and a `status` is always the newest; a
write that makes no progress for the silence limit drops the link. A
close frame from the control plane is answered (the library queues the
answer; the session reads on, at most 5 s, to flush it). On stop the
daemon closes with `1001`, bounded by the same 5 s, while the
connectors drain.

**States and errors** are C10's tables. `last_error` keeps the newest
error until another replaces it, also while `connected`. Closes that are
not errors (`1000`, `1001`, `4002`, unknown codes) leave it unchanged and
only log. `credential_rejected`, `unsupported_link_version` and
`conflict` stay until a link comes up or another such state replaces
them; a transient failure in between does not clear them, and `429` never
changes the state. Peer text (`detail`, close reasons, `error.message`)
is cut to 512 bytes (close reasons 123) with control and format
characters replaced by `?`, as the control plane's `peertext.Clip` does.
The token and the secret are never logged; `Token`, `Active`, `Pending`,
`CredentialFile` and `Plan` print without them. TLS failures are logged
at `error`, link-down at `warn`, each the first time and then at most
once a minute with a count of the lines left out. `tokio-tungstenite`
logs the upgrade request (with `Authorization`) at trace through the
`log` crate; shriked has no `log` backend or bridge (`tracing` without
its `log` feature, no `tracing-log`), so those records go nowhere. Keep
it that way: `cargo tree -i log -e features` must show no logger.

**Backoff.** Before attempt `n` a random wait up to `min(60 s, 2^n s)`;
after a control plane `1001` or a `503` on the upgrade, `Retry-After`
plus 0 to 30 s; after `429` (and an enrolment `5xx` with `Retry-After`),
`Retry-After` plus the usual step; after `401`, `4001`, `426` or `4009`,
one hour. A link that stayed up for 60 s resets `n`. `Retry-After` is
read in seconds only and capped at an hour.

**Metrics** (C8): `shrike_control_plane_connected`,
`shrike_control_plane_connects_total{result}` (every result value is
exposed from the start; an attempt is TCP to `hello_ack`, so enrolment
requests are not counted),
`shrike_control_plane_last_contact_timestamp_seconds` and
`shrike_control_plane_deliveries_total{outcome}` (offers answered; an
offer abandoned by a link break is not counted), only with the block.

### Configuration delivery (C10 part B)

**Offers.** The session runs one offer at a time as a future polled in
its own `select!` loop, so pings, `status` and reads go on while it
fetches. A new offer drops the running one (its fetch stops, its
temporary file goes) and answers it `superseded`, except while the
running one activates: then the new one waits and starts when the
activation is answered (a third offer supersedes the waiting one;
`superseded` logs at `warn`). A link break drops the running offer
without an answer; the control plane offers again and the daemon
answers `unchanged` if it had activated. An activation already running
when the link drops finishes on the blocking pool and still records its
delivery, on disk and in memory (`delivery::Held`, set in the `after`
closure of `deliver`), so the next `hello` reports it. An offer whose
digest equals the active delivery's is `unchanged` at once, but only
while every resource the delivery owns is active (see "State at
start"). A malformed `config_offer` (no `sha256:` digest, bad
`config_sets`) is answered `config_result` `failed` with the active
revision, like any offer, not with an `error`. While an activation
runs, the `status` tick is skipped: building the status takes the
configuration lock the activation holds, which would stop pings and
reads on the link thread for as long as engines build (an activation
abandoned by a link break still holds it until it ends, so the next
link's first `status` waits for it).

**Fetches** (`delivery.rs`), each over a new connection through the same
`transport::open` (TLS, proxy, `ca_file`) with the bearer credential, no
redirects, the head within the 10 s limit, each body chunk within the
no-progress limit (60 s; `Timings::no_progress`). The bundle is read
into memory up to 4 MiB (a larger `Content-Length` or body is `failed`)
and SHA-256 checked. Then, for the artifacts not in
`state_dir/artifacts/<hex>` yet: free space (`statvfs`, the one `unsafe`
call, with `libc`) must stay at least 1 GiB (`Timings::free_space_min`)
after all their `size_bytes`, else `failed` naming bytes needed and
free; each is streamed to `.upload-<random>.tmp` (the admin API's
`Artifacts::temp_file`) with SHA-256 computed as it is written, synced,
verified and renamed (`Artifacts::commit`). Retries within the offer
(#239): `429` and `503` wait `Retry-After` (capped at 60 s; 10 in a row
end the offer); another `5xx` waits 2, 4 and 8 s (or its `Retry-After`)
and the fourth ends the offer, since only a repeated `500` is
persistent; a dropped connection, and a stall past the no-progress
limit, resumes with `Range: bytes=<held>-` (3 in a row without a byte of
progress end it); a `200` to a range
restarts from 0; a `416` with `Content-Range: bytes */<size>` equal to
the bytes held is complete and verified, any other `416` restarts from
0. `404`, `401`, `3xx`, other `4xx`, a digest mismatch, more bytes than
`size_bytes` and a write error (`ENOSPC`/`EDQUOT` say "disk full") are
`failed`. A guard removes the temporary file whenever the fetch does not
finish (also when the offer future is dropped). `Daemon::open` removes
any `.upload-*.tmp` a crash left (uploads and fetches) once, before the
admin API and the link start, so no fetch started at boot is deleted.

**Activation.** The parsed bundle (problems are `rejected`, with JSON
Pointers into it; `origin` in a resource is ignored, and so is
`control_plane`, as in API bodies) goes to `ConfigManager::deliver` on
the blocking pool: the delivered resources (origin `control_plane`,
each with `CpSource {url, config_set}`) replace every delivered one as
one change set merged with the current api and file resources, built and
activated as one revision with cause `delivery`. Errors in a bundle
resource get the path `/resources/<i>/resource/...`; an error in a
resource outside the bundle (an api or file resource that references
one the delivery removes, Origins rule 5) has an empty path, names the
resource in `kind`/`name` and says "not in the bundle". `deliver` writes
`delivery.json` (`url`, `instance_id`, `digest`, `config_sets`, the
owning config set per kind and name) through the credential store's
atomic write **under the configuration lock, after the revision**, so a
later delivery's state can never come before this one's. A crash between
the two leaves the revision without `delivery.json`: the next `hello`
says `delivery: null`, the control plane offers the bundle again, and
activating it changes nothing, which answers `unchanged` and writes the
file. Nothing changed (also when only artifacts were fetched) is
`unchanged`; a revision is `activated`, with `replaced` listing every api
resource a delivered one shadows afterwards. `revision` in every answer
is the revision active after the offer (`null` for none).

**State at start.** `delivery.json` is read at `Link::start` (for
`Status.control_plane.delivery` before the link is up) and again once
the credential is known (after an enrolment): one written for another
`url` or instance id is deleted (C10 enrolment rule 11); the delivered
resources stay in the revision until the next delivery replaces them. A
corrupt file counts as none. The delivered resources themselves come
from the revision the start works from (the newest, or the one a
`start_repair` repaired), like the api ones; without a `control_plane`
block the start detaches (below). When a start repair (#170) left
out a resource `delivery.json` says the delivery owns, the delivery is
not what runs: it is reported as `null` (in `hello` and `Status`, logged
at `warn`) while the file stays, so the control plane offers the bundle
again, and the `unchanged` shortcut does not apply; the offer is fetched
(a missing artifact again) and activated, or `rejected` if it still does
not build.

**Detach** (C10 "Unassigned, unreachable, detached" rule 2, part C).
`Daemon::open` without a `control_plane` block calls
`ConfigManager::detach` right after `open`, on the same blocking task:
the active delivered resources are merged back as api resources
(`Stored::api`), dropping the api resources they shadowed, and
committed as one revision with cause `detach` (each change `replaced`
with origin `api`; `warn` with the counts). Then
`state_dir/control-plane/delivery.json` is deleted; `credential.json`
stays, so re-attaching links without a token and the next delivery
shadows the adopted resources through the normal `merge`. Nothing
delivered: no revision, so a restart after a detach is a no-op. A detach
that does not validate (not expected: the same resources, other origin)
is logged at `error` and leaves `delivery.json` for the next start.
After a start repair (#170) the detach adopts only the delivered
resources that are active; once the `detach` revision is the newest, no
start works from the repaired revision again, so the delivered resources
it left out are no longer retried. A second `warn` line names them
(`left_out`) with `source_revision`, the revision that keeps them
(`left_out_delivered`). A rollback does not bring them back (it restores
api resources only): the operator creates them again through the API, or
re-attaches for a delivery. Skipping the detach until a full build was
rejected: a lasting failure (a rule tightened by an upgrade) would keep
the delivered resources read-only with no control plane to change them.
`shriked --check` without the block prints a warning with the number of
delivered resources in the revision a start works from
(`ConfigManager::delivered_at_start`). Tests: `manager/tests.rs`
(`detach_adopts_delivered_resources`,
`detach_after_a_start_repair_names_the_delivered_resources_left_out`) and `tests/delivery.rs`
(`detach_adopts_delivered_resources_and_reattach_shadows_them`).

**Origins and clashes** (`manager.rs`, C10 rules 1 to 6). `Stored`
carries `cp` for a delivered resource, `hides` for the api resource a
file **or** delivered resource shadows (kept in the revision's
`internal.shadowed`, as for files) and `clash` for a file resource whose
name a delivery defines. `merge(api, delivered, files)` is the one join:
delivered resources shadow api ones; a file resource on a delivered name
is kept with `clash`, and `build` reports it as an error on the file
resource (file and line), so a delivery is `rejected` naming the file
and a reload is rejected. At start the clash is an error about a file
resource, which the #170 repair never resolves by leaving out an api or
delivered resource ("files keep their own rule"): the start keeps the
newest revision active as it is and logs the error, like any invalid
resource file; fixing the file and reloading clears it. The repair can
leave out a delivered resource that no longer builds, as it does for
api ones (`start_repair`; see "State at start" for how the delivery is then reported
as none so that it is re-offered). `diff` reports an origin change as `replaced` with the new
`origin` (files shadowing api resources now show `replaced` too, rule
2); a delivered resource whose config set or url changed is `updated`.
Local `PUT`, `PATCH`, apply and `DELETE` of a delivered name are
`WriteError::ReadOnly` with `control_plane`, which the API turns into
`409 read-only` with the extension and the fixed detail. A rollback
merges the target's api resources with the current delivered and file
resources; target api resources that end up shadowed are its `skipped`
(logged at `info`). The no-Site-`default` warning runs after every
commit, deliveries included.

Tests: `link/delivery.rs` (bundle parsing and paths, results, the
free-space call), `manager/tests.rs` (`replaced` for files), and
`tests/delivery.rs`, a stub control plane that offers bundles and serves
the fetches with faults: activated with `replaced`, the 409, rollback
`skipped`, `unchanged` without a fetch, restart, the crash between the
revision and `delivery.json`, the reset on a new instance id or url,
rejected with paths and with a referrer outside the bundle, file against
delivery both ways (reload and start), failed for `404`, digest, size,
repeated `500`, repeated stalls, free space and a malformed offer,
`503`/`429`/`502` retries, stall and drop `Range` resumes and `416`
complete, supersede and the queued offer during an activation (a gated
test engine), a link break abandoning a fetch and one during an
activation, and an `ml` EngineConfig referencing a delivered model
bundle that a start repair leaves out once the artifact is gone and the
re-offer brings back, while verdicts are served.
`tests/e2e/control-plane.sh` delivers a config set from the real
`shrike-cp` and sees an invalid one reported `rejected` there.

Tests: unit tests in each file; `tests/link.rs` runs a stub control
plane (rcgen test CA as `ca_file`) through enrolment, link, status and
every failure case of C10 principle 1 that part A can hit, each also
serving a verdict: control plane down, black-holed (TCP, and after TLS),
a slow drip in the TLS handshake and in the upgrade head (a dripping TCP
proxy), messages of exactly 2 MiB back to back and one byte over
(`1009`), a wrong CA, a certificate for another host, a TLS 1.2-only
server, a refusing proxy, the enrolment and upgrade refusals, a rejected
re-enrolment next to an active credential, a corrupt credential and an
unusable `state_dir/control-plane`. Timings are injected
(`Options::link`), so the 10 s limits run as 0.5 s;
`tests/e2e/control-plane.sh` runs the real `shrike-cp`.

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
  readiness), and, only with a `control_plane` block and no `ca_file`,
  `SSL_CERT_FILE` and `SSL_CERT_DIR` through `rustls-native-certs`. It sends `READY=1`, `RELOADING=1` around a `SIGHUP`,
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
  engine: the `ml` engine refuses `builtin:general` until a model is
  packaged, so the defaults are not seeded (each start says so). Once
  they can be built, the next start seeds those never seeded.
- Seeding happens at start only, not on reload.
- Shadowed API resources are not visible through the API.
- `DELETE` checks references among active resources only: a shadowed
  resource may lose a reference and then comes back invalid (the error
  says so).
- A graceful stop drains for 5 s; streams still waiting for a body then
  get the connector's fail mode (503 under `closed`).
- Memory is bounded per frame and per body, not per process.
- The socket mode is set right after `bind`, so for a moment the socket has
  the mode the umask gives. The systemd unit's `UMask` closes the gap.
- The log level cannot be changed.
- Release builds must turn off the `noop` feature
  (`--no-default-features`).
- A label cannot derive an exception for a field stored as
  `__redacted_<n>__` (a withheld body, or a name too long to check): the
  real name is not stored, and the only field-less scope, `skip_engine` on
  the path, is far broader than the label asked for. When such fields are
  all a label could use, `create_exception: true` is a `422` at
  `/create_exception` that changes nothing; `errors[0]` says why and the
  next step (label with `--create-exception=false`, then
  `shrikectl apply -f FILE` or `PUT /v1/exceptions/<name>`), and one entry
  per field kind gives the exception to write by hand with the real name.
  The `skip_engine` fallback is only in `docs/false-positives.md`, with its
  warning (`derive` in `shrike-api/src/events.rs`, issue #166). An unmatchable path still
  gets `no_findings` without this guidance. Labelling `none` later does not
  remove the hand-written exception: it is not the label's.

## Admin API and metrics (W6)

The HTTP side is the `shrike-api` crate; `api.rs` implements its `Backend`
trait over `ConfigManager`, `Stats`, `Connections` and the engine registry.
The in-process tests start it with `api::start_with`.

Start and stop order (`main.rs`): the configuration file, then the event
store (`Events::start`), then `Daemon::open` (resources and engines, no
listener yet), then the admin API, then `Daemon::listen` (the connector
listeners), then `READY=1`; the control plane link, if configured, starts
at the end of `Daemon::open`. The stop order is the reverse: the link
(close `1001`) and the connectors with their drain, at the same time (`Daemon::stop`), the admin API, and the event store last,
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
