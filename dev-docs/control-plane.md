# The control plane, `shrike-cp`

How `controlplane/` is built and why. Owner: team 3. The behaviour is spec
15.5; the daemon link is contract C10
([control-plane-link.md](contracts/control-plane-link.md), shapes in
[control-plane-link/openapi.yaml](contracts/control-plane-link/openapi.yaml)),
with decision [0012](decisions/0012-control-plane-link-transport.md).

So far `shrike-cp` creates enrolment tokens, enrols instances and serves
the WebSocket link (`GET /v1/link`: hello, status, liveness, supersede,
conflict). It holds config sets and artifacts, knows the bundle each
instance should get ("Config sets and bundles") and delivers it over the
link ("Delivery over the link"); event upload and the gateway follow in
later changes.

## Packages

```
cmd/shrike-cp/     command line: serve, token, instance
internal/config/   shrike-cp.yaml
internal/store/    Store interface, SQLite, migrations/NNNN_*.sql (embedded)
internal/server/   HTTPS: POST /v1/enrol, rate limit, authenticate, the refusals of GET /v1/link, bundle and artifact fetches
internal/link/     the WebSocket link: Hub (one link per instance), session (messages, liveness), delivery (offers, results)
internal/delivery/ config set files and their C3 check, selectors, bundle building, the artifact directory
internal/c3schema/ extracts the C3 resource schemas delivery embeds (c3gen, go generate)
internal/creds/    token and credential formats, SHA-256, constant-time check
internal/peertext/ peer text made safe to log, quote or store (Clip)
internal/ulid/     ULIDs of instances, tokens and link messages
```


## Configuration: `shrike-cp.yaml`

Default path `/etc/shrike-cp/shrike-cp.yaml`. A missing file at the default
path means every default; a path given with `--config` must exist. Unknown
keys are errors naming the line and key (dev-docs/conventions.md). The file
is read at start.

| Key | Default | Rule |
| --- | --- | --- |
| `listen` | `:8443` (every address) | `address:port` |
| `tls.cert_file` | `/etc/shrike-cp/tls/cert.pem` | absolute path, PEM chain, server certificate first; must exist (see below) |
| `tls.key_file` | `/etc/shrike-cp/tls/key.pem` | absolute path, PEM key, unencrypted |
| `database_file` | `/var/lib/shrike-cp/shrike-cp.db` | absolute path; created 0600, its directory 0700; a file group or others can read or write is refused, naming the `chmod 0600` |
| `external_url` | `https://<first DNS name of tls.cert_file>:<listen port>` (no port for 443) | `https://host[:port]`: host a DNS name (letters, digits, hyphens, dots) or an IP literal (`[...]` for IPv6, no zone); no path, query, fragment or user. What instances put in `control_plane.url`, printed in the enrolment snippet |

Why each key: `listen` and the TLS files are needed to serve at all;
`database_file` because the default directory may not suit every host;
`external_url` because the name instances use may not be the certificate's
first DNS name (a certificate with several names, an IP literal, a load
balancer), and C10 binds every credential to that exact origin.

**The certificate is checked first.** `config.CheckTLS` loads the pair and,
with `external_url` unset, derives it from the first non-wildcard DNS name
of the certificate (the only kind of name an instance's TLS check, C10
Transport rule 2, accepts). A certificate without one is an error that
says to set `external_url`. `serve` runs it before it logs `starting`;
`token create` runs it before it opens the database, so no token or
snippet is ever issued for a control plane that cannot serve it. Each
error names the file and the fix, for example:

```
shrike-cp: tls.cert_file: /etc/shrike-cp/tls/cert.pem: no such file: put the control plane's certificate chain there (a public CA such as Let's Encrypt, or your own CA and control_plane.ca_file on every instance)
```

**Why a certificate is required: a deliberate exception to "works by
default".** Every other key has a default that runs. A self-signed
certificate generated at install would let `serve` start, but C10 has the
daemon verify the control plane against the system CA store (or
`control_plane.ca_file`), so every instance would then fail with `tls`,
on another host, far from the cause. Failing on the control plane host,
with the fix in the message, is the shorter path. Installing a
certificate is the one step the operator must take.

**`external_url` and the snippet.** The enrolment snippet runs as root on
every enrolling host, so `external_url` (and the token) go into it only
as single-quoted `printf` arguments, never into a format string, and
`CheckOrigin` allows only `A-Z a-z 0-9 . - : [ ]` in a fixed shape.
Changing either rule needs a security review.

**Certificate renewal needs no restart.** `ServeTLS` serves the pair
through `tls.Config.GetCertificate` (`internal/server/certs.go`): at most
every 10 s a handshake stats both files and, if either modification time
changed, loads the pair again. A pair that fails to load (for example,
the certificate written before its key) is logged as an error and the
previous certificate stays; the next change of either file is tried
again. Write the new files and leave the server running.

There is no plain-HTTP mode. `ServeTLS` accepts TLS 1.3 only (C10,
Transport rule 2) and HTTP/1.1 only (rule 5, see "The link"). It serves
on a listener the caller bound: `serve` binds it first, then clears the
open links (see "Command line"). Tests serve `Server.Handler()` through
`httptest`.

**Shutdown and hijacked connections.** `http.Server.Shutdown` does not
close hijacked connections (WebSockets). `Server.OnShutdown(f)` registers
`f` with `http.Server.RegisterOnShutdown`; the link change registers the
function that closes every open link with `1001`. Register before
`ServeTLS`.

## Store

`store.Store` is a narrow interface in domain terms (create, list and revoke
tokens; enrol; list and revoke instances; read a credential hash; config
sets, artifacts and desired bundles, `ConfigStore`; the
link state, `LinkStore`), so that
PostgreSQL (spec 15.5, larger setups) can be added as a second
implementation without touching callers. `Enrol` is one method because its
checks and writes must be one transaction.

SQLite is `modernc.org/sqlite` (pure Go, no cgo), in WAL mode with one
connection per process, `busy_timeout` 5 s and `BEGIN IMMEDIATE`, so the
CLI and the server can use the database at the same time. The DSN is a
URI filename with the path escaped, so `?`, `#` and `%` in
`database_file` stay part of the name. The switch to WAL is retried for
up to 5 s on `SQLITE_BUSY`, because SQLite does not wait on
`busy_timeout` where waiting could deadlock, which happens when two
processes open a new database at once.

**Migrations** are `internal/store/migrations/NNNN_<what>.sql`, numbered from
0001 without gaps (a test checks), embedded in the binary. `PRAGMA
user_version` holds the number applied; each migration runs in one
transaction with the version update, and the version is read inside that
transaction, so two processes opening a new database at once apply each
migration once (a test opens four at once). A database with a higher version than
the binary knows is refused, never guessed at. Never edit a released
migration: add the next number.

**Tables:** `instances` (one row per instance, `secret_sha256` NULL once
revoked), `enrolment_tokens` (`token_sha256`, uses allowed, expiry, the
instance it re-enrols; `CHECK (instance_id IS NULL OR uses_allowed = 1)`
makes a re-enrolment token single use for every caller, not only the
CLI), `token_uses` (one row per use: token, instance,
`SHA-256(secret)`, time, source address). Neither tokens nor secrets are
stored, only their SHA-256. Migration 0002 adds the link state to
`instances`: the open link (`link_id`, `link_source`, `link_opened_at`),
`last_contact_at`, the last status (`last_status` JSON, `last_status_at`,
`clock_offset_ms`) and the conflict (`conflict_at`, `conflict_source_a`,
`conflict_source_b`, `conflict_name_a`, `conflict_name_b`). Migration
0003 adds config sets, artifacts and desired bundles (see "Config sets
and bundles"); 0004 the delivery state of each instance (see "Delivery
over the link"). The last
status has no reader yet beyond `instance list --output json`'s
`last_status_at` and `clock_offset_ms`; a command showing it comes with
a need for it.

Version and commit, from enrolment or `hello`, are stored with control
characters, Unicode format characters (bidi overrides and isolates,
zero-width characters) and U+2028/U+2029 replaced and cut to 64 bytes on a rune boundary
(`peertext.Clip`, the same function that clips peer text in enrolment
details and link logs), because `instance list` prints them to a
terminal.

## Enrolment (`POST /v1/enrol`)

Order of checks: method, then the source's rate limit (`429` before
anything is read), `Content-Type` (`415`), body (`400`), token format, then
the store in one transaction: unknown or revoked token (`invalid`); a use
with the same secret (`201`, same id); expiry (`expired`); uses
(`used`/`secret_mismatch`); then the instance is created, or for a
re-enrolment token its credential replaced.

Peer text quoted in a `detail` (and so in the `info` log of a refusal),
such as a bad `name`, an unknown key or the `Content-Type`, is cut to 64
bytes.

`Server.authenticate` checks `Authorization: Bearer <instance id>.<secret>`
for the link endpoints: it compares SHA-256 of the secret with the stored
hash in constant time, and compares against a dummy when the instance is
unknown or revoked. It has three outcomes: valid; invalid (missing,
malformed, unknown, revoked or a wrong secret); and store failure (the
hash could not be read within 5 s), which is never answered as invalid,
so that a short database failure does not make a fleet treat its
credentials as rejected. A store failure is logged at error at most once a
minute, the line counting the failures suppressed since the previous one;
a read canceled because the client went away is logged at debug only.

## The link (`GET /v1/link`)

C10 "Transport" and "Messages" are the rules; this is how the control
plane side keeps them and what it chose where C10 leaves it open.

**Before the upgrade**, cheapest first (`internal/server/link.go`), each a
problem detail (RFC 9457), so no refusal is the WebSocket library's plain
text:

| Check | Answer |
| --- | --- |
| Not `GET` | `405` `method-not-allowed` |
| An `Origin` header (a daemon never sends one; a browser always does) | `403` `forbidden-origin`, as the admin API (C3) |
| Not HTTP/1.1, `Connection: Upgrade` or `Upgrade: websocket` missing, `Sec-WebSocket-Version` not `13`, `Sec-WebSocket-Key` not 16 bytes in base64 | `400` `bad-request`, so that `426` only ever means the link version |
| Credential (`authenticate`) cannot be checked: the store read failed or took over 5 s | `503` `control-plane-unavailable`, `Retry-After` 10 s (as when stopping); the bucket is not charged |
| Credential (`authenticate`) not valid | `401` `unauthorized`, charging the source's bucket; once the bucket is empty, `429` `slow-down` with `Retry-After` (C10 Transport rule 6) |
| `Sec-WebSocket-Protocol` does not list `shrike-link.1` (exact, case-sensitive) | `426` `unsupported-link-version` |
| Shutting down, or `MaxLinks` places taken | `503` `control-plane-unavailable`, `Retry-After` 10 s (stopping) or 60 s (full) |

The `429` uses the enrolment's failure buckets (same source key, same
limit: 10, refilled 1 per 6 s, see "Choices"), so failed enrolments and
rejected link credentials from one address share one budget. Unlike
enrolment, the link checks the credential first and consults the bucket
only for an invalid one: a valid credential is never slowed down, so one
bad instance, or a fleet behind one NAT address reconnecting at once,
never locks out valid upgrades. The cost is one primary-key read per
rejected request. Concurrent bad requests can overshoot the bucket by the
number in flight; it never goes below zero.

The credential is checked before a place is reserved, so unauthenticated
requests never take one. A full hub logs a `warn` at most once a minute.

Then `link.Hub.Serve` upgrades with `shrike-link.1`, no compression
(an offered `permessage-deflate` is not accepted) and a read limit of
2 MiB. The library (`github.com/coder/websocket`) counts bytes as they
arrive, across frames, and closes with `1009` at the first byte over the
limit, so no link ever buffers more than 2 MiB; it does not refuse a frame
by its header length alone. A message of exactly 2 MiB passes.

**HTTP/1.1 only.** `ServeTLS` sets `TLSNextProto` to an empty map, so
`net/http` offers no `h2` in ALPN: a client offering `h2, http/1.1` gets
`http/1.1` and can upgrade (C10 Transport rule 5; tested).

**After the upgrade** the credential and conflict are read again (one
indexed read): a credential replaced meanwhile closes with `4001`, an
instance in conflict with `4009`.

**Timings and limits.** C10's values, and the control plane's own where
C10 is silent:

| What | Value | Source |
| --- | --- | --- |
| Silence (no frame of any kind, pings included) before the link is dropped without a close frame (the daemon sees `1006`) | 45 s | C10 |
| Wait for `hello` after the upgrade, else `4003` | 10 s | ours: C10's `hello_ack` wait, mirrored |
| Each store step of the link: the credential read before the upgrade, recording `hello` together with the read that may follow it, the check after the upgrade, each half of the re-check | 5 s | ours: under the daemon's 10 s `hello_ack` wait |
| Re-check of every open link's credential and conflict; write of statuses, last contacts and ended links | every 10 s | ours |
| Sending one message | 10 s | ours |
| Message | 2 MiB | C10 |
| `status` body kept | 64 KiB; over it `error` `bad_request`, not stored | ours (a C3 `Status` is a few KiB) |
| Close reason | 123 B | C10 |
| `status` per link | not limited: only the newest is kept | ours |
| Other messages the control plane answers (an unknown type) | a bucket of 10, refilled 1 per 5 s; over it `error` `busy` | ours |
| Any messages per link after `hello` | more than 100 in 10 s is a flood: `4003` | ours (a v1 daemon sends `status` at most once per 5 s) |
| Supersedes before `conflict` | more than 3 answered in 10 min | C10 |
| Open links plus upgrades in progress | 4096 | ours (`DefaultMaxLinks`; see "Memory and store load") |
| Close handshake (shutdown, supersede, any close) | 5 s to write the close frame, 5 s for the answer (the close wait) | the library's, fixed; the answer wait is C10's 5 s close wait |

**Messages** (`internal/link/session.go`). Every message must be one text
frame with a valid envelope (`type` a string, `id` a ULID, `reply_to`
absent, `null` or a ULID, `body` an object); otherwise `4003`, because a
message without a valid `id` cannot be answered. Unknown fields are
ignored.

| Received | Reaction |
| --- | --- |
| Anything before `hello` | `4003` |
| `hello` | Required keys present and `instance_id` the credential's, else `4003`. Recorded (the open link, its source, the hello's `version` and `commit`, cleaned by `peertext.Clip` and cut to 64 bytes on a rune boundary), then the link registers (superseding the previous one) and `hello_ack` is sent. A newer link recorded meanwhile: `4002`. Not recorded for an instance revoked, re-enrolled (its credential no longer the one the link authenticated with) or marked in conflict since the upgrade: `4001` or `4009` (the store write is conditional, then the instance is read again to pick the code). The store failing: `1001` |
| A second `hello` | `4003` |
| `status` | `time` (RFC 3339) and `status` (an object) present and the body at most 64 KiB, else `error` `bad_request`; kept in memory as the link's newest status (the C3 `Status` as sent, not validated further), with the clock offset, and written at the next tick |
| `config_result`, `error` | Answer to the outstanding `config_offer` (matched by `reply_to`): see "Delivery over the link". Anything else ignored. Never answered |
| `event_label_ack`, `api_response` | Answers: nothing is outstanding yet, so ignored (never answered) |
| Any other `type` | `error` `unsupported`, or `error` `busy` over its bucket |

`hello_ack` carries `capabilities: ["config"]`: this control plane
serves delivery, none of `events`, `labels` or `api` yet, and a daemon
uses only what the peer announced, so it uploads no events to an
endpoint that does not exist. `events_cursor` is `null` (no event store yet). The hello's `name`
is kept in memory for a conflict record. The hello's `labels` replace the
stored ones (enrolment's or an earlier hello's) in the same write that
records the link: the daemon's `shriked.yaml` owns them, so hello is
authoritative. A change rewrites the instance's desired bundle in that
transaction, under a savepoint: if the rewrite fails, the link and the
labels are still recorded, the error is logged, and the old desired
bundle stays until the next config set put or delete, which rewrites
every instance's (no mark is kept: that rewrite covers it). The rewrite
has its own budget, `store.HelloRecomputeWait` (2 s of the hub's 5 s
`storeWait` per hello), so that a slow rewrite rolls back only itself
and leaves time to commit the link. The budget is checked between the
rewrite's steps (each read, build and write), never handed to a SQL
statement: SQLite rolls back the whole transaction when a write is
interrupted, which would undo the link too. So one statement that
outlasts the 5 s still fails the hello (`1001`). New labels that put
the instance in `overlap` or `too_large` cannot be refused; each
overlapping kind and name is logged at `warn` with the instance and the
sets (decision 0020). An enrolment whose labels do the same is logged
the same way by the enrolment handler. Labels over 64 KiB as JSON (`store.MaxLabels`, the
enrolment body limit) keep the stored ones and log a `warn`; the link is
accepted.

**Close codes** the control plane sends: `1001` at shutdown and when the
store fails while recording a link (the daemon then waits its wider
window, as after a `503`); `1009` over the message limit; `4001`
credential revoked or replaced; `4002` superseded; `4003` protocol error,
no `hello` in time, or a flood; `4009` conflict. A silent link is dropped
without a close frame.

**One link per instance** (`internal/link/hub.go`). A link registers only
once its valid `hello` is recorded (C10 enrolment rule 12); it then
supersedes the open one, which is closed with `4002`. A supersede counts
toward conflict only when the old link answers the close handshake
with a close frame of any code (C10 revision 4: an echo of `4002`, a
`1000` or anything else) within the close wait, 5 s (the library's;
C10 "Limits"): its `Close` returns no error for an echo, or an error
carrying the peer's code for another code (tested with a peer answering
`1000`). A half-open
link left by a network flap does not answer, so a host that reconnects
after a flap is never taken for a clone (tested: five unanswered
supersedes give no conflict). Answered supersedes are remembered for
10 min in memory; the fourth within 10 min marks the instance `conflict`
in the store with the source addresses and `hello` names of the old and
the new link, and closes the instance's open link with `4009` (it has
had its `hello_ack`). Every later upgrade of the instance is closed with
`4009` until `shrike-cp instance clear-conflict ID` or a re-enrolment
clears it. The supersede memory starts empty at each start, and for an
instance once the control plane sees its conflict cleared (the first
upgrade that passes the check); answers that arrive between the conflict
and that moment are not counted. Expired entries are pruned at each
re-check. A link that slips past the check while a conflict is being
stored is closed by the next re-check.

**Link ids only grow.** The hub numbers links in the order their `hello`
arrives (20 digits, so the store compares them as strings), and the
store records a `hello` only over an older `link_id`. A `hello` whose
write is delayed past a newer link's never replaces it: it gets
`ErrNotFound` and its link is closed with `4002` (tested by holding one
write). `serve` clears every `link_id` at start, so numbering restarts
safely.

**Revocation and re-enrolment** (C10 enrolment rules 8 and 9). The CLI
changes only the database. Every 10 s the server reads the credential
hash and conflict of every instance with an open link in one query
(`LinkChecks`, the ids passed as one JSON array), compares in memory, and
closes with `4001` a link whose credential hash is no longer the one it
authenticated with (revoked: no hash; re-enrolled: a new one), with
`4009` an instance in conflict. So a revoke closes the link within 10 s.
A failed read or write is logged once per tick, not per link.

**Online.** `instance list` shows an instance online while the store
records an open link (`link_id`) whose last contact is at most 60 s old
(`store.OnlineWithin`). See "Memory and store load" for when the last
contact is written. A link silent for 45 s is dropped. So only a server
that stopped without closing its links, or whose writes failed, leaves
an older contact, and `serve` clears every open link at start. Every
write about a link names its `link_id`, so a superseded link that ends
late never marks its successor offline, and a superseded link's late
status is not stored.

**Shutdown.** `Server.OnShutdown` hooks now run beside
`http.Server.Shutdown`, and `ServeTLS` returns only once they have. The
hub's hook refuses new upgrades (`503`, `Retry-After` 10 s), closes every
link with `1001` (C10: the daemon waits 0 to 30 s, then backs off),
waits for every link to end and writes their state. Each close is
bounded by the library's close handshake: 5 s to write the close frame,
then 5 s for the answer, after which the connection is closed anyway.
The closes run at once, so shutdown takes at most about 10 s with peers
that never answer (tested), plus up to 5 s for a `hello` being recorded
at that moment (that link is then closed with `1001` too). The database is closed after that.

### Memory and store load

**Store load does not grow with messages.** `hello` and
`config_result` are the only writes per message (at most one per link
opened, the daemon backing off between links; one per offer, at most 64
outstanding fleet-wide, "Delivery over the link"). Each link keeps its newest `status` in memory (last wins); every
10 s the re-check writes, in one transaction, the newest status of each
link that sent one, the last contact of every open link and the end of
every link that closed since the last tick. With 4096 instances that is
one query and one transaction of at most a few thousand single-row
updates every 10 s. The cost: `instance list` sees a status, a last
contact or a link's end up to 10 s late. A failed write loses that
tick's statuses (the daemon sends one at least every 60 s) and ends (the
instance shows offline once its last contact is 60 s old).

**A tick at the cap, measured.** `BenchmarkLinkFlush`
(`internal/store/link_test.go`) writes one tick at 4096 links: the last
contact of every link and a ~4 KiB status of every link, 8192 updates
in one transaction. It takes about 40 to 55 ms (39 to 51 ms over three runs,
SQLite in WAL mode on a temporary directory, Go 1.26, amd64, 4 vCPU),
well inside the 10 s tick and the 5 s `busy_timeout` that a CLI command
or a `hello` waits on the write lock. Run
it with:

```sh
go test -run '^$' -bench LinkFlush ./internal/store
```

**Memory per link, measured.** `BenchmarkLinkIdleMemory`
(`internal/server/link_test.go`) opens idle links after `hello` and
reports heap plus stacks per link: about 40 KiB (39 to 41 KiB at 500
and 2000 links, Go 1.26, amd64; it includes a few hundred bytes of the
raw test clients). That is the goroutines (the HTTP connection's, the
watch timer's), the library's buffers and the session. Run it with:

```sh
go test -run '^$' -bench LinkIdleMemory -benchtime 2000x ./internal/server
```

**The cap.** `DefaultMaxLinks` 4096 bounds idle memory to about
160 MiB, which fits a small VM beside SQLite and leaves fleets of up to
4096 instances per control plane. It is a constant, not a key: a larger
fleet is a reason to add the key then (or PostgreSQL and more processes).

**The real worst case** is larger. A message is read whole before it is
parsed, so a link reading a 2 MiB message holds 2 MiB, plus up to 64 KiB
of status kept: 4096 links each sending a 2 MiB message at the same
moment hold about 8.4 GiB. Only authenticated instances can do that
(each needs its own credential, and the flood limit closes a link that
keeps it up), and lowering the read limit below 2 MiB would break C10's
message limit, so it is stated here rather than enforced. A global
in-flight byte budget is the fix if a deployment needs it.

### For daemon implementers

What the control plane side does that a daemon (team 1) sees:

- **It never pings.** It answers the daemon's pings with pongs, and every
  frame it receives counts as contact; the daemon's 15 s pings keep the
  link inside the 45 s silence limit on both sides.
- **It may answer `status` with `error`**: `bad_request` when the body
  does not match `StatusBody` or is over 64 KiB. C10: log it, keep the
  link. Other messages may get `error` `busy` (over the bucket) or
  `unsupported`.
- **`4002` on a fresh link** can follow `hello` without a `hello_ack`
  when a newer link of the same instance was recorded first; `4001` or
  `4009` when the instance was revoked, re-enrolled or marked in conflict
  meanwhile.
- **`503` `control-plane-unavailable`** on the upgrade also answers a
  credential that could not be checked (the database failed), with
  `Retry-After` 10 s; it never means the credential is invalid.
- **`429` `slow-down`** on the upgrade answers only an invalid
  credential, after 10 rejected from one source address; honour
  `Retry-After`. A valid credential never gets it.
- **HTTP/1.1 only**: the control plane offers no `h2`.
- **Delivery** ("Delivery over the link", "For daemon implementers:
  delivery"): `hello_ack` announces `config` only; a daemon that does
  not announce `config` gets no offer.
- **The source address** the control plane records and shows (`SOURCE`,
  conflict records, rate limits) is the TCP peer. Behind a
  TLS-terminating load balancer that is the balancer's address for every
  instance: they share one failure bucket, and a conflict shows the same
  address twice (the `hello` names tell the hosts apart).

## Config sets and bundles

C10 "Configuration delivery": the control plane merges config sets into
one bundle per instance; the daemon never merges. This section is what
decides **what** each instance gets; "Delivery over the link" says how
it gets there. The model, and why overlaps are refused:
[decision 0020](decisions/0020-config-set-model.md).

**A config set** is one object: a name (C3 `Name`, checked by the store
too), a selector (`all`, or label equalities) and a list of C3 resources
(`internal/delivery`, table `config_sets`). The fleet API will replace it
in full; there is no separate assignment. Its **version** (C10
`ConfigSetVersion`) starts at 1 and counts up by 1 on every put that
changes the resources; a selector change keeps it, and a put with
identical resources and selector changes nothing. Its **etag**, the
first 128 bits of SHA-256 over the version and the selector, changes
with either: the fleet API will use it for `If-Match`. A deleted set
keeps its row (`deleted_at`), so a set created again under the same name
continues from the old version and a `(name, version)` never names two
contents.

**History.** Every put that changes something appends a row to
`config_set_versions` (name, version, selector, resources, time, actor),
and a delete appends one with selector and resources NULL. The actor is
`SUDO_USER`, else the OS user name, else the uid. Nothing reads it yet: a
history or rollback command comes when it is needed, and the rows will
be there.

**The files** of `configset put NAME -f FILE|DIR` are exactly the
daemon's `resources_dir` format (dev-docs/contracts/daemon-config.md):
`-f` names one file, or a directory whose `*.yaml` and `*.yml` files
(directly in it, regular files) are read in name order. Each file is a
YAML stream (JSON is YAML) whose documents are each one C3 resource as
an operator would `PUT` it to the local admin API; a document that is a
list is refused. Empty documents are skipped, so an empty file
(`/dev/null`) is an empty set (which, delivered, removes the set's
resources; see "Unassigned" below). Together the files are at most
8 MiB.

**The check**, before anything is stored:

- each resource against the C3 schema of its `kind`, from
  `internal/delivery/c3-resource-schemas.gen.json` (below);
- **unknown keys are refused at any depth**, as the daemon refuses them
  (C3: request bodies must not contain unknown keys): every schema with
  `properties` and no `additionalProperties` is closed when loaded,
  except inside `not`, `if`, `then` and `else`, which are conditions on
  part of an object and would match differently if closed.
  EngineConfig `spec` has no `properties` and stays open: engine
  schemas, and references between resources (a Site's policy, an
  Exception's configs), are the daemon's to check at delivery (C10
  rule 3);
- a kind and name appear once among all the files;
- `origin` and `control_plane` are dropped (read-only keys a `GET` returns, which C3 lets a client send back unchanged; C10 bundles carry neither, so a set pasted from `GET` output has the same digest).

Every problem is reported, at most 20 and `and N more`, each as
`file:line: Kind "name": /json/pointer: message` with the line of the
offending key (from `yaml.Node`). Non-string keys (`1: x`), duplicate
keys, merge keys (`<<`) and other YAML tags (`!!binary`) are refused
with the line; aliases are expanded, at most 2^20 values per resource.

**Numbers and booleans read as the daemon reads them.** The daemon
reads resources with serde-saphyr (YAML 1.2 Core, `strict_booleans`;
`crates/shriked/src/yaml.rs`); the control plane parses with
`go.yaml.in/yaml/v3`, which keeps some YAML 1.1 readings. So a scalar
the two could read differently is refused, with the line, and never
converted:

- an integer must be a JSON number (`30`, `-1`,
  `123456789012345678901234567890`); `0777` (511 in YAML 1.1, 777 in
  1.2), `0x1F`, `0o17`, `1_000` and `+1` are refused: "write it in
  decimal";
- a float spelling (`403.0`, `4.03e2`, `.inf`) is refused outside an
  EngineConfig `spec`: every other C3 number is an integer and the
  daemon's integer fields take no float. Inside `spec` a float whose
  text is a JSON number (`0.9`, `1e3`) passes through with exactly that
  text, so the engine decides what fits; `.inf`, `.nan`, `.5` and `1.`
  are refused;
- a boolean is `true` or `false`; `True` and `TRUE` are refused (the
  daemon's documented spellings are only these two, though serde-saphyr
  would also take them). `yes`, `on` and the like are strings in both
  readers.

Strings, null and YAML timestamps (kept as their text) are as written.
Duplicate keys are refused by both. The control plane is stricter than
the daemon on merge keys and unknown tags, which serde-saphyr accepts by
default.

**The embedded schemas.** `go:embed` cannot reach outside the module, so
`internal/c3schema/c3gen` extracts the four resource schemas and every
schema they reference from `dev-docs/contracts/admin-api/openapi.yaml`
into `c3-resource-schemas.gen.json` (`go generate ./internal/delivery`;
`scripts/generate-clients` runs it too). Go only, no Rust needed. A test
and `scripts/check go` fail when the file is stale; `.gitattributes`
marks it generated.

**Version skew.** The control plane validates against the C3 it was
built with. A new resource field is accepted by `configset put` only
once the control plane knows it, and delivered daemons that do not know
it yet reject the bundle (`rejected`, C10 rule 4). Upgrade the control
plane first, and use a new field only once every instance a set selects
runs a daemon that knows it.

**Artifacts** (`sha256:`) are files in `artifacts/` beside the database
(`/var/lib/shrike-cp/artifacts/` by default; directory 0700, files 0600,
named by the hex digest), with a row each in `artifacts` (size, time, and
the file's base name at the first put, shown by `artifact list` and
`configset show`; a later put of the same bytes keeps the first name).
An existing directory that group or others may use is refused with the
`chmod 0700` to run. `artifact put` streams the file to
`.upload-<random>.tmp` in that directory while hashing it, `fsync`s it,
then renames it into place and `fsync`s the directory inside the
transaction that inserts the row, so it is ordered with a concurrent
delete. Temporary files over an hour old (a put that died) are removed
by the next put. `artifact delete` renames the file to
`.tombstone-<ns>-<hex>` inside the transaction that deletes the row,
unlinks it after the commit, and renames it back if the transaction
fails; a tombstone over a minute old (a process that died in between)
is put back at the next `artifact put` or `delete` when its file is missing, else
removed (an artifact file without a row is only disk space; a row
without its file would break delivery). `delivery.Artifacts` checks
every ref against `sha256:<64 hex>` before it builds a path, whatever
the caller checked. A set may reference only artifacts the control
plane holds (`builtin:` ones are packaged with the daemon and never
stored); `config_set_artifacts` records who references what, and
deleting a referenced artifact is refused (by the command and by a
foreign key).

**Which artifacts a set references.** Every string anywhere inside an
EngineConfig's `spec` that is a whole `sha256:<64 hex>` reference. C3
defines a reference as "an engine built for it opened the artifact"
(rule 8), which only the daemon knows, so the control plane takes the
conservative superset: a false match only makes it require and deliver
one artifact more.

**The selector** is `key=value` pairs that must all match the instance's
labels exactly (`--selector env=prod,tier=web`); `--all` selects every
instance; the empty selector selects none. White space around pairs and
keys is dropped (`env=prod, tier=web`); a value that begins or ends with
white space is refused. Keys follow the daemon's label key rule
(snake_case, at most 63), values at most 256 bytes without `,` or
control characters, as `instance.labels` (C4). **Creating a set needs
`--selector` or `--all`** (`--selector ''` creates it selecting nothing);
without either, a usage error (exit 2). On a put to an existing set,
neither keeps its selector (a CLI convenience: re-putting resources
should never unassign the fleet). A non-empty selector that matches no
instance prints a warning on stderr with the eight most common labels in
use and their counts, since a typo is the likely cause.

**Labels** come from enrolment and are replaced by every `hello` (see
"The link"). Selectors match the labels as stored, byte for byte; only
the display is cleaned. **Config sets are not a confidentiality
boundary between enrolled instances:** an instance asserts its own
labels, so any enrolled credential can claim any labels and receive the
sets they select. Do not put secrets meant for one group into sets that
other instances must not see (decision 0020).

**The bundle** of an instance (`delivery.Build`) merges every live set
whose selector selects it:

- **No set selects it:** state `none`. Nothing is offered and the
  instance keeps what it has (C10 "Unassigned"). So `configset delete`
  is refused when an instance it selects would be selected by no set:
  the error lists them and says to empty the set instead (`configset put
  NAME -f /dev/null`, which delivers the removal) or to add
  `--keep-delivered` to delete it and leave the resources in place.
- **Two sets define the same kind and name** (even with identical
  content): state `overlap` (not `conflict`, which is an instance's
  clone conflict). No new bundle; the instance keeps its current
  delivery. The overlaps (kind, name, the sets) are stored and shown by
  `instance list` and `configset show`.
- **Over 4 MiB** (the C10 bundle limit): state `too_large`, same
  treatment, with its size shown.
- Otherwise state `ready`, with the bundle's bytes and digest.

**A change that would cause `overlap` or `too_large` is refused.** A
config set put or delete that would move any instance from `ready` or
`none` to `overlap` or `too_large` is rolled back inside its
transaction, exits 1 and lists each instance with the kinds and names
and the sets (or the size), ending in "nothing changed". Only an
instance's own new labels (enrolment or `hello`) can put it there; those
cannot be refused, so the enrolment handler and the link log them at
`warn` (see "The link").

**Bytes and digest.** The same input always gives the same bytes, so the
same digest: the C10 `Bundle` object with keys in the order `format`
(`shrike-bundle`), `format_version` (1), `resources`, `artifacts`;
resources sorted by kind, then name (byte order; unique once overlaps
are excluded), each `{"config_set": ..., "resource": ...}` with the
resource as canonical JSON (object keys sorted by bytes, numbers as
written, see above, no HTML escaping); artifacts sorted by ref, each
`{"ref", "size_bytes"}`, `builtin:` not listed; compact, no trailing
newline. The digest is `sha256:` and the SHA-256 of exactly these bytes.
A test pins one digest, because a change in the encoding changes every
instance's digest and so re-offers to the whole fleet. Tests validate
built bundles against the C10 `Bundle` schema. **Whether to offer is
decided by comparing digests only, never versions**: a selector change
keeps every version but can change a bundle, and a digest names the
exact bytes.

**Stored, not computed on demand.** `instance_bundles` holds each
instance's desired state, digest, size, the `{name, version}` of the
sets selecting it and its overlaps; `bundles` holds each distinct
bundle once by digest (instances with the same labels share one row),
with its artifact refs. Every change that can alter a desired bundle
rewrites it in the same transaction: a config set put or delete
(every instance), an enrolment or a hello with other labels (that
instance). Bundles no instance desires, has an offer of, or reported
delivered are deleted at once (see "Delivery over the link"). Reasons:
delivery needs, at `hello` and in the 10 s re-check, the desired digest
of every linked instance in one query, and the bytes and artifact refs
of a digest scoped to that instance, which a stored row gives without
rebuilding; writes that change bundles are rare (an operator's command,
a hello with new labels), while reads come with every link.

A rewrite reads the sets' selectors first and decodes the resources of
only the sets that select one of the instances concerned, so a hello
decodes the sets that select that instance, not every set. Instances
selected by the same sets share one build (the cache key is the set
names joined with `\x00`).

**Cost, measured** (SQLite in WAL mode, Go 1.26, amd64, 4 vCPU, three
runs of 20 iterations each):

- `BenchmarkRecomputeAll`: a put at 4096 instances in 8 label groups, 9
  sets, rewrites every desired bundle in 107 to 110 ms. The instances
  table has no cap, so this grows linearly with the fleet; it holds the
  database's write lock as long, and a `hello` waits on it within the
  5 s `busy_timeout`.
- `BenchmarkLinkOpenedLabelChange`: a hello with new labels, with 16
  sets of about 1 MiB each selecting different groups, takes 31 to
  34 ms: it builds the one 1 MiB set that selects the instance.

```sh
go test -run '^$' -bench 'RecomputeAll|LinkOpenedLabelChange' -benchtime 20x ./internal/store
```

**Limits.**

| Limit | Value | Source |
| --- | --- | --- |
| Bundle | 4 MiB | C10 |
| One set's resources, as canonical JSON | 4 MiB: a larger set could never be delivered, so the put is refused | ours |
| `configset put` files, together | 8 MiB (YAML is wordier than JSON) | ours |
| Errors listed | 20, then `and N more` | ours |
| Values per resource after aliases | 2^20 | ours |
| Artifact | 1 byte to 256 MiB | C10 (`size_bytes` minimum 1; the C3 upload limit) |
| Labels per instance, as JSON | 64 KiB | ours (the enrolment body limit) |

**Command line** (no fleet API yet; it waits on control plane roles,
spec 16.2, as tokens do):

```sh
shrike-cp configset put NAME -f FILE|DIR|- [--selector key=value,...|--all] [--output json]
shrike-cp configset list [--output json]
shrike-cp configset show NAME [--output json]
shrike-cp configset delete NAME [--keep-delivered]
shrike-cp artifact put FILE|- [--name NAME] [--output json]
shrike-cp artifact list [--output json]
shrike-cp artifact delete REF
```

**Every command that opens the database runs as its owner.** All
`token`, `instance`, `configset` and `artifact` commands, reads included,
refuse to run when the effective uid is not the owner of
`database_file` (or, before it exists, of its directory): files they
create (SQLite's `-wal` and `-shm`, which opening a WAL database creates
even for a read, and artifacts) would belong to that user, root
included, and the service could no longer use them. The error says to
run as the service user, for example `sudo -u shrike-cp shrike-cp
configset list`. Chosen over opening read-only without migrations: a
read-only open of a WAL database still needs a writable `-shm`, and one
rule for every command is simpler to explain.

**Input the service user cannot read** is piped in: `configset put NAME
-f -` reads one resources file from stdin (named `stdin` in errors);
`artifact put -` reads the artifact from stdin and needs `--name` (the
file name recorded, otherwise FILE's base name; no `/`). A "permission
denied" opening `-f` or the artifact FILE says so and gives the piped
command, for example `sudo -u shrike-cp shrike-cp configset put web -f
- < web.yaml`.

`configset put` prints the version, whether it changed, how many
instances the set selects, and a note for each selected instance in
`overlap` or `too large` (from their labels); warnings (no instance
selected, an empty directory) go to stderr. `configset show` lists the
resources (kind, name), artifacts (ref, name, size) and the selected
instances with their desired state. `artifact put` prints only the
`sha256:` ref on stdout, so that `ref=$(sudo -u shrike-cp shrike-cp
artifact put - --name FILE < FILE)` works; `already held` goes to stderr. `--output json` shapes:
`configset put` and `show` print `{name, version, etag, selector: {all,
labels}, resource_count, artifacts: [{ref, name, size_bytes}],
instance_count, created_at, updated_at, resources, instances: [{id,
name, desired}]}` (`put` adds `changed`; `list` prints the same without
`resources` and `instances`); `artifact put` prints `{ref, name,
size_bytes, created}`; `artifact list` `[{ref, name, size_bytes,
created_at, config_sets}]`. Like `token` and `instance`, the shapes are
the CLI's own until the fleet API lands in C3.

### Choices

Where C10 is silent, the conservative option (decision 0020 records the
first five):

1. **Overlaps refuse, they do not resolve.** C10 says the control plane
   "resolves their conflicts" without a rule. Any order of precedence
   (by name, by a priority) would silently pick a winner; refusing to
   build a new bundle keeps the instance on a configuration that was
   valid, and the operator sees why. Identical definitions overlap too,
   because the resource's `config_set` (named by a local `409`) would be
   ambiguous. A change by the operator that would cause one is refused.
2. **Too large: the same treatment.** C10 gives the 4 MiB limit, not
   what happens over it.
3. **Equality selectors, empty selects nothing, `--all` explicit.** The
   smallest rule that targets by environment or role. An empty selector
   that selected everything would make a typo or a forgotten flag deliver
   a set to the whole fleet. Set-based operators (`in`, `!=`) can be
   added later without changing what an existing selector means.
4. **One object with a selector, not a separate assignment.** What a
   declarative API and an OpenTofu resource need; a put without a
   selector keeps it only as a CLI convenience for existing sets.
5. **Versions count resources and are monotonic per name, across
   delete.** C10's `ConfigSetVersion` would otherwise name two contents
   after a delete and re-create; selector changes are tracked by the
   etag.
6. **Deleting the last set of an instance is refused** without
   `--keep-delivered`: C10 leaves an unassigned instance's resources in
   place, which a delete would otherwise do without a word.
7. **Artifact references are any `sha256:` string in an EngineConfig
   spec** (above). C10 says "every `sha256:` artifact the resources
   reference" without saying how the control plane finds them.
8. **Empty artifacts are refused**: C10 `Bundle` requires `size_bytes`
   of at least 1.
9. **Hello labels over 64 KiB keep the stored ones** rather than closing
   the link: the schema bounds neither the count nor the total, and a
   protocol close would cut the instance off for a label problem. The
   daemon limits values to 256 bytes (C4) but not their number.
10. **Desired bundles are computed for revoked instances too.** They
    cannot link, and re-enrolment restores them with their labels; the
    cost is one row each.
11. **The artifact directory is not a key**: it sits beside
    `database_file`, which is already one, so moving the database moves
    both and backups take one directory.

## Delivery over the link

C10 "Configuration delivery" rules 1 to 7 are the rules; this is how
the control plane side keeps them and what it chose where C10 is silent.
Code: `internal/link/delivery.go` (the tick's offers, results),
`internal/store/sync.go` (the sync verdict), `internal/server/bulk.go`
(fetches), `internal/store/delivery.go` and migration 0004 (table
`instance_delivery`, `delivery_control`, `instances.link_capabilities`).

**Sequence.**

```text
daemon  -> CP  hello {capabilities: [config, ...], revision: 3, delivery: {digest: D, config_sets}|null}
CP      -> daemon  hello_ack {capabilities: [config]}
CP         next tick (<= 10 s): read pause + every linked instance's desired and delivery state;
           verdict pending, X != D, under the cap -> record offer (X) with the tick's others, one transaction
CP      -> daemon  config_offer {id: A, digest: X, size_bytes, config_sets}
daemon  -> CP  GET /v1/link/bundles/X; GET /v1/link/artifacts/<ref> (Range: bytes=N- to resume)
daemon  -> CP  config_result {reply_to: A, outcome, revision, errors?, errors_omitted?, replaced?}
CP         store the result if A is still the outstanding offer over this link; activated/unchanged: X is delivered
operator   shrike-cp configset put ...    (another process: only the database changes)
CP         next tick: desired is Y -> config_offer {id: B, digest: Y}   (supersedes A)
daemon  -> CP  config_result {reply_to: A, outcome: superseded}   (ignored: A is no longer outstanding)
```

**The store is the authority.** Everything delivery knows per instance
is in `instance_delivery`: the delivered bundle (from `hello`, then each
`activated` or `unchanged` result), the known revision, the outstanding
offer (envelope id, link id, digest, config sets, time, deadline), the
last result, the rejection (digest, revision), the failure backoff
(digest, count, retry time) and a pending redeliver. A session keeps
only its outstanding offer's id in memory, to drop an answer to nothing
without a store read. So a restart, a CLI command and the serving
process all see one state, and no lock is held across a store or
network write: the tick reserves an offer in the store, then sets the
session's id, then sends outside any lock.

**Revision.** The known revision is written by `hello`, by each result
(when it carries one) and by the newest `status` of each link, in the
10 s `LinkFlush`. A result clears the pending status's revision, and
`LinkFlush` writes a status's revision only when no result was recorded
after the status (`result_at` not newer than its time), so an older
status never overwrites the newer revision a result brought.

**The tick.** Offers are made only by the re-check tick (10 s, the same
tick that re-reads credentials), never by `hello` directly: one place
decides, and an offer right after `hello_ack` waits at most one tick.
Each tick, for the linked instances whose daemon announced `config`:

1. reads the pause and, in one query, every instance's desired bundle
   and delivery state (`DeliveryPaused`, `DeliveryStates`);
2. ends each offer past its deadline as `failed` ("Offer timeout");
3. computes each instance's verdict (`store.SyncOf`, "Sync verdict");
   an instance is offered when the verdict is `pending` and no offer of
   the desired digest is outstanding (or a redeliver asks for one);
4. keeps new offers within the fleet-wide cap of 64 outstanding offers
   (a superseding offer takes no new place); the rest wait for later
   ticks, in instance id order;
5. records all of the tick's offers in one transaction
   (`RecordOffers`), each only if its link is still the instance's open
   link, its bundle is still stored and the outstanding offer is still
   the one read (a result that came in since makes the next tick decide
   again), then drops unused bundles once;
6. makes each recorded offer the session's outstanding one,
   unconditionally (the store's compare-and-set proved the state; only
   the tick makes offers), and sends them concurrently (a slow peer's
   write holds up only its own), in goroutines Shutdown waits for. A
   result or timeout clears the session's id only if it is still its
   own offer's, so an answer to offer A that races a superseding offer B
   never leaves B recorded but unsent;
7. logs one `info` line when it offered, timed out or held back
   anything: `delivery tick offered=N superseding=N timed_out=N
   waiting_for_cap=N outstanding_before=N paused=false`.

**The cap: 64 outstanding offers fleet-wide** (`maxOutstanding`, a
constant). It bounds what one change costs at once: egress (64 bundles
of at most 4 MiB and their artifacts in flight), store load (64 results,
scope reads and credential reads at a time over SQLite's one
connection) and blast radius (a bad bundle reaches at most 64 instances
before their results show it). The price: places free at the tick after
a result, so a change for 4096 instances takes at least 64 ticks, about
11 minutes, even when every daemon answers at once. Raising it is a
constant change with these three costs to weigh; it is not a key.

### Sync verdict

One word per instance, computed in one place (`store.SyncOf`) for the
tick's decision, `instance list` (`SYNC`, `delivery.sync`, the footer,
`--sync`) and `instance show` (first line, with the reason and the next
action). Checked in this order:

| Verdict | Meaning | Next action |
| --- | --- | --- |
| `none` | No config set selects it | It keeps what it has |
| `not_possible_overlap` | Its sets define the same kind and name | Fix the sets (the note says which) |
| `not_possible_too_large` | Its bundle would exceed 4 MiB | Move content into artifacts, or select fewer sets |
| `in_sync` | It reported the desired digest; no offer outstanding; no redeliver pending | Nothing (even while offline) |
| `offline` | Not linked | Offered when it links |
| `unsupported` | Linked, but its daemon did not announce `config` | Upgrade shriked |
| `pending` | An offer of the desired digest is outstanding, or one goes out at the next tick (or a later one, over the cap) | Wait; an outstanding offer fails at its deadline |
| `held_rejected` | It rejected the desired digest at its current revision (rule 6) | A revision change, a config set fix, or `instance redeliver` |
| `held_failed` | The desired digest failed; the backoff runs | Wait for `retry_at`, or `instance redeliver` |
| `paused` | An offer is due, but delivery is paused | `delivery resume` |

A pending redeliver overrides `in_sync`, an outstanding offer of the
same digest and both holds, but not the pause. `instance list` and
`show` compute the verdict with "linked" meaning online (see "The
link") and the capabilities of the latest `hello`; the tick with its
open links.

**Results.** A `config_result` whose `reply_to` is not the session's
outstanding offer is ignored (logged at debug), usually the `superseded`
answer of a replaced offer. One that is goes to the store, which records
it only if that offer id over that link is still the instance's
outstanding offer (`RecordResult ... WHERE instance_id AND offer_id AND
offer_link_id`); otherwise nothing changes, so a late result from a
superseded link or a timed-out offer can never overwrite newer state.
A recorded result is the instance's last result (outcome, the digest
offered, `revision`, `errors`, `errors_omitted`, `replaced`, time) and
ends the offer:

| Outcome | Effect |
| --- | --- |
| `activated`, `unchanged` | The digest becomes the delivered bundle (with the offer's config sets); a rejection or failure of it is forgotten |
| `rejected` | Not offered again until the revision differs from the result's, or `shrike-cp instance redeliver` |
| `failed` | Offered again after the backoff; the count of failures in a row of that digest, and when to retry, are stored, so a restart keeps the backoff |
| `superseded` (answering the outstanding offer) | The offer ends; the next tick decides again |
| unknown | Read as `failed` (rule 4) |

The result's `revision` replaces the known revision for every outcome
(C10 says it is the revision active afterwards). `errors` are kept up to
100 (more are added to `errors_omitted`), `replaced` up to 100, each
string cleaned and cut to 512 bytes by `peertext.Clip` (C10's peer-text
limit); unknown fields of an error are dropped.

**Backoff** after `failed` (rule 6, "Limits": 1 min after the first,
doubling, at most 1 h), each wait varied by up to 20 % either way: a
fleet-wide failure (a broken artifact, a full disk everywhere) would
otherwise come back as one wave of offers and fetches at every step,
since all its results land within one tick.

**Offer timeout.** An offer without a result by its deadline, 15 min
plus 1 s per MiB of the bundle and every artifact it lists (the sizes
the store holds; a daemon that holds some artifacts is faster), ends as
`failed` with the one error `no config_result within <wait>`, and so
backs off like any failure. The daemon is not told: C10 has no
withdraw, and its late answer no longer matches the outstanding offer.
Without it, a daemon that lost an offer (a bug, a stuck fetch) would
leave the instance `pending` for as long as the link lives.

**Withdraw: not done.** When the desired state becomes `none`,
`overlap` or `too_large`, or the outstanding digest is no longer desired
and nothing newer can be offered (held, paused), the outstanding offer
is left to finish rather than abandoned by closing the link with 1000.
The conservative choice: closing a link drops status and every other
link function for the reconnect, and a set delete selecting a fleet
would close up to 64 links at once; the bundle in flight was desired a
moment ago, passed the control plane's checks and is validated by the
daemon; its bundle stays stored and fetchable until the offer ends, so
the fetch does not fail halfway; the verdict shows the outcome, and the
next desired change offers over it. A withdraw message would be a C10
change.

**Operator action** (rule 6): `shrike-cp instance redeliver
ID|--all|--selector k=v` stores `redeliver_at` and forgets the rejection
and the failure backoff; the next tick offers the desired bundle once
more, superseding an outstanding offer, even one the instance already
holds (it answers `unchanged`). The recorded offer clears
`redeliver_at`. It waits while the instance is offline or delivery is
paused.

### Brake, canary and rollback

**Pause** (`shrike-cp delivery pause`, `resume`): a stored flag
(`delivery_control.paused_at`) the tick reads, so a pause takes effect
within one tick (10 s); while it is set the tick
makes no new offers and supersedes none, while outstanding offers
finish (their results are recorded, timeouts still apply). Due
instances show `paused`; `instance list`'s footer and `instance show`
say since when.

**Canary by labels**, until staged rollout exists (left out, below).
Two sets with disjoint selectors carry the same resources: `web`
selects `env=prod,ring=main`, `web-canary` selects
`env=prod,ring=canary`, and a few hosts carry `ring=canary` in their
labels (`ring=main` on the rest). A change goes to the canary set first,
then to the main one:

```sh
shrike-cp configset put web-canary -f web/
shrike-cp instance list --selector ring=canary      # wait for in_sync; check the hosts
shrike-cp configset put web -f web/                  # widen to the rest
```

Disjoint selectors matter: two sets defining the same kind and name for
one instance are an overlap and that instance gets nothing new.
`delivery pause` stops a widening that goes wrong (outstanding offers
still finish); `instance list --sync held_rejected` shows who refused it.

**Rollback**: keep config set files in git and put the previous version
again (`configset put NAME -f` the old files); the result is a new
desired digest equal to the old bundle, offered like any change (C10
Origins rule 4: the control plane rolls back by offering an earlier
bundle). Instances that never activated the bad version are `in_sync`
again at once.

**Fetches** (`GET /v1/link/bundles/<digest>`, `GET
/v1/link/artifacts/<ref>`, HTTP/1.1 like every request). Refusals in the
order of `GET /v1/link`: not `GET` `405`, `Origin` `403`, credential
`503` / `429` / `401` (the same `authorizeInstance` and failure buckets).
Then the scope (rule 2, openapi `getBundle`): an instance gets the
bundle of its outstanding offer and the artifacts it lists, nothing
else. The delivered digest keeps a bundle stored (and its artifacts
from deletion) but never grants a fetch, so a digest a daemon claims in
`hello` cannot read another instance's bundle. Any other digest, a
malformed one, an artifact the offer does not list, or an artifact file
deleted since the scope read is `404` `not-found` (never `403`). A
bundle is its exact stored bytes (`application/json`,
`Content-Length`), written with a 60 s write deadline (C10 "Limits").
The scope is checked first with a query that reads no body; only then
does a fetch take one of 16 places for reading the body (each holds it,
at most 4 MiB, so 64 MiB), so out-of-scope requests never wait. An artifact streams from its
file in 1 MiB writes, each with a 60 s write deadline (C10 "HTTPS bulk
request without progress"), never read whole into memory: `200` whole,
`206` with `Content-Range: bytes N-last/size` for `Range: bytes=N-`,
`416` `range-not-satisfiable` (with `Content-Range: bytes */size`) when
N is at or past the end. Other `Range` forms are ignored (the whole
artifact, as RFC 9110 allows); C10 allows only `bytes=N-`. A store
failure is `503` with `Retry-After` 10 s; an artifact file of the wrong
size (or unreadable) is `500` `internal-error` and an error log naming
the fix (`artifact put` the file again).

**C10 gap** (C10 issue `#239`): the openapi for `getBundle` and
`getArtifact` lists `200`/`206`/`416`, `401` and `404` only. The control
plane also answers `405`, `403` (`Origin`), `429`, `503` and `500` as
above, the same refusals as `GET /v1/link`; the contract should list
them.

**Storage and cleanup.** The offer is written before it is sent, so its
bundle stays stored while the daemon fetches it. Bundles are deleted
once no instance desires them, has an outstanding offer of them or
reported them delivered, by one scan per batch: in `RecordOffers`, in
each config set change, in each tick's `LinkFlush`, at start; never per
result or `hello`, so an unused bundle waits at most one tick. The
offer is forgotten by its result, its deadline, a newer offer, the end
of its link (the 10 s flush), a conflict, a new `hello` or `serve`
starting. An artifact that a kept offered or delivered bundle lists
cannot be deleted (`artifact delete` names the instances). Revoking an
instance forgets its offer and delivered bundle, so a dead instance
never pins artifacts; a re-enrolled one reports its delivery again in
`hello`. `hello`'s capabilities are stored with the link
(`instances.link_capabilities`, at most 100 kept, each clipped) for the
verdict and `instance show`; its version already is.

**Cost, measured** (4096 linked instances, 8 bundles, SQLite in WAL
mode, Go 1.26, amd64, 4 vCPU): the read of a tick,
`BenchmarkDeliveryStates`, takes about 36 ms; one tick's 64 offers in
one transaction with its bundle cleanup, `BenchmarkRecordOffers64`,
about 2.7 ms; a whole tick at the cap with everything the store sees
concurrently, `BenchmarkDeliveryTickConcurrent` (the read, the 64
offers, then 64 instances each reading its credential, fetching its
bundle and recording its result, all at once), about 57 ms. So a
fleet-wide change holds SQLite's one connection for under 0.1 s per
10 s tick, far inside the 5 s store deadlines. `TestDeliveryFleet`
(500 links, one `configset put --all`) checks it end to end: every
instance activated in under half a second at 50 ms ticks, never more
than 64 offers in flight, no `503` on a fetch or an upgrade, no store
error logged. (The earlier figure, 4096 separate offer transactions at
1.3 ms each, is gone with the batch.)

```sh
go test -run '^$' -bench 'DeliveryStates|RecordOffers64|DeliveryTickConcurrent' ./internal/store
```

**Logs.** `info`: the tick summary (above). `warn`: not delivered
(`rejected`, `failed` or a timeout, with the first error and the count),
a malformed `config_result`, a malformed `delivery` or `revision` in
`hello`. `debug`: each offer and each delivered result per instance, an
answer to no outstanding offer.

### For daemon implementers: delivery

What a daemon (team 1) can count on and should do:

- **An offer can come before the first `status`**: the first tick after
  `hello_ack` (within 10 s) may offer; do not wait for anything else.
- **Answer every offer with `config_result`**, also when it fails
  locally (`failed` with one error), not with an `error` message; an
  `error` answering an offer is read as `failed`, but loses the
  revision. A malformed `config_result` is read as `failed` and keeps
  the known revision.
- **`429` and `503` on a fetch are transient**: retry within the offer,
  honouring `Retry-After` (and C10's backoff); only persistent errors
  (`404`, `401`, repeated `500`, a digest mismatch) end the offer as
  `failed`. The offer's deadline (15 min plus 1 s per MiB) leaves room
  for that.
- **`416` with `Content-Range: bytes */size`** where size equals the
  bytes already held means the artifact is complete: verify its digest
  and go on, do not fail.
- **Scope is the outstanding offer only.** Once a newer offer replaces
  one, or it times out, the old one's bundle and artifacts answer `404`;
  the newer offer is already on its way. The bundle a daemon reports in
  `hello` is never fetchable.
- **A malformed `delivery` or `revision` in `hello`** is logged and read
  as null (the desired bundle is offered over it); the link stays up.
  Only identity fields (`instance_id`, `name`, ...) close it with
  `4003`.
- **A `superseded` answer of a replaced offer is ignored**; answer each
  offer once.

### Choices (delivery)

Where C10 is silent, the conservative option:

1. **Offers time out** ("Offer timeout") and are **not withdrawn**
   ("Withdraw: not done").
2. **A malformed `config_result`** answering the outstanding offer, or
   an `error` message answering it, ends the offer as `failed` (with
   the reason as its one error), so it is retried with backoff rather
   than left outstanding. An answer type is still never answered.
3. **One rejection remembered per instance**: the last rejected digest.
   An operator who alternates between two rejected bundles at one
   revision gets each offered again once; cheap and bounded by operator
   actions.
4. **`failed` and `rejected` replace each other** for the same digest;
   success forgets both.
5. **The backoff has ±20 % jitter** ("Backoff").
6. **A daemon's own report wins.** `hello`'s `delivery` replaces what
   the control plane recorded, even an unknown digest (another control
   plane's, or a deleted bundle's): it is then simply different from
   the desired one and is offered over. It never grants a fetch.
7. **A result whose store write fails** is logged at error and the
   offer stays outstanding until its deadline; the session does not
   keep a copy that could disagree with the store.
8. **No `ETag`** on fetches: C10 lists none, and the digest in the path
   already names the content.
9. **Offers only from the tick**, not at `hello`: one decision point and
   the cap kept in one place, for at most 10 s of delay after a link
   comes up.

**Left out:** staged rollout (every instance gets its desired bundle
now, within the cap; C10 issue (staged rollout) `#238`); labels
and pause are the manual brake and canary meanwhile ("Brake, canary and
rollback"). A fleet API for all of this (the CLI only, as for tokens
and config sets).

## Running it locally

```sh
cd controlplane
mkdir -p /tmp/cp && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout /tmp/cp/key.pem -out /tmp/cp/cert.pem -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost
cat > /tmp/cp/cp.yaml <<'EOF'
listen: 127.0.0.1:8443
tls: {cert_file: /tmp/cp/cert.pem, key_file: /tmp/cp/key.pem}
database_file: /tmp/cp/cp.db
EOF
go run ./cmd/shrike-cp token create --config /tmp/cp/cp.yaml
go run ./cmd/shrike-cp serve --config /tmp/cp/cp.yaml
curl --cacert /tmp/cp/cert.pem -H "Authorization: Bearer shrk_enrol_..." -H 'Content-Type: application/json' \
  -d '{"secret":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","name":"web-01","labels":{},"version":"dev","commit":"dev"}' \
  https://localhost:8443/v1/enrol
```

Tests: `scripts/check go` (gofmt, vet, tests, licences, govulncheck). The
server tests validate every enrolment answer against the C10 openapi (its
`$ref`s into C3 resolved), including the problem `type` and `title` of each
documented response.

## Left out on purpose

- **`docs/` page on installing the control plane.** The only run
  instructions are above and use `go run`; the user page comes with the
  package (#191).
- **Fleet API, roles, single sign-on.** Who may administer a control plane
  is open (spec 16.2, C10 open point 1). Until the product owner decides,
  `token` and `instance` commands work on the local database, so only
  someone with a shell on the control plane host administers it. Agents use
  `--output json`; its shapes are the CLI's own for now and change to the
  fleet API's when it lands in C3.

- **Staged rollout** (spec 15.5: "can be staged"; optional; C10 issue
  (staged rollout) `#238`). Every instance's desired bundle is
  the merge of its sets now, offered within the cap of 64 outstanding;
  labels, `delivery pause` and rollback by re-put are the manual brake
  ("Brake, canary and rollback"). Stages and hold times come on top of
  the stored desired state and the sync verdict.
- **PostgreSQL.** Spec 15.5 wants it for larger setups; nothing needs it
  yet. The `Store` interface is kept narrow for it.
- **Events, gateway, label push.** Later changes. They slot in
  as message types in `session.handle`, sent with `session.send`, and as
  capabilities announced in `hello_ack` once served. Answers are matched
  by `reply_to` against outstanding requests, as `config_result` is;
  they are bounded by the requests the control plane sends, so they
  bypass the answer bucket (they count toward the flood limit).
- **Metrics and a health endpoint.** Not on this listener yet. The only
  listener is the public one the instances reach, and putting `/metrics`
  there unauthenticated would show the fleet to anyone who can reach the
  control plane; a separate local listener or an auth rule is a decision
  of its own (one more key). `instance list` answers "is it linked?"
  meanwhile.
- **More than one serving process per database.** The hub keeps the open
  links, their statuses and the supersede memory in memory, and `serve`
  clears every open link in the store at start, so two `serve` processes
  on one database would show each other's links offline. `serve` takes an
  exclusive `flock` on `<database_file>.lock` before it opens the
  database (creating the directory, `0700`, as opening the database
  does, so a fresh host needs nothing made by hand), and a second one exits with `another shrike-cp serve is
  running on ...: stop it first`. The kernel drops the lock when the
  process ends, however it ends. The CLI commands do not take it.

## Command line

A usage error (unknown flag or command, bad value, wrong number of
arguments) prints what is wrong, then only that command's usage line,
and exits 2:

```
shrike-cp: token create: --uses: "abc" is not a number
usage:
  shrike-cp token create [--uses N] [--expires 24h] [--instance ID] [--output json] [--config PATH]
```

Any other failure prints `shrike-cp: <what failed>: <the fix>` and exits 1.

`token create --output json` prints one object: `id`, `token` (shown
once), `snippet`, `state`, `uses`, `uses_allowed`, `instance_id`,
`created_at`, `expires_at` (RFC 3339). Agents read `token` and `snippet`
only; the shape changes to the fleet API's when it lands.

`serve` checks the certificate, locks the database (above), opens it,
binds the listener, and only then clears the open links in the store
(`ResetLinks`): a second `serve` that cannot bind never clears the first
one's links, and no link is accepted before they are cleared.

`instance list` shows, per instance, `STATE` (`active`, `revoked`,
`conflict`), `LINK` (`online` or `offline`, see "The link"), the last
contact as an age (`12s ago`, `5m ago`, `3h ago`, `2d ago`), the version
(from the latest `hello`, else enrolment) and the source (the link's
while online, else the latest enrolment's; behind a TLS-terminating load
balancer, the balancer's address). Notes follow the table:

- each instance in conflict, with both hosts by `hello` name and address
  and the fix: enrol one host as a new instance, run `shrike-cp instance
  clear-conflict ID`, then restart shriked on the other host, or it
  reconnects only within an hour (C10: `4009` switches the daemon to
  hourly retries);
- each instance (not revoked) whose clock was more than 5 s off the
  control plane's at its last status, ahead or behind, with the advice to
  check NTP on both hosts.

`DESIRED` is the instance's desired delivery: the bundle digest cut to
`sha256:` and 12 hex digits, `overlap`, `too large`, or `-` when no
config set selects it. `SYNC` is its sync verdict ("Sync verdict" under
"Delivery over the link"). `LABELS` are its labels as `key=value,...`
sorted by key, cleaned by `peertext.Clip` and cut to 64 bytes (they are
peer text). `DELIVERED` is the short digest the instance reported
holding (`-`: none), `RESULT` the outstanding offer (`offered 4s ago`) or
the last result's outcome and age (`activated 5m ago`). A note after the
table explains each instance in `overlap` (which kinds and names, in
which sets) or `too large` (its size). A footer counts the listed
instances per sync verdict and per desired digest (`sync: 480 in_sync,
20 pending`; `desired: 500 sha256:3f2a9c0d81e2`), and says when delivery
is paused.

`--sync VALUE` lists only instances with that verdict; `--selector
key=value,...` only those whose labels match (as a config set selector).
Both filter the JSON too.

`--output json` adds `online`, `link_source`, `last_contact_at`,
`last_status_at`, `clock_offset_ms` (the daemon's clock minus the
control plane's), `conflict` (`{at, sources, names}` or `null`), with
timestamps rather than ages, `capabilities` (of the latest `hello`;
`null` before the first), and `desired`: `{state, digest,
size_bytes, config_sets, overlaps}` (`state` one of `none`, `ready`,
`overlap`, `too_large`; `digest` set for `ready` only, `size_bytes` for
`ready` and `too_large`; `config_sets` the `{name, version}` of every set
selecting it; `overlaps` `[{kind, name, config_sets}]`). `labels` is the
object as stored. `delivery` is `{sync, delivered: {digest, config_sets}
or null, revision, offer: {digest, offered_at, deadline} or null,
last_result: {outcome, digest, revision, errors, errors_omitted,
replaced, at} or null, rejected: {digest, revision} or null, failed:
{digest, count, retry_at} or null, redeliver_at}` ("Delivery over the
link").

`instance show ID` prints the sync verdict first, with its reason and
the next action (the command that releases a hold, when the next offer
goes out, when an outstanding offer fails), then the state, link,
labels, capabilities, the desired bundle with its config set versions,
the delivered one with the revision, an outstanding offer with its
deadline, and the last result with its first 10 errors (cleaned by
`peertext.Clip`; `--output json` has all that were kept). `--output
json` prints the same object as one entry of `instance list --output
json`.

`instance redeliver ID|--all|--selector key=value,...` asks for the
desired bundle of one instance, every active instance, or those the
selector matches, to be offered once more: it forgets a rejection and a
failure backoff and stores the request, which the next tick picks up
(superseding an outstanding offer, and even when the instance already
holds the bundle; it answers `unchanged`). Offers still respect the
pause and the cap of 64 outstanding.

`delivery pause` stores a pause, which takes effect within one tick
(10 s): from the next tick no new offers go out; outstanding ones
finish. `delivery resume` ends it. `instance list`
and `instance show` say so ("Delivery over the link", "Brake, canary
and rollback").

`instance clear-conflict ID` clears a conflict; the next link of the
instance is accepted. Its output says to restart shriked on the host
that keeps the instance, which otherwise retries only hourly. Enrol the
copy as a new instance first, or the two hosts supersede each other into
a conflict again.

## Choices

Where C10 leaves the control plane side open, the conservative option:

1. **Every refused enrolment counts** against the source's failure bucket
   (`400`, `401`, `415`), not only bad tokens; a `429`, a `500` (a store
   failure is not the source's fault) and a success do not. Each request
   reserves a token before it runs and gets it back unless it was
   refused, so concurrent requests never take more than the bucket holds
   and a bucket never goes below zero. An empty bucket answers `429` with
   `Retry-After` in whole seconds, rounded up.
2. **Source address** is the TCP peer. No forwarding header is trusted, so
   behind a TLS-terminating load balancer all instances share one bucket.
   The same buckets limit rejected credentials on `GET /v1/link` (`429`
   `slow-down` for invalid credentials only, see "The link").
   IPv6 sources count per /64. The limiter holds at most 65536 sources;
   past that, new sources share one overflow bucket, so memory stays
   bounded. Refilled buckets are dropped from a full map at most once per
   refill period (6 s), since the scan holds the limiter's lock.
3. **A repeated call** with the same token and secret answers `201` with the
   same instance id even after the token expired or ran out of uses (it
   issues nothing new, and the daemon's lost answer is the case C10 rule 6
   describes). It is not counted as a use. It is refused (`used`) once that
   instance was revoked or re-enrolled, and (`invalid`) once the token was
   revoked.
4. **`secret_mismatch` versus `used`.** The control plane cannot tell a host
   whose state directory was reset from another host using a spent token.
   A spent token whose earlier use enrolled an instance of the same `name`
   answers `secret_mismatch`, otherwise `used`. Both need a new token; only
   the message differs.
5. **Body limit** 64 KiB, answered `400` (C10 lists no `413` for
   `/v1/enrol`). Labels have no other bound, as the schema has none.
6. **Store failures** answer `500` `internal-error`, which C10 lists with
   `503`; the daemon retries any `5xx` (C10 enrolment rule 7).
7. **Re-enrolment tokens** (`token create --instance ID`) are single use
   (the schema enforces it) and may target a revoked instance, which
   re-enrolment restores. Revoking an instance also revokes its unused
   re-enrolment tokens in the same transaction, so only a token created
   after the revoke can restore it: revoking is what an operator does
   after a compromise. Re-enrolment also updates the instance's name,
   labels, version and commit.
8. **Tokens** carry 256 random bits (C10: at least 128); lifetime 24 h by
   default, at most 7 days.
9. **Revocation through the CLI** changes the database only. The serving
    process re-checks the credential of every open link every 10 s and
    closes it with `4001` (see "The link").
