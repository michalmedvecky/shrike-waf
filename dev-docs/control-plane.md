# The control plane, `shrike-cp`

How `controlplane/` is built and why. Owner: team 3. The behaviour is spec
15.5; the daemon link is contract C10
([control-plane-link.md](contracts/control-plane-link.md), shapes in
[control-plane-link/openapi.yaml](contracts/control-plane-link/openapi.yaml)),
with decision [0012](decisions/0012-control-plane-link-transport.md).

So far `shrike-cp` creates enrolment tokens, enrols instances and serves
the WebSocket link (`GET /v1/link`: hello, status, liveness, supersede,
conflict). Config sets and delivery, event upload and the gateway follow
in later changes.

## Packages

```
cmd/shrike-cp/     command line: serve, token, instance
internal/config/   shrike-cp.yaml
internal/store/    Store interface, SQLite, migrations/NNNN_*.sql (embedded)
internal/server/   HTTPS: POST /v1/enrol, rate limit, Authenticate, the refusals of GET /v1/link
internal/link/     the WebSocket link: Hub (one link per instance), session (messages, liveness)
internal/creds/    token and credential formats, SHA-256, constant-time check
internal/ulid/     ULIDs of instances, tokens and link messages
```

Planned, not present yet: `internal/delivery/` (config sets, bundles,
artifacts). It adds its own tables as a new migration.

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
Transport rule 2). Tests serve `Server.Handler()` through `httptest`.

**Shutdown and hijacked connections.** `http.Server.Shutdown` does not
close hijacked connections (WebSockets). `Server.OnShutdown(f)` registers
`f` with `http.Server.RegisterOnShutdown`; the link change registers the
function that closes every open link with `1001`. Register before
`ServeTLS`.

## Store

`store.Store` is a narrow interface in domain terms (create, list and revoke
tokens; enrol; list and revoke instances; read a credential hash), so that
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
`conflict_source_b`).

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

`Server.Authenticate` checks `Authorization: Bearer <instance id>.<secret>`
for the link endpoints: it compares SHA-256 of the secret with the stored
hash in constant time, and compares against a dummy when the instance is
unknown or revoked.

## The link (`GET /v1/link`)

C10 "Transport" and "Messages" are the rules; this is how the control
plane side keeps them and what it chose where C10 leaves it open.

**Before the upgrade**, cheapest first (`internal/server/link.go`), each a
problem detail:

| Check | Answer |
| --- | --- |
| Not `GET` | `405` `method-not-allowed` |
| An `Origin` header (a daemon never sends one; a browser always does) | `403` `forbidden-origin`, as the admin API (C3) |
| `Connection: Upgrade` and `Upgrade: websocket` missing | `400` `bad-request`, so that `426` only ever means the link version |
| Shutting down, or `MaxLinks` places taken | `503` `control-plane-unavailable`, `Retry-After` 10 s (stopping) or 60 s (full) |
| Credential (`Authenticate`) | `401` `unauthorized` |
| `Sec-WebSocket-Protocol` does not list `shrike-link.1` (exact, case-sensitive) | `426` `unsupported-link-version` |

Then `link.Hub.Serve` upgrades with `shrike-link.1`, no compression
(an offered `permessage-deflate` is not accepted) and a read limit of
2 MiB. The library (`github.com/coder/websocket`) counts bytes as they
arrive, across frames, and closes with `1009` at the first byte over the
limit, so no link ever buffers more than 2 MiB; it does not refuse a frame
by its header length alone. A message of exactly 2 MiB passes.

**After the upgrade** the credential and conflict are read again (one
indexed read): a credential replaced meanwhile closes with `4001`, an
instance in conflict with `4009`.

**Timings and limits.** C10's values, and the control plane's own where
C10 is silent:

| What | Value | Source |
| --- | --- | --- |
| Silence (no frame of any kind, pings included) before the link is dropped without a close frame (the daemon sees `1006`) | 45 s | C10 |
| Wait for `hello` after the upgrade, else `4003` | 10 s | ours: C10's `hello_ack` wait, mirrored |
| Re-check of every open link's credential and conflict; write of last contacts | every 10 s | ours |
| Sending one message | 10 s | ours |
| Message | 2 MiB | C10 |
| Close reason | 123 B | C10 |
| Inbound messages per link after `hello` | a bucket of 10, refilled 1 per 5 s; over it `4003` | ours (a v1 daemon sends `status` at most once per 5 s) |
| Supersedes before `conflict` | more than 3 in 10 min | C10 |
| Open links plus upgrades in progress | 4096 | ours (`DefaultMaxLinks`) |
| Close handshakes at shutdown | 5 s, then dropped | ours |

The control plane does not ping; the daemon does (every 15 s). Every
frame it receives, pings and pongs included, counts as contact.

**Messages** (`internal/link/session.go`). Every message must be one text
frame with a valid envelope (`type` a string, `id` a ULID, `reply_to`
absent, `null` or a ULID, `body` an object); otherwise `4003`, because a
message without a valid `id` cannot be answered. Unknown fields are
ignored.

| Received | Reaction |
| --- | --- |
| Anything before `hello` | `4003` |
| `hello` | Required keys present and `instance_id` the credential's, else `4003`. Recorded (the open link, its source, the hello's `version` and `commit`, cut to 64 bytes), then `hello_ack` |
| A second `hello` | `4003` |
| `status` | `time` (RFC 3339) and `status` (an object) present, else `error` `bad_request`; stored as the last status (the C3 `Status` as sent, not validated further), with the clock offset |
| `config_result`, `event_label_ack`, `api_response`, `error` | Answers: nothing is outstanding yet, so ignored (never answered) |
| Any other `type` | `error` `unsupported` |

`hello_ack` carries `capabilities: []`: this control plane serves none
of `config`, `events`, `labels` or `api` yet, and a daemon uses only what
the peer announced, so it uploads no events to an endpoint that does not
exist. `events_cursor` is `null` (no event store yet). `name` and
`labels` from `hello` are not stored yet; config set targeting will need
them.

**Close codes** the control plane sends: `1001` at shutdown and when the
store fails while recording a link (the daemon then waits its wider
window, as after a `503`); `1009` over the message limit; `4001`
credential revoked or replaced; `4002` superseded; `4003` protocol error,
no `hello` in time, or over the message rate; `4009` conflict. A silent
link is dropped without a close frame.

**One link per instance** (`internal/link/hub.go`). A new link
supersedes the open one, which is closed with `4002`. Each supersede is
remembered for 10 min in memory; the fourth within 10 min marks the
instance `conflict` in the store with the source addresses of the old
and the new link, and closes both with `4009`. Every later upgrade of the
instance is closed with `4009` until `shrike-cp instance clear-conflict
ID` or a re-enrolment clears it. The supersede memory starts empty at
each start and after each conflict. A link that slips past the check while
a conflict is being stored is closed by the next re-check.

**Revocation and re-enrolment** (C10 enrolment rules 8 and 9). The CLI
changes only the database. Every 10 s the server reads, for each open
link, the instance's credential hash and conflict (one read by primary
key per link) and closes with `4001` a link whose credential hash is no
longer the one it authenticated with (revoked: no hash; re-enrolled: a
new one), with `4009` an instance in conflict. So a revoke closes the
link within 10 s.

**Online.** `instance list` shows an instance online while the store
records an open link (`link_id`) whose last contact is at most 60 s old
(`store.OnlineWithin`). The server writes the last contact at `hello`,
at each `status`, at close, and for every open link at each re-check (one
transaction); a link silent for 45 s is dropped. So only a server that
stopped without closing its links leaves an older contact, and `serve`
clears every open link at start. Every write about a link names its
`link_id`, so a superseded link that ends late never marks its successor
offline, and a superseded link's late status is not stored.

**Shutdown.** `Server.OnShutdown` hooks now run beside
`http.Server.Shutdown`, and `ServeTLS` returns only once they have. The
hub's hook refuses new upgrades (`503`, `Retry-After` 10 s), closes every
link with `1001` (C10: the daemon waits 0 to 30 s, then backs off), and
waits for every link to end, dropping those whose close handshake has not
finished after 5 s. The database is closed after that.

**Memory.** An idle link costs two goroutines and the library's buffers.
A message is read whole before it is parsed, so the worst case is 2 MiB
per link at once, bounded by the 4096 links; the instances are
authenticated, so this is a bound, not an expected load.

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

- **PostgreSQL.** Spec 15.5 wants it for larger setups; nothing needs it
  yet. The `Store` interface is kept narrow for it.
- **Events, delivery, gateway, label push.** Later changes. They slot in
  as message types in `session.handle`, sent with `session.send`, and as
  capabilities announced in `hello_ack` once served. Answers are matched
  by `reply_to` against outstanding requests; they are bounded by the
  requests the control plane sends, so they will bypass the rate bucket.
- **Metrics and a health endpoint.** Not on this listener yet. The only
  listener is the public one the instances reach, and putting `/metrics`
  there unauthenticated would show the fleet to anyone who can reach the
  control plane; a separate local listener or an auth rule is a decision
  of its own (one more key). `instance list` answers "is it linked?"
  meanwhile.
- **More than one serving process per database.** The hub keeps the open
  links and the supersede memory in memory, and `serve` clears every open
  link in the store at start, so two `serve` processes on one database
  would show each other's links offline. One process per database.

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

`instance list` shows, per instance, `STATE` (`active`, `revoked`,
`conflict`), `LINK` (`online` or `offline`, see "The link"), the last
contact, the version (from the latest `hello`, else enrolment) and the
source (the link's while online, else the latest enrolment's). Each
instance in conflict gets a line after the table with both source
addresses and the fix. `--output json` adds `online`, `link_source`,
`last_contact_at`, `last_status_at`, `clock_offset_ms` (the daemon's
clock minus the control plane's) and `conflict` (`{at, sources}` or
`null`).

`instance clear-conflict ID` clears a conflict; the next link of the
instance is accepted. Enrol the copy as a new instance first, or the two
hosts supersede each other into a conflict again.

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
