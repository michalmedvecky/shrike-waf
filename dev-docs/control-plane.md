# The control plane, `shrike-cp`

How `controlplane/` is built and why. Owner: team 3. The behaviour is spec
15.5; the daemon link is contract C10
([control-plane-link.md](contracts/control-plane-link.md), shapes in
[control-plane-link/openapi.yaml](contracts/control-plane-link/openapi.yaml)),
with decision [0012](decisions/0012-control-plane-link-transport.md).

So far `shrike-cp` creates enrolment tokens and enrols instances. The
WebSocket link (hello, liveness, status, conflict), then config sets and
delivery, event upload and the gateway follow in later changes.

## Packages

```
cmd/shrike-cp/     command line: serve, token, instance
internal/config/   shrike-cp.yaml
internal/store/    Store interface, SQLite, migrations/NNNN_*.sql (embedded)
internal/server/   HTTPS: POST /v1/enrol, rate limit, Authenticate
internal/creds/    token and credential formats, SHA-256, constant-time check
```

Planned, not present yet: `internal/link/` (the WebSocket and its
messages), `internal/delivery/` (config sets, bundles, artifacts). Each
adds its own tables as a new migration.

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
stored, only their SHA-256.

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
for the link endpoints of the next change: it compares SHA-256 of the
secret with the stored hash in constant time, and compares against a dummy
when the instance is unknown or revoked.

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
- **Events, link, delivery, gateway.** Later changes; `github.com/coder/websocket`
  (ISC) arrives with the link.
- **Metrics and a health endpoint.** Added with the link, when there is
  something to report.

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
9. **Revocation through the CLI** changes the database only. Closing an
    open link with `4001` (C10 rules 8 and 9) needs the serving process to
    notice; the link change decides how (re-checking the credential is the
    simplest).
