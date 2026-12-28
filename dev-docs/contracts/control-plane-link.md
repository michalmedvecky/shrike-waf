# C10 (draft): daemon to control plane link

Status: **draft** for M5 (C10, issue #33), revision 4: refusals,
HTTP/1.1, supersede counting and control plane limits from the first
implementation. Owner: team 3. Consumers, whose leads approve: team 1
(daemon), team 4 (docs, dashboard, provider), team 5 (packaging, tests).

Spec 15.5 is the source. This page holds the rules. **Shapes** (HTTPS
requests and responses, problem types, one schema per WebSocket message)
are in [`control-plane-link/openapi.yaml`](control-plane-link/openapi.yaml),
which is normative for shapes; the two must not disagree. Resources and
events are C3, event records C7, keys C4, metrics C8, packaging C9. Reasons
for the transport, the credential, one-way labels and the control plane's
cursor are in decision [0012](../decisions/0012-control-plane-link-transport.md).

## Principles

1. **Never in the request path.** The link runs on its own thread with its
   own current-thread runtime, like the observer (`dev-docs/daemon.md`).
   CPU-heavy steps (TLS, gzip, hashing, parsing, store reads) run there or
   on a bounded blocking pool, never on the request runtime. No link state
   or failure changes or delays a verdict; an unreachable control plane
   leaves the last configuration serving. Acceptance: the P3 latency gates
   (spec 11.4) hold while the link drains a large event backlog at the
   byte rate and fetches and hashes a maximum-size artifact.
   Failure tests, traffic still served (lab: team 5; CI with a stub: team
   1; `426`, `conflict` timing: CP unit tests): CP down or black-holed;
   slow drip; proxy refusing; wrong `ca_file`; disk full during a fetch;
   clones; drop-in off; maximum-size frames back to back.
2. **Outbound only**: the control plane never connects to an instance.
3. **One credential per instance**; revoking it cuts off that instance only.
4. **Data goes only to the configured control plane** (spec 12.2 rule 2)
   over TLS the daemon verified. No redirect is followed: a 3xx is an error.
5. **Bounded.** Every queue, message, batch and concurrent call has a limit,
   and the link has one memory bound ("Limits").
6. **Delivered configuration cannot run code**, open a connection or read
   a file outside the artifact stores (spec 12.1); engines enforce it (for
   ModSecurity: no `Include`, `exec`, `SecRemoteRules`, or `@pmFromFile`
   outside the store). A compromised control plane changes policy only.
7. **Restart only.** The `control_plane` block (as all of C4) and the
   token file take effect at start (`systemctl restart shriked`), which
   resets the backoff and tries at once. A reload does nothing for the link.

## Transport

1. **One WebSocket** (RFC 6455) to `wss://<host>[:port]/v1/link` carries
   JSON control messages; bulk data (bundles, artifacts, event batches,
   large tunnel bodies) goes over HTTPS to the same origin.
2. **TLS 1.3 only**, verified against the system CA store, or only
   `control_plane.ca_file` when set, for the host of `control_plane.url`
   (IP SAN for an IP literal). It cannot be turned off.
3. **Proxy.** With `control_plane.proxy` set, connections use `CONNECT
   <host>:<port>` with the control plane's host name, which the daemon does
   not resolve itself; TLS end to end. No proxy authentication in v1; no
   environment variable (`HTTPS_PROXY`, `NO_PROXY`) is read. The one
   environment the link reads: without `ca_file`, the system CA store is
   loaded the standard way, which honours `SSL_CERT_FILE` and
   `SSL_CERT_DIR` when set (systemd sets neither).
4. **Authentication.** Every request, the upgrade included, carries
   `Authorization: Bearer <instance id>.<secret>`; enrolment carries the
   enrolment token. The daemon sends no `Origin` header: the control plane
   refuses one with `403` `forbidden-origin`, as C3 does.
5. **WebSocket over HTTP/1.1.** The upgrade and bulk requests use
   HTTP/1.1 (the daemon offers ALPN `http/1.1` only and accepts a server
   that selects no ALPN protocol; the control plane offers no `h2`). A
   proxy in front of the control plane that drops the `Upgrade` and
   `Connection` headers, or speaks only `h2` to it, turns the upgrade into
   a plain request, which gets `400`. No extensions (no `permessage-deflate`). The message
   limit applies to each frame and to the reassembled message before
   buffering; over it, the link closes with `1009`.
6. **Versions.** The daemon offers `Sec-WebSocket-Protocol` values highest
   first (`shrike-link.1`); the control plane picks the highest it speaks
   or answers `426` `unsupported-link-version` (daemon retries hourly). A
   `503` on the upgrade is honoured with its `Retry-After` and reported as
   `control_plane_error`. A `429` `slow-down` answers only a request whose
   credential is not valid, after repeated `401` from one source address
   (the enrolment limit): a valid credential is never refused by it, so
   one bad instance behind a NAT or load balancer does not lock out the
   others. It is honoured with its `Retry-After`, then the usual backoff,
   and reported as `rate_limited` without changing `state`; the message
   names the earlier `401`. The control plane never answers `hello` with
   `busy`: under load it refuses at the upgrade with `503`.

## Enrolment and the credential

1. **Token.** Created on the control plane: `shrk_enrol_` plus CSPRNG
   base64url (a prefix secret
   scanners find), stored as a hash. A token for new instances allows 1
   use, or N set at creation, each use a new instance; one for an existing
   instance (rule 8) is single use. Tokens expire; each use is recorded
   (instance, time, source). Failed enrolments are rate limited per source:
   the TCP peer address (IPv6 per /64); no forwarding header is trusted,
   so instances behind one load balancer share a bucket. The goal is
   creation through the UI and the fleet API, so agents enrol end to end;
   until the control plane has a fleet API (roles, spec 16.2), tokens are
   created only with the `shrike-cp token` command on the control plane
   host, which has `--output json` for agents.
2. **Snippet.** The control plane returns, filled in (the docs show the
   same lines):
   ```sh
   sudo install -D -m 0644 /usr/share/shrike/systemd/control-plane-link.conf \
     /etc/systemd/system/shriked.service.d/control-plane-link.conf
   printf '%s\n' 'shrk_enrol_...' | sudo install -m 0600 -o shrike -g shrike /dev/stdin /etc/shrike/enrolment-token
   sudo grep -q '^control_plane:' /etc/shrike/shriked.yaml || printf '\ncontrol_plane:\n  url: %s\n' 'https://cp.example' | sudo tee -a /etc/shrike/shriked.yaml >/dev/null
   sudo systemctl daemon-reload && sudo systemctl restart shriked
   sudo shrikectl status --wait 60s
   ```
   Every command is safe to run twice; the third leaves an existing
   `control_plane` block alone (edit it by hand). `printf` is a builtin,
   so the token is not in `ps`, but it is in shell history; the token
   expires and has limited uses. The token and url are single-quoted
   `printf` arguments, never part of a format, and the control plane
   allows only characters that are inert there (base64url; the whole url
   is `https://`, a host of letters, digits, `.`, `-` or a bracketed IPv6
   literal, and an optional numeric port), because the snippet runs as
   root. `grep` runs with `sudo` because `shriked.yaml` is `root:shrike`
   0640 (C9); without it a second run would append a second block. `shrikectl` runs with `sudo` because
   the local API token is readable by root and `shrike` only.
3. **Token file** `control_plane.enrolment_token_file`: `shrike:shrike`
   0600 (C9). One readable by group or others, or unreadable, is refused
   (`token_file_permissions`, naming the `chown` and `chmod`). The first
   line counts, trailing whitespace removed. A spent file may stay; config
   management writes it once.
4. **Secret.** Generated by the daemon (`EnrolRequest`); the control plane
   stores `SHA-256(secret)` only and compares in constant time.
5. **When.** At start the daemon enrols if it has no active credential for
   the configured origin, or the token file holds another token than the
   active credential's (`token_sha256`). A mistyped token, a clone and a
   rejected credential are all fixed by a new token and a restart. No
   credential and no token file: `token_file_missing`, `enrol_failed`.
6. **The attempt never destroys a working credential.** The daemon writes
   `pending` `{url, secret, token_sha256}` into `credential.json`, calls
   `POST /v1/enrol`, and only on `201` makes it the active credential (with
   `instance_id`, `enrolled_at`) and clears `pending`. A lost answer, or
   `pending` at start with the same token, is retried with the same secret
   and gets the same id (`201`, not counted as a use, also after the token
   expired or ran out); a new token gets a new secret.
7. **Answers.** `400`, `415` and `401` `enrolment-rejected` (with `reason`) set
   `last_error` and state `enrol_failed`, which waits for a restart; an
   active credential, if any, keeps its link (state `connected`, the
   rejection in `last_error`). `429`, any `5xx` and network, TLS or
   proxy failures keep `enrolling` and retry (`Retry-After`, else
   backoff). The openapi lists only the `500` and `503` the control plane
   itself sends; a reverse proxy in front of it may answer `502` or `504`,
   which are retried the same way (`control_plane_error`), never
   `protocol` or `enrol_failed`. The `reason` `secret_mismatch` versus `used` is the control
   plane's best guess (a spent token whose earlier use enrolled an
   instance of the same name); only the message differs.
8. **Re-enrolment** with a token created for an existing instance keeps
   its history; the control plane replaces the old hash (revoking the old
   credential) and closes its open link with `4001`.
9. **Revocation.** Disabling or deleting the instance deletes its hash:
   its link is closed with `4001`, later requests get `401`.
10. **Rejected credential** (`401`, `4001`): one error log, state
    `credential_rejected`, serving continues, the credential is kept (a
    restored control plane may accept it) and retried hourly.
11. **Origin binding.** The credential goes only to the origin it was
    issued for (scheme, lowercased host, port; the default port 443 is the
    same origin as no port, RFC 6454); a new `url` needs
    a new token. `delivery.json` is reset when the active credential's url
    or instance id changes. Pick a stable host name before enrolling
    (renaming re-enrols the fleet); a path prefix is not supported.
12. **Clones.** A copied `state_dir` (or a backup restored elsewhere)
    copies the credential; each new link supersedes the other (`4002`).
    The control plane supersedes only after the new link's valid `hello`;
    from then on the new link is the active one. It counts a supersede
    toward the limit only when the replaced link answers the `4002` close
    handshake (a close frame, any code) within the close wait ("Limits"), so a half-open link left by
    a network flap is never taken for a clone; the daemon therefore answers
    a close frame rather than dropping the socket. Past the supersede limit the
    control plane marks the instance `conflict` (sticky: it closes every
    link with `4009` after the upgrade until the instance is re-enrolled or
    the operator clears it, and shows both source addresses and the `name`
    each link sent in `hello`; clones usually share the name, so the
    addresses tell them apart). The daemon sets `conflict`, retries hourly; the
    copy is enrolled as a new instance. (No rotation in v1.)
13. **Bad state files.** An unparsable or unreadable `credential.json` is
    logged at `error`, renamed `credential.json.corrupt` and treated as
    absent; a bad `delivery.json` counts as `null`.

## Messages

Every message is one JSON text frame `{type, id, reply_to, body}`
(`Envelope`, plus one `*Message` schema per type); `id` is a ULID unique
per sender and connection. Receivers ignore unknown fields, accept unknown
enum values with the fallback the schema names, and answer an unknown
`type` with `error` `unsupported`.

| Type | From | Answer | Purpose |
| --- | --- | --- | --- |
| `hello` | daemon | `hello_ack` | First message: identity, capabilities, active revision and delivery |
| `hello_ack` | CP | | Capabilities, the event cursor, the CP's time |
| `status` | daemon | | C3 `Status` (with `control_plane`), on change and periodically |
| `config_offer` | CP | `config_result` | A bundle to fetch and activate |
| `event_label` | CP | `event_label_ack` | A label set on the control plane |
| `api_request` | CP | `api_response` or `error` | A tunnelled admin API call |
| `error` | either | | A request that cannot be served |

Capabilities in v1: `config`, `events`, `labels`, `api`; a daemon
announces those it implements (all four once it has them; the daemon is
built in steps, issue #241, and versioning rule 1 puts behaviour behind a
capability). A sender uses only types the peer announced; unknown
capabilities are ignored.

**Order and liveness.** `hello` comes first; anything else, or no
`hello_ack` in time, closes with `4003`. Then the control plane may offer
a bundle and sends pending labels. The daemon pings; either side drops,
without a close frame, a link silent for the silence limit. The control
plane shows the instance online while linked, and the clock offset from
`status.time`. The control plane does not ping: its pongs reset the
daemon's silence timer. Above its inbound limits either side answers
`error` `busy`; `4003` is only for a protocol error. The control plane
never answers an answer type (`config_result`, `event_label_ack`,
`api_response`, `error`) with `busy`. A daemon that gets `error` for a
message that expects no answer (for example `status`) logs it, keeps the
link and does not resend.

| Close code | Sent by | Meaning | Daemon's reaction |
| --- | --- | --- | --- |
| `1000` | either | Normal close | backoff |
| `1001` | either | Going away (stopping, restarting) | from the CP: the wider first wait, then backoff |
| `1006` | none (local) | Dropped without a close frame (silence limit, network) | backoff |
| `1009` | either | Message over the limit | backoff, log error |
| `4001` | CP | Credential rejected or revoked | hourly (enrolment rule 10) |
| `4002` | CP | Superseded by a newer link of this instance | backoff, log warn |
| `4003` | either | Protocol error, or `hello_ack` timeout | backoff, log error |
| `4009` | CP | Instance in conflict (clones) | hourly (enrolment rule 12) |

Unknown codes count as `1000`. Close reasons and `error.message` are the
peer's free text: logged truncated, control characters replaced.

## Configuration delivery

A **bundle** (schema `Bundle`) is every control-plane resource and
`sha256:` artifact for one instance, each resource naming its config set.
The control plane merges config sets, resolves their conflicts and runs
staged rollout; the daemon only sees offers.

1. **Fetch.** `GET /v1/link/bundles/<digest>`, SHA-256 checked. Before the
   first artifact byte, if the missing artifacts' `size_bytes` would leave
   less than the free-space minimum in `state_dir/artifacts/`: `failed`,
   naming bytes needed and free. Each missing artifact streams from
   `GET /v1/link/artifacts/<ref>` to `.upload-<random>.tmp` in the store,
   resumed with `Range` within the offer, verified and renamed; running out
   of space mid-fetch is `failed`. Temporary files go when an offer ends
   without activating, and at start; fetches do not resume across restarts.
2. **Scope** (control plane rule). An instance gets only bundles offered
   to it and the artifacts they reference; anything else is `404`.
3. **Validate exactly as spec 6.3.** The bundle replaces all control-plane
   resources as one change set, validated with the file and api resources,
   and activates atomically as one revision with cause `delivery`. Any
   failure changes nothing. A bundle's resources carry no `origin`; the
   daemon ignores one if present.
4. **Result.** `revision` is the revision active afterwards (`null` if
   none). Outcomes: `activated`; `unchanged`; `rejected` (validation;
   capped `errors`, `path` into the bundle, plus `errors_omitted`);
   `failed` (fetch, digest, disk; one error); `superseded`. Unknown
   outcomes read as `failed`.
5. **One offer at a time.** A new offer supersedes the running one; a
   link break abandons it. Fetched artifacts follow the deletion rule of
   uploaded ones (spec 6.6).
6. **Re-offers** (control plane rule). After `hello`, the desired bundle
   if it differs from `delivery`; a digest seen `rejected` only once the
   instance's `revision` differs from the one rejected against, or on
   operator action. After `failed`, with backoff.
7. **State.** The revision is written first, then
   `state_dir/control-plane/delivery.json` (digest, config sets, owning
   config set per kind and name); after a crash between the two the offer
   returns and answers `unchanged`. At start, delivered resources come
   from the newest revision. When a delivered resource is not active (a
   start left it out, C3 cause `start_repair`), the daemon reports
   `delivery: null`, so the bundle is offered again and activated or
   rejected.

### Origins and clashes

Delivered resources have origin `control_plane`, carry `control_plane`
`{url, config_set}` beside `origin` on `GET`, and are read-only locally.
Names stay unique per kind among active resources.

1. **Local writes** to a delivered resource or name get `409` `read-only`
   with the extension `control_plane` and a fixed detail: `Site "default"
   is managed by the control plane https://cp.example (config set
   prod-web): change it there`.
2. **Explicit sources shadow api.** A file or delivery defining a name an
   api resource holds takes its place while it defines it, as C3 states
   for files ("Resources and writes"): the api resource is kept in the
   revision, cannot be changed meanwhile, and is active again once no file
   or delivery defines the name. The change is in the revision's `changes`
   as operation `replaced` with the new `origin` (and back, as `replaced`
   with origin `api`), in `config_result.replaced`, and logged as C3
   states for files and at `info` for a delivery. (The defaults are
   api-origin; this lets a config set define Site `default`.)
3. **File versus control plane is rejected both ways**: a delivery naming
   a file resource is `rejected` (naming the file); a start or reload
   bringing a file resource under a delivered name fails as invalid.
4. **Rollback** (spec 6.5) restores api resources only, including the
   target revision's shadowed ones; those whose names a file or delivery
   now owns stay shadowed: listed in the result's `skipped` and logged at
   `info`. The control plane rolls back by offering an earlier bundle.
5. **References cross origins.** A delivery that removes a resource
   another references is `rejected`, naming the referrer.
6. No Site `default` after a delivery or detach: a warning (spec 6.3).

### Unassigned, unreachable, detached

1. **Unassigned:** delivered resources stay (an empty config set removes
   them). **Unreachable:** retries for ever; the last configuration serves.
2. **Detach:** with the block absent at start and delivered resources
   present, the daemon adopts them as api resources in one revision with
   cause `detach` (logged at `warn`) and deletes `delivery.json`. The
   credential stays, so re-attaching needs no token; the next delivery
   shadows the adopted resources again (Origins rule 2). Detach is the one
   exception to rule 2's "active again": api resources the delivery
   shadowed are replaced by the adopted ones of the same name (earlier
   revisions keep them for rollback).

## Event upload

1. **Content.** One C3 `Event` per event as `GET /v1/events/{id}` returns
   it (redacted under the instance's settings), with the C7 export
   evidence rule: no finding carries `evidence_base64` or
   `evidence_offset`, `unredacted` events included (flag kept). The client
   address is not truncated. This is the default pending the product
   owner (open point 2).
2. **Control plane duties.** Events belong to the authenticated instance
   whatever a record says, are deduplicated by `id` per instance, and get
   all C7 export rules (address truncation too) when exported for training.
3. **Cursor.** Upload follows commit order (`stored_at`, then `id`; C7).
   The cursor `<stored_at ms>-<id>` is the control plane's: sent in
   `hello_ack` and after each batch, held by the daemon in memory only,
   compared as the pair (integer ms, ULID); `null` is before every event.
   One above the store's newest pair (store replaced, clock stepped back)
   restarts upload from `null`; deduplication absorbs it.
4. **First link** uploads the whole stored history (operator guide).
5. **Batches.** `POST /v1/link/events`, gzip NDJSON, at least one event
   even over the byte limit, one in flight, under the byte rate. `429` and
   `503` wait `Retry-After` and resend; other errors back off like the
   link. A batch whose answer is lost is resent (at least once).
6. **Reads** use the store's read interface in chunks, never the writer;
   `events_pending` may be approximate. Retention is unchanged: events
   deleted before upload are never uploaded.
7. **Labels go from control plane to instance only (v1).** The label at
   upload is part of the record. A label set centrally is queued on the
   control plane and sent as `event_label` until acknowledged (idempotent).
   It sets the label only: no exception is created, earlier ones and their
   bookkeeping stay. A deleted event answers `not_found`. Local label
   changes after upload are not synced in v1.

## Tunnelled API calls (gateway)

The gateway serves `/v1/instances/{id}/api/<rest>` with `api_request`;
clients take `https://cp.example/v1/instances/01JF.../api` as endpoint.
The daemon runs the call through the same router, handlers and state as
its local listener (write lock, preconditions). **It differs from a local
call only in:** no token, rate limit, `Origin` or `Host` check (rule 2);
no evidence in `GET /v1/events` and `GET /v1/events/{id}` (Event upload
rule 1); `GET /v1/events` pages cut at the inline limit (C3 point 7); the
gateway's own problem types (rule 5).

1. **Bodies.** Up to the inline limit in `body_base64`. A larger request
   body is spooled to disk by the gateway, announced as `body_fetch`, and
   streamed from `GET /v1/link/calls/<request id>/body` into the handler; a
   larger response body goes by `PUT` to that path, announced as
   `body_upload`. Size and `sha256` are checked. Served only to the
   instance the call went to, while open; the `PUT` is accepted once.
2. **Authorization.** The link authenticates the control plane, which
   decides who may use the gateway; the call runs as an authenticated
   local call. Writes are logged at `info` with method, path, `caller` (a
   stable principal id, never an e-mail) and status, never a body.
3. **Paths.** Daemon and gateway check the operation the local router
   resolves, not a string prefix; dot segments and encoded `/` or `.` are
   `400`. Only `/v1/` operations are reachable.
4. **Time.** The call limit starts once the daemon holds the whole
   request body (for `body_fetch`: the control plane served its last byte,
   so the gateway knows too); the transfer is bounded by the no-progress
   limit. Past the call limit the daemon answers `error` `timeout` and does
   not cancel the handler.
5. **Gateway answers** (planned C3 problem types, with retry safety):

   | Type (`urn:shrike:problem:`) | Status | When | Retry |
   | --- | --- | --- | --- |
   | `instance-offline` | 503 + `Retry-After` | No link open when `api_request` would be sent; the call never ran | safe, any method |
   | `instance-busy` | 503 + `Retry-After` | Daemon `busy`: refused before a handler started | safe, any method |
   | `instance-timeout` | 504 | Daemon `timeout`, gateway wait over, or the link dropped after `api_request` was sent: outcome unknown | read again, compare the `ETag` (artifact: by digest) |
   | `instance-response-too-large` | 502 | Daemon `too_large` | not for the same request |

## Reconnect, logs, metrics and status

**Backoff** (values in "Limits"). Full jitter: before attempt `n` (from 0)
wait a random time up to `min(cap, 2^n s)`; `n` resets once a link stays
up for the cap. The first attempt after start, and the first after a
control plane `1001` or a `503` (added to `Retry-After`), use their own
wider windows. `401` on the credential, `4001`, `426` and `4009` switch
to hourly.

**Logs.** `info`: enrolled, link up, delivery activated, names taken.
`warn`: link down (first, then at most once a minute), superseded, detach.
`error`: certificate failures, each state needing the operator, delivery
rejected (first error and count). Never: credential, token, events, tunnel
bodies.

**`Status.control_plane`** (planned C3; absent without the block, always
present with it, also in the link's `status` message) answers
"did it work?" without logs: `state`, `last_error` `{time, code,
message}`, url, instance id, `last_contact_at`, `delivery` (or `null`),
`events_pending`. `state` is authoritative; `last_error` stays until a
newer one. States: `enrolling`, `connecting` (transient), `connected`,
and, needing the operator, `enrol_failed`, `credential_rejected`,
`unsupported_link_version`, `conflict`. `shrikectl status` exits 0
whenever the daemon answers; `--wait <duration>` waits out transient
states, exits 0 on `connected`, 1 otherwise or at the timeout, printing
`last_error`.

**`last_error.code`** (open snake_case enum, independent of the metric `result` values;
messages say what failed, where and what to do):

| Code | Meaning | Operator action |
| --- | --- | --- |
| `token_file_missing` | No credential and no token file | write the token file (snippet), restart |
| `token_file_permissions` | Token file readable by others, or unreadable | the `chown shrike:shrike` and `chmod 0600` named, restart |
| `state_dir_permissions` | `state_dir/control-plane` cannot be created or set to 0700 (owned by another user, or not a directory); the link stays off (`enrol_failed`) and the daemon serves. Added with issue #241 part A | the `chown shrike:shrike` and `chmod 0700` named (or remove a non-directory), restart |
| `token_invalid`, `token_expired`, `token_used` | `enrolment-rejected` `reason` | create a new token, write it, restart |
| `secret_mismatch` | The control plane's best guess (rule 7): a retry sent another secret because the state directory was reset during enrolment, or the token was spent by another instance with the same name | create a new token, write it, restart |
| `rate_limited` | `429` on enrolment, or on the upgrade after `401` from this source address | none; retried after `Retry-After` |
| `control_plane_error` | `5xx` on enrolment or on the upgrade (the control plane's `500` or `503`, or a proxy's `502` or `504`) | none; retried (`Retry-After`, else backoff) |
| `egress_blocked` | `connect()` refused locally with `EPERM`/`EACCES` (unit IP filter) | enable the drop-in (snippet line 1), restart |
| `network` | Resolve, connect or read failed | check the route; retried |
| `tls` | Certificate not yet valid or expired, untrusted, or name mismatch (the message says which) | fix the clock, `ca_file` or `url` |
| `proxy` | The proxy refused or failed `CONNECT` | allow `CONNECT` to the port |
| `credential_rejected` | `401` or `4001` | re-enrol with a token for this instance |
| `unsupported_link_version` | `426` | upgrade the control plane |
| `conflict` | `4009`: clones | enrol the copy as a new instance; clear on the control plane |
| `protocol` | 3xx, bad message, `4003`; `400` on the upgrade, whose message names the likely cause: a proxy that drops the upgrade headers or speaks only `h2` | for `400`, fix the proxy; otherwise report a bug |

**Metrics** (planned C8; no label value comes from the control plane's
free text):

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `shrike_control_plane_connected` | gauge | | 1 while the link is up (after `hello_ack`) |
| `shrike_control_plane_connects_total` | counter | `result`: `ok`, `network`, `egress_blocked`, `tls`, `proxy`, `rejected`, `unsupported_link_version`, `control_plane_error`, `rate_limited`, `protocol` | Connection attempts; a 3xx and a `400`, `403` or `405` on the upgrade are `protocol` |
| `shrike_control_plane_last_contact_timestamp_seconds` | gauge | | Last frame received from the control plane |
| `shrike_control_plane_deliveries_total` | counter | `outcome` | Offers answered, by `config_result` outcome |
| `shrike_control_plane_event_batches_total` | counter | `result`: `ok`, `slowed`, `error` | Batch uploads |
| `shrike_control_plane_events_uploaded_total` | counter | | Events accepted (duplicates included) |
| `shrike_control_plane_events_pending` | gauge | | Events after the cursor |
| `shrike_control_plane_api_calls_total` | counter | `result`: `ok`, `busy`, `timeout`, `too_large`, `bad_request` | Tunnelled calls; `ok` is any status from the handler |

## `shriked.yaml`: the `control_plane` block

Absent (the default): no link, nothing outbound (spec 6.1). Read at start
only (principle 7).

| Key | Default | Rule |
| --- | --- | --- |
| `control_plane` | `null` | object; `null` or absent means no link (and detach, above) |
| `control_plane.url` | none; required in the block | `https://host` or `https://host:port`; no path, query, fragment or userinfo |
| `control_plane.enrolment_token_file` | `/etc/shrike/enrolment-token` | absolute path |
| `control_plane.ca_file` | `null` | absolute path to PEM CA certificates; when set, only these are trusted (a TLS-inspecting proxy needs it) |
| `control_plane.proxy` | `null` | `http://host:port`; no userinfo, path or query |

State: `state_dir/control-plane/` (0700; files created 0600 explicitly,
not by umask; `fsync`ed temporary file and rename): `credential.json`
(`url`, `instance_id`, `secret`, `token_sha256`, `enrolled_at`,
`pending`), `delivery.json`. Backups hold the credential (enrolment rule 12).

## Limits

Stated here only; `openapi.yaml` repeats those that bound a shape.

| Limit | Value |
| --- | --- |
| Connect, proxy, TLS and upgrade; `hello_ack` after `hello` | 10 s; 10 s |
| Ping interval; silence before a side drops the link | 15 s; 45 s |
| `status` | on change, at most once per 5 s, at least every 60 s |
| Message (frame and reassembled) | 2 MiB |
| Daemon outbound queue | 8 MiB; only the newest `status` is kept |
| Unanswered inbound `event_label`; running `api_request` | 16; 4 |
| Link memory, whole process (queues, batches, inline bodies, bundle) | 64 MiB; larger bodies are streamed |
| Backoff: first after start; first after a CP close or `503`; cap | 0 to 1 s; 0 to 30 s; 60 s |
| Supersedes before `conflict`; close wait for the replaced link's `4002` handshake | more than 3 in 10 min; 5 s |
| Token file; logged peer text (`error.message`, detail, `last_error`); close reason; `caller` | 512 B; 512 B; 123 B; 256 B |
| Failed enrolments per source address | bucket of 10, refilled at 1 per 6 s |
| Bundle | 4 MiB |
| Artifact | 256 MiB (C3 upload limit) |
| Free space left on the artifact store's file system after a fetch | 1 GiB |
| Re-offer after `failed` | 1 min to 1 h backoff |
| `config_result.errors` | 100 items |
| Event batch | 1000 events or 8 MiB uncompressed (else `413`); one in flight; gzip level 1 |
| Event upload rate | 8 MiB/s uncompressed |
| Tunnel inline body; request body; response body | 1 MiB; 256 MiB; 16 MiB |
| Tunnel call, from the whole request body: daemon answers within; gateway waits | 30 s; 35 s |
| HTTPS bulk request without progress | 60 s |
| Enrolment token: entropy, lifetime; instance secret | at least 128 bits, 24 h default and 7 days at most; 256 bits |

## Versioning

1. The link version is the subprotocol `shrike-link.<n>`. New message
   types, fields, enum values, close codes and problem types are additive
   within a version (new behaviour behind a capability); anything else is
   a new version.
2. A control plane speaks the link versions of every daemon release it
   supports, at least current and previous: upgrade it first, then
   instances in any order.
3. The bundle has its own `format_version`; `/v1/enrol` is frozen.
4. **Downgrade.** A pre-M5 `shriked` will not start on a `state_dir` with
   `control_plane` resources or `delivery`/`detach` revisions (unknown
   origin or cause reads as corrupt); team 4's upgrade guide says so.

## Planned changes to other contracts

Not made here; each lands with M5 through its owner's process.

- **C3** (additive, team 3 with team 1): `Origin` gains `control_plane`;
  `cause` gains `delivery` and `detach`; `changes[]` items gain operation
  `replaced` and an optional `origin`; the rollback result gains `skipped`
  (list of `Referrer`); delivered resources gain `control_plane` `{url,
  config_set}` on `GET`, and `read-only` the same extension; `Status`
  gains the optional `control_plane` object; tunnelled event reads carry
  no evidence. The four gateway problem types (Tunnel rule 5) join the C3
  problem table and `openapi.yaml` as responses the gateway may add.
- **Open enums** (team 4, Rust and Go clients): `Origin`, revision
  `cause`, `changes[].operation`, `Status.control_plane.state` and
  `last_error.code` are open in generated types (the Go `Valid()` is never
  called on responses); new enums are open from their first release; the
  opened clients ship in a release before the first M5 `shriked`, and the
  upgrade guide says "upgrade `shrikectl` with or before `shriked`".
- **C4** (team 1): the block above (pointer in
  [daemon-config.md](daemon-config.md)); no change to reload.
- **C7:** none (no label time needed; upload reuses the export rule).
- **C8:** the metrics above.
- **C9** (team 5): an inactive drop-in
  `/usr/share/shrike/systemd/control-plane-link.conf` with `[Service]` and
  `IPAddressAllow=any` (CP addresses change behind its name; the resolver
  may be off loopback); snippet line 1 enables it. Enabling the link
  removes the daemon's IP filter, nothing else (the filter covers both
  directions: keep `api.listen` on loopback or narrow the drop-in). No
  `network-online.target` (it delays protection at boot; backoff covers a
  late network). Base unit unchanged; the `systemd-analyze security` gate
  covers it with and without the drop-in. `EPERM` on connect gives
  `egress_blocked`. Rows, removed on purge: token file (`shrike:shrike`
  0600), `/var/lib/shrike/control-plane/`, and the enabled drop-in unless
  it differs from the file the package ships (then it stays and a message says so).
- **Docs** (team 4; team 5 tests from `docs/` only): the snippet;
  narrowing `IPAddressAllow` (CP or proxy prefixes, resolver); proxy
  (`CONNECT` to the port, no auth, `ca_file`); sizing (artifacts of 50
  kept revisions plus events, `du state_dir/artifacts`); backups;
  decommissioning (revoke, then purge). Team 3: CP install path by M5.

## Sequences

### First enrolment

```text
operator   CP: create token T; run the snippet: drop-in, token file, control_plane.url, daemon-reload + restart
daemon     start: no credential for the origin -> secret S; credential.json pending {url, S, sha256(T)}
daemon  -> CP  POST /v1/enrol  Bearer T  {secret: S, name, labels, version, commit}
CP         T valid, uses left -> new instance 01JF..; store SHA-256(S); record the use
CP      -> daemon  201 {instance_id: 01JF..}
daemon     credential.json: pending becomes active with 01JF..
daemon  -> CP  GET /v1/link  Upgrade  Bearer 01JF...S  Sec-WebSocket-Protocol: shrike-link.1
daemon  -> CP  hello {instance_id, capabilities, revision: 3, delivery: null}
CP      -> daemon  hello_ack {events_cursor: null}
daemon  -> CP  status {...}; uploads every stored event from the oldest
operator   sudo shrikectl status --wait 60s -> control_plane.state: connected (exit 0)
```

### Config rollout with a validation failure

```text
operator   CP: config set prod-web v12 for env=prod; stage 1 = web-01
CP      -> daemon  config_offer {id: A, digest: sha256:c1.., config_sets: [prod-web v12]}
daemon  -> CP  GET bundles/sha256:c1.., GET artifacts/sha256:9f.. (80 MiB; space checked; verified)
daemon     validate with file and api resources: Policy "edge" references EngineConfig "crs-strict", absent
daemon  -> CP  config_result {reply_to: A, outcome: rejected, revision: 9, errors: [{path:
                 "/resources/1/resource/engines/0/config", kind: Policy, name: edge, message: ...}]}
CP         stage 1 failed -> rollout stops; shows the error; sha256:c1.. not offered again at revision 9
operator   CP: fixes the set -> v13; CP -> daemon config_offer {id: B, digest: sha256:d2..}
daemon     fetch (artifact held), validate, activate revision 10 (cause delivery)
daemon  -> CP  config_result {reply_to: B, outcome: activated, revision: 10}; status {revision: 10, ...}
CP         hold time passes without errors -> offers sha256:d2.. to the rest of env=prod
```

## Open points

1. **Roles and SSO** (spec 16.2): enforced by the control plane, outside
   this contract; product owner, before M5.
2. **Event privacy** (product owner): default above (C7 export evidence
   rule, full client address, since the control plane is the operator's
   infrastructure and central hostile marking needs it). To confirm, and
   to say whether a control plane not run by the operator changes it.
3. **Deviations** (product owner and architect):
   - spec 6.3 rule 2 (file wins): files and deliveries take names from
     api; file versus control plane is rejected. Also proposed for #60 R5;
   - spec 15.5: origin `control_plane`, not `control-plane`; token in a
     file, not the block; uploads drop all evidence but keep the address;
     labels flow one way;
   - spec 15.5 and 15.7 (answer unchanged): the tunnel differences above.
