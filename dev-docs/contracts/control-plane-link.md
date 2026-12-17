# C10 (draft): daemon to control plane link

Status: **draft** for M5 (plan item C10, issue #33). Owner: team 3.
Consumers: team 1 (implements the daemon side in `shriked`), team 4 (docs,
dashboard, provider through the gateway), team 5 (deployment tests). It
needs approval from those leads before it counts as a contract.

Spec 15.5 is the source. This page fixes how a `shriked` instance enrols
with `shrike-cp`, the transport and messages of the link, how configuration,
events and tunnelled API calls travel over it, the `control_plane` block of
`shriked.yaml`, and the planned changes to C3, C4 and C8 that come with it.
Resource shapes are C3 ([`admin-api/openapi.yaml`](admin-api/openapi.yaml)),
event records are C7 ([events.md](events.md)), configuration keys follow C4
([daemon-config.md](daemon-config.md)), metric names follow C8
([metrics.md](metrics.md)).

Points marked **(fixed)** were set by the team 3 lead; each carries its
reason. Everything else is this draft's proposal.

## Principles

1. **Never in the request path (fixed).** The link runs in its own task. No
   link state, message or failure can change or delay a verdict. An
   instance that cannot reach the control plane keeps serving its last
   configuration indefinitely. Reason: spec 15.5 and principle 4; the
   control plane is a management tool, not a dependency of traffic.
2. **Outbound only (fixed).** The daemon opens every connection; the
   control plane never connects to an instance. Reason: no inbound port on
   the WAF host, and it works behind NAT and firewalls (spec 15.5).
3. **One credential per instance.** Everything the daemon sends after
   enrolment is authenticated with it. Revoking it cuts the instance off
   and nothing else.
4. **Request data goes only to the configured control plane** (spec 12.2
   rule 2): to the origin in `control_plane.url`, over TLS that the daemon
   verified. The daemon follows no HTTP redirect on any link request, so a
   redirect cannot send the credential or events elsewhere.
5. **Bounded.** Every buffer, queue, message, batch and concurrent call of
   the link has a fixed limit (spec 6.1). The limits are in "Fixed limits".

## Transport

**(fixed)** One WebSocket (RFC 6455) over HTTPS to
`wss://<control plane>/v1/link`, port 443 unless the URL names another.
Control messages are JSON text frames. Bulk data (config set bundles,
artifacts, event batches, large tunnel responses) goes over plain HTTPS
requests to the same origin with the same credential, not through the
socket. Reason: the socket stays small, so a heartbeat never waits behind a
100 MiB model; bulk transfers are resumable (HTTP `Range`), bounded per
request, and can be retried on their own.

1. **TLS 1.3 only (fixed).** The control plane's certificate is verified
   against the system CA store, or only against the CAs in
   `control_plane.ca_file` when it is set (it replaces the system store, so
   a private CA does not widen trust). There is no option to turn TLS or
   verification off. Reason: the link carries configuration that decides
   what traffic passes, and request data.
2. **Proxies (fixed).** When the daemon's environment sets `HTTPS_PROXY`
   (or `https_proxy`), the daemon reaches the control plane through that
   HTTP proxy with `CONNECT host:port`; `NO_PROXY` is honoured. TLS runs
   end to end through the tunnel, so the proxy sees neither the credential
   nor the data. Proxy userinfo in the variable is sent as `Basic`
   `Proxy-Authorization`. Only `http://` proxy URLs are accepted. Reason:
   many WAF hosts reach the internet only through a proxy. See open point 3.
3. **Authentication.** Every request, the WebSocket upgrade included,
   carries `Authorization: Bearer <credential>`. Enrolment uses the
   enrolment token instead.
4. **Versioning.** The daemon offers the WebSocket subprotocols it speaks
   in `Sec-WebSocket-Protocol`, highest first (version 1:
   `shrike-link.1`). The control plane selects the highest it speaks. With
   no common version it refuses the upgrade with `426` and a problem
   `urn:shrike:problem:unsupported-link-version`; the daemon logs an error
   and retries hourly (an upgrade is needed, not a retry storm).
5. **Timeouts.** TCP, proxy, TLS and upgrade together: 10 s. `hello_ack`
   within 10 s of `hello`. The daemon sends a WebSocket ping every 15 s; a
   link that delivers no frame for 30 s is closed and reconnected. An
   HTTPS bulk request that makes no progress for 60 s is aborted.

### Why not gRPC

A bidirectional gRPC stream would give typed messages and flow control,
but:

- **dependencies**: `tonic`, `prost` and a code generator in the daemon, and
  protobuf tooling in every team, for about a dozen message types;
- **proxies**: gRPC needs HTTP/2 end to end. Corporate proxies, TLS
  inspecting middleboxes and many load balancers in front of a control
  plane downgrade or break it; WebSocket over HTTP/1.1 passes nearly all of
  them, and `CONNECT` covers the rest;
- **debuggability**: JSON frames can be read in a proxy log, with `websocat`,
  or in the control plane's debug log without a schema; the HTTPS bulk
  endpoints work with `curl`.

The JSON shapes reuse C3 schemas, so they are already specified and
generated for Rust and Go.

## Enrolment and the credential

**(fixed)** The operator gives the daemon `control_plane.url` and a
one-time enrolment token in a file (`control_plane.enrolment_token_file`),
so no secret lives in `shriked.yaml`. The daemon exchanges it once for a
per-instance credential stored under `state_dir`.

### Credential: a bearer secret generated by the daemon

The credential is `<instance id>.<secret>`: the instance id is a ULID the
control plane assigns (canonical upper case), the secret is 256 random bits
from the operating system, base64url without padding (43 characters). The
control plane stores only `SHA-256(secret)` and compares in constant time.
A plain hash is enough because the secret has full entropy.

**The daemon generates the secret**, not the control plane. It is written
to `state_dir` before it is sent, so a lost enrolment response can be
retried (rule 4 below), and the plain secret never exists on the control
plane's disk.

**Why not mTLS with a client certificate issued by the control plane.**
mTLS proves possession of a key that never leaves the host, which is
stronger than a bearer secret. It was not chosen because:

- the control plane would run a CA: issuing, renewing before expiry, and
  revocation lists, which is more moving parts than a hashed secret
  (principle 1);
- control planes are commonly deployed behind a TLS-terminating load
  balancer or Kubernetes ingress, where the client certificate is lost or
  must be forwarded in a header the control plane then has to trust;
- the bearer model is already the local API's model (spec 7.1), so team 1
  and the docs have one mechanism to explain.

The residual risk is a stolen secret from `state_dir`, which is mode 0700
and owned by `shrike` (spec 12.1); rotation and revocation below limit its
life. mTLS can be added later as a new capability without breaking
version 1.

### Rules

1. **Files.** `state_dir/control-plane/credential.json` holds
   `{url, instance_id, secret, enrolled_at}`, mode 0600, written to a
   temporary file, `fsync`ed and renamed. The credential is bound to the
   `url` it was issued by: if `control_plane.url` names another origin, the
   stored credential is never sent there; the daemon enrols again with the
   token (rule 6).
2. **When the daemon enrols.** Only when it has no usable credential. It
   then reads the token file (first line, trailing whitespace removed, at
   most 512 bytes of printable ASCII). No credential and no token file: the
   daemon logs an error naming the file, keeps serving, and tries again
   hourly and at the next start.
3. **The request.** `POST /v1/enrol` with
   `Authorization: Bearer <enrolment token>` and the body
   `{secret, name, labels, version, commit}` (`instance.name`,
   `instance.labels`, daemon version). The answer is `201`
   `{instance_id}`. The daemon then writes `credential.json` and opens the
   link.
4. **Idempotent retry.** The secret is generated and stored (as
   `credential.pending.json`) before the request is sent. If the answer is
   lost, the daemon repeats the request with the same token and secret; the
   control plane answers `201` with the same instance id when the secret's
   hash matches the one that used the token, and `401` otherwise.
5. **The token (fixed, enforced by the control plane).** Single use,
   expires (default 24 h, at most 7 days), and the control plane records
   and shows which instance used it, when, and from which address. A token
   may be created for an existing instance id, so that re-enrolment keeps
   the instance's history; otherwise enrolment creates a new instance. An
   invalid, expired or used token is `401` with a `detail` saying which;
   the daemon logs the detail (at most 512 bytes) and retries hourly.
6. **Re-enrolment.** Needed when the credential is lost, rejected, or the
   URL changed. The operator writes a new token to the token file and
   restarts the daemon (or waits for the hourly retry). The daemon cannot
   delete the token file (it lives under `/etc`); the operator guide says to
   remove it after enrolment.
7. **Rotation.** Started by the control plane (its policy, for example
   every 90 days, or an operator action):
   1. the control plane sends `rotate_credential`;
   2. the daemon generates a new secret, writes it to
      `credential.next.json`, and answers `credential` with it;
   3. the control plane stores the new hash beside the current one and
      answers `credential_ack`;
   4. the daemon renames `credential.next.json` over `credential.json` and
      uses the new secret from then on;
   5. the control plane accepts both secrets until the new one is first
      used, then deletes the old hash. A pending hash never used is dropped
      after 24 h or at the next rotation.

   If the link breaks before step 4, the daemon deletes
   `credential.next.json` and keeps the old secret, which is still valid.
8. **Revocation.** Deleting or disabling the instance on the control plane
   deletes its hash. An open link is closed with code `4001`; every later
   request gets `401`.
9. **A rejected credential (fixed).** On `401` or close code `4001` the
   daemon stops retrying fast: it logs one error ("control plane
   `<origin>` rejected this instance's credential; enrol it again"), sets
   `shrike_control_plane_connected` to 0, keeps serving its configuration,
   and tries again once an hour (a control plane restored from a backup may
   accept it again). It does not delete the credential.
10. **Cloned hosts.** A VM image or copy of `state_dir` copies the
    credential. Two daemons with one credential supersede each other's link
    (close code `4002`); the control plane shows the instance as flapping,
    and the docs tell operators to re-enrol clones.

## Messages

**(fixed)** Every message is one JSON object in one text frame:

```json
{"type": "heartbeat", "id": "01JF8Z3W5V9Q4H2N6M7K8P0R1S", "reply_to": null, "body": {}}
```

- `type`: a name from the table below. `id`: a ULID, unique per sender and
  connection. `reply_to`: the `id` of the request this answers, else
  absent or `null`. `body`: the type's object.
- Receivers ignore unknown fields. A message of an unknown `type` is
  answered with `error` (`code: unsupported`), and the link stays up.
  Senders use only types the peer announced in its capabilities.
- At most 2 MiB per message; a larger one closes the link with code `1009`.
- Bytes that may not be UTF-8 use `_base64` fields (conventions,
  "Binary data").

| Type | From | Kind | Body |
| --- | --- | --- | --- |
| `hello` | daemon | first message | `instance_id`, `name`, `labels`, `version`, `commit`, `capabilities`, `revision`, `delivery` (digest of the active delivered bundle, or `null`), `events_cursor` |
| `hello_ack` | CP | reply to `hello` | `instance_id`, `capabilities`, `events_cursor` (the CP's, or `null`), `time` |
| `heartbeat` | daemon | notice, every 15 s and right after each activation | `time`, `status` (the C3 `Status` body of `GET /v1/status`), `link`: `{delivery, events_cursor, events_pending}` |
| `config_offer` | CP | request | `digest` (`sha256:<hex>` of the bundle), `size_bytes`, `config_sets` (`[{name, version}]`), `dry_run` |
| `config_result` | daemon | reply to `config_offer` | `outcome` (below), `revision`, `replaced`, `errors` (C3 `validation-failed` items) |
| `event_label` | either | request | `id` (event), `label`, `labelled_at` |
| `event_label_ack` | either | reply | `outcome`: `applied`, `older` (a newer label is kept), `not_found` |
| `events_resync` | CP | notice | `events_cursor`: upload again from here |
| `api_request` | CP | request | below |
| `api_response` | daemon | reply | below |
| `rotate_credential` | CP | request | `{}` |
| `credential` | daemon | reply | `secret` |
| `credential_ack` | CP | reply | `{}` |
| `error` | either | reply | `code` (`unsupported`, `bad_request`, `busy`, `internal`), `message` |

Capabilities in version 1: `config`, `events`, `labels`, `api`. A daemon
with `control_plane.api: false` does not announce `api`.

### Hello and liveness

1. The daemon sends `hello` first; anything else first closes the link
   (`4003`). The control plane answers `hello_ack`, then sends a
   `config_offer` if the instance's desired bundle differs from `delivery`,
   and any `event_label` it holds for the instance.
2. **Liveness rule (fixed interval 15 s).** The control plane shows an
   instance `online` while its link is open. A link with no `heartbeat` for
   45 s (three intervals) is closed by the control plane with `4008`, and
   the instance is `offline` from then. The control plane keeps the last
   heartbeat and shows `last_seen_at` and the clock offset between the
   heartbeat's `time` and its own.
3. A newer link for the same instance replaces the older one, which is
   closed with `4002`.

### Close codes

| Code | Sent by | Meaning | Daemon's reaction |
| --- | --- | --- | --- |
| `1000` | either | Normal close | reconnect with backoff |
| `1001` | either | Going away: daemon stopping, control plane restarting | reconnect with backoff |
| `1009` | either | Message over 2 MiB | reconnect with backoff, log error |
| `4001` | CP | Credential rejected or revoked | rule 9 above: hourly |
| `4002` | CP | Superseded by a newer link of this instance | reconnect with backoff, log warn |
| `4003` | either | Protocol error (bad first message, malformed JSON, broken envelope) | reconnect with backoff, log error |
| `4008` | CP | No heartbeat for 45 s | reconnect with backoff |

The close reason text is at most 123 bytes and is logged. Unknown codes are
handled like `1000`.

## Configuration delivery

A **bundle** is what the control plane delivers: the complete set of
control-plane resources and artifacts for one instance. When several
config sets select an instance, the control plane merges them into one
bundle and resolves their conflicts; the daemon never merges. Staged
rollout (fixed) is the control plane's business: the daemon only sees
offers.

```json
{
  "format": "shrike-bundle",
  "format_version": 1,
  "config_sets": [{"name": "prod-web", "version": 12}],
  "resources": [{"kind": "Policy", "name": "edge", "...": "C3 Resource"}],
  "artifacts": [{"ref": "sha256:<hex>", "size_bytes": 52428800}]
}
```

1. **Fetch.** On `config_offer` the daemon fetches
   `GET /v1/link/bundles/<digest>` (at most 4 MiB, the C4 limit for a
   YAML file) and checks its SHA-256 against the digest. Then it fetches
   every `sha256:` artifact it does not already hold from
   `GET /v1/link/artifacts/<ref>`, streaming to a temporary file under
   `state_dir/artifacts/`, resuming with `Range` after a break, verifying
   the digest, and renaming. An artifact is at most 256 MiB (the C3 upload
   limit). `builtin:` references need no fetch.
2. **Validate exactly as spec 6.3 (fixed).** The bundle's resources replace
   all control-plane resources as one change set, validated together with
   the file and api resources: references resolve, every engine config
   builds. Only then it is activated, atomically, as one revision with
   cause `delivery`. Any failure leaves the running configuration as it
   was.
3. **Result.** `config_result.outcome` is one of:

   | Outcome | Meaning | Control plane does |
   | --- | --- | --- |
   | `activated` | New revision `revision` is active | marks the instance done |
   | `unchanged` | The bundle is already active, or activating it changes nothing; `revision` is the active one | marks the instance done |
   | `valid` | Answer to `dry_run: true`: it would activate | nothing changes on the instance |
   | `rejected` | Validation failed; `errors` lists every failure (C3 `validation-failed` items, `path` a JSON pointer into the bundle) | shows the errors; does not offer the same digest again |
   | `failed` | Fetch, digest or disk error; `errors` holds one item | may offer again |
   | `superseded` | A newer offer arrived before this one finished | waits for the newer result |

   `replaced` lists api-origin resources the activation took over (rule 4).
4. **One offer at a time.** A new offer cancels the one in progress, whose
   fetch stops and which is answered `superseded`. A link break abandons
   the offer; the control plane offers again after the next `hello`.
5. **State.** `state_dir/control-plane/delivery.json` records the digest
   and config sets of the active bundle, so `hello` can report them after a
   restart. At start, control-plane resources come from the newest
   revision, like api resources (`dev-docs/daemon.md`).
6. **Artifacts.** Fetched artifacts live with uploaded ones and follow
   spec 6.6. The daemon deletes an artifact it fetched once no kept
   revision and no offer in progress references it, so the store is
   bounded by the 50 kept revisions.

### Origins, precedence and clashes (fixed: origin `control-plane`)

Delivered resources have origin `control-plane` and are read-only locally,
like file resources. Names stay unique per kind across all three origins.

1. **Local writes.** `PUT`, `PATCH` or `DELETE` of a control-plane resource
   returns `409 read-only`, whose `detail` names the control plane and the
   config set (`Policy "edge" is managed by the control plane
   https://cp.example.com (config set "prod-web"); change it there`) and
   whose extension member `control_plane` carries `{url, config_sets}`. A
   `PUT` that would create a resource under a name the control plane owns
   gets the same answer.
2. **Local rollback** (spec 6.5) restores api resources only; the
   control-plane resources stay as delivered. A rollback that would bring
   back an api resource under a name the control plane now owns is
   rejected with `422`, naming the clash. The control plane rolls back by
   offering an earlier bundle.
3. **File and control plane: rejected both ways.** A delivery that names a
   resource defined in a file is `rejected` (the error names the file). A
   reload or start that brings a file resource under a control-plane name
   is rejected like any invalid change (at start the newest revision runs,
   `dev-docs/daemon.md`). Reason: a file is root's explicit local intent,
   the control plane is central intent; neither may silently override the
   other.
4. **Control plane over api: the delivery takes the name.** An api
   resource with the name of a delivered one is replaced by it and listed
   in `replaced`; its old content stays in the kept revisions. Reason: the
   three defaults are api-origin (C3 README point 1), so every fresh
   instance has Site `default`, and a config set that defines Site
   `default` would otherwise be rejected everywhere.
5. **References cross origins.** An api exception (for example one created
   by labelling) may reference a delivered Site. A delivery that removes a
   resource an api or file resource references is `rejected`, naming the
   referrer.
6. **File and api** are not changed by this contract. Issue #60 item R5
   records that today a file silently replaces an api resource; rule 3's
   "reject the change that introduces the clash" is the answer this draft
   recommends for R5 too, so all three origins follow one rule.

### Unassigned, gone, detached

1. **Unassigned.** When no config set selects an instance any more, the
   control plane offers nothing, and the instance keeps its delivered
   resources. To remove them centrally, an operator assigns an empty config
   set, which delivers an empty bundle.
2. **Control plane gone.** The link retries forever with backoff; the
   instance serves its last configuration.
3. **Detach (explicit and local).** The operator removes the
   `control_plane` block and restarts; the daemon keeps the delivered
   resources and logs a warning at every start naming how many there are
   and the command that removes them. `POST /v1/control-plane/detach`
   (planned C3 addition, wrapped by `shrikectl control-plane detach`)
   removes every control-plane resource in one revision with cause
   `detach`, and deletes the credential, the cursor and `delivery.json`.
   It is refused with `409` while a `control_plane` block is configured, is
   validated like any change (it fails, naming the referrer, while an api
   resource references a delivered one), and is not reachable through the
   tunnel.

## Event upload

**(fixed)** Events go to the control plane as C7 records exactly as stored,
already redacted under the instance's own settings: what
`GET /v1/events/{id}` returns.

1. **Order and cursor.** The daemon uploads events in commit order
   (`stored_at`, then `id`; C7). The cursor is the last uploaded pair,
   written as `<stored_at in ms>-<id>`, persisted in
   `state_dir/control-plane/events-cursor` (temporary file and rename)
   after the control plane accepted the batch. The writer's commit times
   only grow (C7), so a batch committed later always sorts after the
   cursor.
2. **Which cursor.** After `hello_ack` the daemon starts from the smaller
   of its own cursor and the control plane's. A control plane restored
   from an older backup therefore gets the events again (deduplicated),
   never a gap. `events_resync` moves the cursor back on request.
3. **Batches.** `POST /v1/link/events`, `Content-Type:
   application/x-ndjson`, `Content-Encoding: gzip`: one compact C3 `Event`
   per line. At most 1000 events and 8 MiB before compression per batch,
   one batch in flight, at most 5 batches per second. The response is
   `200 {events_cursor, accepted, duplicates}`. `429` and `503` are
   honoured with `Retry-After`; other errors back off like the link.
4. **At least once.** A batch whose answer is lost is sent again. The
   control plane deduplicates by event `id` within the instance.
5. **Labels.** A label is part of the record at upload. Later label
   changes travel as `event_label` in either direction; the later
   `labelled_at` wins on both sides. A label pushed by the control plane
   sets the label only: it never creates exceptions on the instance
   (exceptions reach instances as config sets). An event retention has
   deleted answers `not_found`; the control plane keeps its label.
6. **Retention unchanged.** Uploading neither deletes nor keeps events
   locally; the local store's size and age bounds (C4, C7) apply as
   before. Events retention deleted before they were uploaded are never
   uploaded; the backlog after an outage is therefore bounded by the local
   store. `heartbeat.link.events_pending` (events after the cursor) lets the
   control plane show the lag.
7. **Reads.** The link reads through the store's read interface, in
   chunks, like the export (C7), never through the writer, so upload
   cannot stall event writing.
8. Events with the flag `unredacted` (`events.redaction: none`, lab and
   honeypot instances) are uploaded as stored, flag included.

## Tunnelled API calls (gateway)

**(fixed)** The control plane's gateway serves
`/v1/instances/{id}/api/<rest>` by sending `api_request` over the link. The
daemon runs the call against its own local API handler in process, not over
loopback HTTP, and returns the answer unchanged.

`api_request` body: `method`, `path` (`/v1/...` with the query string),
`headers` (only `Content-Type`, `Accept`, `If-Match`, `If-None-Match`),
`body_base64` (at most 1 MiB, the C3 JSON body limit), `caller` (who called
the gateway, at most 256 bytes, for the daemon's log only).

`api_response` body: `status`, `headers` (only `Content-Type`, `ETag`,
`Location`, `Retry-After`), and either `body_base64` (up to 1 MiB) or
`body_upload: {size_bytes, sha256}`, when the daemon has put a larger body
(up to 16 MiB) to `PUT /v1/link/calls/<request id>/body`.

1. **Authorization.** The link authenticates the control plane; the call
   runs as an authenticated local API call. The token check, the
   failed-authentication rate limit and the `Origin` and `Host` checks
   (C3), which defend against local processes and browsers, do not apply.
   Who may call the gateway is the control plane's decision (open
   point 1).
2. **Paths.** `<rest>` must start with `v1/`; `/healthz` and `/metrics`
   are therefore not reachable (metrics are scraped locally; health is in
   the heartbeat). `/v1/control-plane/*` is refused with `403`: detaching
   is local only. `POST /v1/artifacts` works up to the 1 MiB body limit
   only; larger artifacts reach instances as config set artifacts.
3. **Limits.** At most 4 calls run at once; a fifth is answered `error
   busy` (the gateway returns `503`). The daemon answers within 30 s or
   sends `error internal`; the gateway waits at most 35 s and then returns
   `504`. A response body over 16 MiB is not sent (`error internal`,
   gateway `502`).
4. **Logging.** Every tunnelled write (`PUT`, `PATCH`, `POST`, `DELETE`) is
   logged at `info` with method, path, `caller` and status, never the body.
5. **Off switch (fixed: `control_plane.api`, default `true`).** With
   `false`, the daemon does not announce `api` and answers every
   `api_request` with `error unsupported` (gateway `403`). Default on
   because the gateway is how the dashboard and the provider manage an
   instance (spec 15.5, 15.7), and the control plane can already replace
   every delivered resource, so the tunnel adds little power over the
   instance. Operators who want delivery without remote reads of events
   turn it off.

## Reconnect, logs and metrics

**Backoff (fixed).** Exponential with full jitter: before attempt `n`
(from 0), wait a random time from 0 to `min(60 s, 1 s × 2^n)`. `n` resets
once a link has stayed up for 60 s. The first attempt after start waits a
random 0 to 1 s, so a fleet restarted at once does not arrive at once. A
rejected credential (`401`, `4001`) and an unsupported version (`426`)
switch to one attempt per hour.

**Logs** (conventions, "Logs"). `info`: enrolled (instance id), link up
(control plane origin, link version), delivery activated (config sets,
revision), credential rotated. `warn`: link down with the reason, the first
time and then at most once a minute while it stays down; superseded.
`error`: credential or enrolment token rejected, unsupported version,
delivery rejected (first error and the count), certificate verification
failed (the error, never certificate contents). Never logged: the
credential, the enrolment token, event contents, tunnel bodies.

**Metrics** (planned additions to C8; no label comes from the control
plane's free text):

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `shrike_control_plane_connected` | gauge | none | 1 while the link is up (after `hello_ack`). Alert on 0 for long. |
| `shrike_control_plane_connects_total` | counter | `result`: `ok`, `network`, `tls`, `proxy`, `rejected`, `version`, `protocol` | Connection attempts by outcome. |
| `shrike_control_plane_last_contact_timestamp_seconds` | gauge | none | When the daemon last received a frame from the control plane. |
| `shrike_control_plane_deliveries_total` | counter | `outcome`: the `config_result` outcomes | Offers answered. |
| `shrike_control_plane_events_uploaded_total` | counter | none | Events the control plane accepted (duplicates included). |
| `shrike_control_plane_events_pending` | gauge | none | Events after the upload cursor, updated every 15 s. |
| `shrike_control_plane_api_calls_total` | counter | `result`: `ok`, `busy`, `refused`, `timeout`, `too_large` | Tunnelled calls; `ok` is any status from the local handler. |

## `shriked.yaml`: the `control_plane` block

Absent block (the default): no link, nothing outbound, as in the MVP
(spec 6.1). The block's keys, in the C4 style:

| Key | Default | Rule |
| --- | --- | --- |
| `control_plane` | `null` | an object; `null` or absent means no link |
| `control_plane.url` | none: required when the block is present, because it identifies the control plane (like `name` in resources) | `https://host` or `https://host:port`; no path, query, fragment or userinfo |
| `control_plane.enrolment_token_file` | `/etc/shrike/enrolment-token` | absolute path; read only while the instance has no usable credential |
| `control_plane.ca_file` | `null` | absolute path to PEM CA certificates; when set, only these are trusted |
| `control_plane.api` | `true` | `false` turns the tunnel off |

The link's state lives in `state_dir/control-plane/` (directory 0700,
files 0600): `credential.json`, the transient `credential.pending.json`
and `credential.next.json`, `delivery.json`, `events-cursor`.

## Fixed limits

| Limit | Value |
| --- | --- |
| Connect, proxy, TLS and upgrade | 10 s |
| `hello_ack` after `hello` | 10 s |
| Heartbeat interval; CP closes after silence of | 15 s; 45 s |
| WebSocket ping interval; daemon closes after silence of | 15 s; 30 s |
| Message size | 2 MiB |
| Outbound message queue in the daemon | 64 messages; heartbeats are dropped first when full |
| Backoff | 1 s to 60 s, full jitter; hourly after a rejection |
| Bundle size | 4 MiB |
| Artifact size | 256 MiB |
| Event batch | 1000 events or 8 MiB uncompressed; one in flight; at most 5 per second |
| Tunnel | 4 concurrent calls; request body 1 MiB; response body 16 MiB (inline up to 1 MiB); 30 s |
| HTTPS bulk request without progress | 60 s |

## Versioning

1. The link version is the WebSocket subprotocol (`shrike-link.<n>`).
   Within a version, new message types, fields, outcomes and close codes
   are additive: receivers ignore unknown fields, answer unknown types with
   `error unsupported`, and treat unknown outcomes as `failed` and unknown
   close codes as `1000`. New behaviour is announced as a capability.
   Anything else needs a new version.
2. A control plane release speaks the link versions of every daemon
   release it supports, at least the current and the previous one, so
   operators upgrade the control plane first, then instances in any order.
3. The bundle has its own `format_version`; the HTTPS endpoints are under
   `/v1/`, and `/v1/enrol` is frozen across link versions.

## Planned changes to other contracts

Not made in this pull request; each lands with M5 through its owner's
process.

- **C3** (all additive in responses, so they stay in `/v1`):
  - `Origin` gains `control-plane` (open point 2);
  - `RevisionSummary.cause` gains `delivery` and `detach`;
  - the `read-only` problem gains the extension member `control_plane`
    (`{url, config_sets}`);
  - `Status` gains an optional `control_plane` object: origin, instance id,
    `connected`, `last_contact_at`, delivered config sets, events pending;
  - new operation `POST /v1/control-plane/detach` (`409` while the block
    is configured);
  - the gateway's own problem types (`instance-offline`, `busy`,
    `timeout`) belong to the control plane API, written beside C3 in M5.
- **C4:** the `control_plane` block above (a pointer is in
  [daemon-config.md](daemon-config.md)).
- **C8:** the metrics above.

## Sequences

### First enrolment

```text
operator   CP: create enrolment token T (24 h); write T to /etc/shrike/enrolment-token
operator   shriked.yaml: control_plane.url: https://cp.example.com; restart shriked
daemon     no credential.json -> generate secret S, write credential.pending.json
daemon  -> CP  POST /v1/enrol  Bearer T  {secret: S, name, labels, version, commit}
CP         T valid and unused -> new instance 01JF..; store SHA-256(S); mark T used by 01JF..
CP      -> daemon  201 {instance_id: 01JF..}
daemon     write credential.json {url, instance_id, secret S}; delete pending file
daemon  -> CP  GET /v1/link  Upgrade  Bearer 01JF...S  Sec-WebSocket-Protocol: shrike-link.1
daemon  -> CP  hello {instance_id, name, labels, capabilities, revision: 3, delivery: null, events_cursor: null}
CP      -> daemon  hello_ack {events_cursor: null}
daemon  -> CP  heartbeat {status}            (every 15 s from now)
daemon     starts event upload from the oldest stored event
```

### Normal reconnect

```text
CP         restarts; closes links with 1001
daemon     shrike_control_plane_connected 0; warn "control plane link down: going away"
daemon     wait random(0, 1 s); connect fails (CP still starting); wait random(0, 2 s); ...
daemon  -> CP  GET /v1/link  Upgrade  Bearer 01JF...S
daemon  -> CP  hello {revision: 9, delivery: sha256:ab.., events_cursor: 1734..-01JG..}
CP      -> daemon  hello_ack {events_cursor: 1734..-01JG..}
CP         desired bundle is sha256:ab.. -> no offer
daemon     resumes event upload from the cursor; heartbeats
```

### Config set rollout to one instance, with a validation failure

```text
operator   CP: config set prod-web version 12, assigned to env=prod; stage 1 = web-01
CP      -> daemon  config_offer {id: A, digest: sha256:c1.., config_sets: [prod-web v12], dry_run: false}
daemon  -> CP  GET /v1/link/bundles/sha256:c1..       (digest verified)
daemon  -> CP  GET /v1/link/artifacts/sha256:9f..     (model, 80 MiB, Range-resumed, verified)
daemon     validate with file and api resources: Policy "edge" references EngineConfig "crs-strict", which is not in the bundle
daemon  -> CP  config_result {reply_to: A, outcome: rejected, revision: 9,
                 errors: [{path: "/resources/1/engines/0/config", kind: Policy, name: edge,
                           message: "EngineConfig \"crs-strict\" does not exist"}]}
CP         stage 1 failed -> rollout stops; shows the error; instance still on revision 9
operator   CP: fixes the set -> version 13
CP      -> daemon  config_offer {id: B, digest: sha256:d2..}
daemon     fetch (artifact already held), validate, activate revision 10 (cause delivery)
daemon  -> CP  config_result {reply_to: B, outcome: activated, revision: 10, replaced: []}
daemon  -> CP  heartbeat {status: {revision: 10, engines: [...]}}
CP         hold time without errors passes -> offers sha256:d2.. to the rest of env=prod
```

### Event upload after a 6 h outage

```text
CP         unreachable for 6 h; instance serves revision 10; events keep being stored
daemon     backoff 1, 2, 4 ... 60 s; warn once a minute; events_pending grows to 180000
daemon  -> CP  hello {events_cursor: C0}; hello_ack {events_cursor: C0}
loop       daemon reads 1000 events after the cursor (one read chunk)
daemon  -> CP  POST /v1/link/events  (gzip NDJSON, 1000 events, < 8 MiB raw)
CP      -> daemon  200 {events_cursor: C1, accepted: 1000, duplicates: 0}
daemon     persist C1; next batch; at most 5 per second -> backlog gone in about 36 s
           (link drops at C57: the batch after C57 is sent again after reconnect; CP counts duplicates)
           (events retention deleted during the outage were never uploaded; the store bounds the backlog)
```

### A gateway call

```text
client  -> CP  PATCH /v1/instances/01JF../api/v1/policies/edge/engines/ml-default  {"mode":"block"}  If-Match: "e1"
CP         authenticates the client (token or SSO); instance online, api capability present
CP      -> daemon  api_request {id: R, method: PATCH, path: /v1/policies/edge/engines/ml-default,
                    headers: {Content-Type, If-Match: "e1"}, body_base64, caller: "token:ci-deploy"}
daemon     local API handler in process: Policy "edge" has origin api -> applied, revision 11
daemon     log info: tunnelled PATCH /v1/policies/edge/engines/ml-default caller token:ci-deploy status 200
daemon  -> CP  api_response {reply_to: R, status: 200, headers: {Content-Type, ETag: "e2"}, body_base64}
CP      -> client  200, the same headers and body
           (had "edge" been delivered: 409 read-only naming the control plane, relayed unchanged)
```

## Open points

For the product owner, and for the leads where noted.

1. **Roles and single sign-on (spec 16.2, needed before M5).** The link and
   the daemon know no callers: the daemon trusts the control plane fully,
   and `caller` is for logs only. Any role (a read-only role beside the
   full one is the usual minimum) and SSO are enforced by the control plane
   in front of the gateway and its fleet endpoints. The PO needs to decide
   whether roles exist and which; this contract does not change either way.
2. **`control-plane` or `control_plane`.** Spec 15.5 and the lead's design
   say `control-plane`; the conventions require enum values in
   `snake_case`, and the C3 README already lists this as open. This draft
   writes `control-plane` as instructed; I recommend `control_plane`, which
   also matches the config block and the metric names. The new revision
   causes (`delivery`, `detach`) avoid the question.
3. **`HTTPS_PROXY` versus the conventions.** The conventions say the daemon
   reads no environment variable except `NOTIFY_SOCKET`. Honouring
   `HTTPS_PROXY` breaks that rule, and under systemd it is set through a
   unit override rather than in `shriked.yaml`. The alternative is a key,
   `control_plane.proxy` (default `null`). Team 4 (conventions) and the
   lead to choose; the transport is the same either way.
4. **Clash rules change spec 6.3 rule 2.** Spec 6.3 says the file wins a
   name clash. This draft rejects a clash between file and control plane
   in both directions and lets the control plane take a name from an api
   resource (reasons above). Needs the architect and the PO (spec 14.4),
   and the team 1 lead for the matching answer to #60 R5.
5. **"Labels set centrally" was read as event labels.** Spec 15.5 says
   "labels set centrally are pushed back to the instance" in its Events
   paragraph, so `event_label` carries event labels. Instance labels stay
   in `shriked.yaml` (spec 7.3.7: nothing remote changes that file); the
   control plane may keep its own extra labels for selectors, on its side
   only. If the lead meant instance labels pushed to the daemon, that
   needs a decision on which source wins and a C4 change.
6. **What uploaded events contain.** "As stored" includes full client
   addresses and the evidence windows of redacted fields, which C7 product
   owner decisions 1 and 4 keep out of exports. The CP is the operator's
   own infrastructure and its API is like the local one, so this draft
   uploads them; the CP must then apply the C7 export rules when it exports
   a labelled set for training. The PO to confirm, and to say whether an
   operator may keep events local while linked (a key such as
   `control_plane.events`, left out here as an unrequested knob).
7. **Detach removes; it could adopt instead.** Removing delivered resources
   may leave an instance without a `default` Site, which allows every
   request (spec 6.3 rule 4). Turning them into api resources keeps
   protection and hands ownership to the local operator. This draft
   follows the lead's "removes" and logs a warning when the result has no
   `default` Site.
8. **A required key inside an optional block.** The conventions say a
   missing key means its default, with no "required unless".
   `control_plane.url` has no sensible default; this draft treats it like
   an identifying field. Team 4 to confirm.
9. **Tunnel response cap.** The local API has no response size limit;
   16 MiB covers an 8 MiB event page and every realistic revision. A larger
   answer fails at the gateway with `502`.
