# C10 (draft): daemon to control plane link

Status: **draft** for M5 (C10, issue #33), revision 2 after review round
1 (PR #163). Owner: team 3. Consumers: team 1 (daemon side), team 4 (docs,
dashboard, provider), team 5 (packaging, deployment tests); a contract once
their leads approve it.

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
   Failure tests (spec 11.2 style), each with traffic still served: control
   plane down; black-holed (SYN drop); slow-drip bulk responses;
   maximum-size frames back to back; proxy refusing; certificate failure;
   disk full during an artifact fetch.
2. **Outbound only**: the control plane never connects to an instance.
3. **One credential per instance**; revoking it cuts off that instance only.
4. **Data goes only to the configured control plane** (spec 12.2 rule 2)
   over TLS the daemon verified. No redirect is followed: a 3xx is an error.
5. **Bounded.** Every queue, message, batch and concurrent call has a limit,
   and the link has one memory bound ("Limits").
6. **Delivered configuration cannot run code.** Nothing deliverable may make
   the daemon execute code, open a connection or read a file outside its
   artifact stores (spec 12.1); engines enforce this for their config (for
   ModSecurity from M3: no `Include`, `exec`, `SecRemoteRules`,
   `@pmFromFile` outside the store). A compromised control plane can change
   WAF policy everywhere; it cannot get a shell.

## Transport

1. **One WebSocket** (RFC 6455) to `wss://<host>[:port]/v1/link` carries
   JSON control messages. Bulk data (bundles, artifacts, event batches,
   large tunnel bodies) goes over HTTPS to the same origin.
2. **TLS 1.3 only**, verified against the system CA store or only against
   `control_plane.ca_file` when set; the name checked is the host of
   `control_plane.url` (an IP SAN for an IP literal). It cannot be turned
   off.
3. **Proxy.** With `control_plane.proxy` set, connections use `CONNECT`
   through it, TLS end to end. No proxy authentication in v1; no
   environment variable (`HTTPS_PROXY`, `NO_PROXY`) is read.
4. **Authentication.** Every request, the upgrade included, carries
   `Authorization: Bearer <instance id>.<secret>`; enrolment carries the
   enrolment token.
5. **WebSocket.** No extensions (no `permessage-deflate`). The message
   limit applies to each frame and to the reassembled message before
   buffering; over it, the link closes with `1009`.
6. **Versions.** The daemon offers `Sec-WebSocket-Protocol` values highest
   first (`shrike-link.1`); the control plane picks the highest it speaks
   or answers `426` `unsupported-link-version` (daemon retries hourly). A
   `503` on the upgrade is honoured with its `Retry-After`.

## Enrolment and the credential

1. **Token.** The control plane (UI or API) creates it and returns a
   ready-to-paste snippet: write the token file, `systemctl reload
   shriked`, `shrikectl status`. Format `shrk_enrol_` plus CSPRNG
   base64url (the prefix lets secret scanners find it); the control plane
   stores its hash only. Single use, expiring; the control plane records
   which instance used it, when and from where. Failed enrolments are rate
   limited per source address.
2. **Token file** `control_plane.enrolment_token_file`: `shrike:shrike`
   0600 (C9: nothing secret is readable by group `shrike`). The daemon
   refuses one readable by group or others, with an error naming the
   `chown` and `chmod` to run, and reads its first line, trailing
   whitespace removed. A used token file may stay: it is spent.
3. **Secret.** The daemon generates a random secret (shape: `openapi.yaml`
   `EnrolRequest`). The control plane stores `SHA-256(secret)` only and
   compares in constant time.
4. **When the daemon enrols.** At start, at every reload (`SIGHUP`,
   `POST /v1/reload`) and on the hourly retry it reads the token file, and
   enrols when it has no credential for the configured origin or the file
   holds another token than the one its credential came from
   (`token_sha256`). A mistyped token, a clone and a rejected credential
   are all fixed the same way: write a new token, `systemctl reload
   shriked`. No credential and no token file: an error naming the file,
   state `enrol_failed`, hourly retry. Traffic is served throughout.
5. **The request.** The daemon first writes `credential.json` with
   `instance_id: null`, the secret and `token_sha256`, then calls
   `POST /v1/enrol` and rewrites the file with the returned id. A lost
   answer (or a pending file at start) is retried with the same token and
   secret and gets the same id; a new token gets a new secret.
6. **Answers.** `400` (malformed), `401` `enrolment-rejected` with
   `reason`, `429` with `Retry-After`: the daemon logs the detail, sets
   `enrol_failed` and `last_error`, and retries hourly.
7. **Re-enrolment** with a token created for an existing instance keeps
   its history; the control plane replaces the old hash (revoking the old
   credential) and closes its open link with `4001`.
8. **Revocation.** Disabling or deleting the instance deletes its hash: an
   open link is closed with `4001`, later requests get `401`.
9. **Rejected credential** (`401`, `4001`): one error log, state
   `credential_rejected`, serving continues, the credential is kept (a
   control plane restored from backup may accept it) and retried hourly.
10. **Origin binding.** The credential is sent only to the origin it was
    issued for (scheme, lowercased host, explicit port). A changed
    `control_plane.url` needs a new token, and resets `delivery.json`. The
    operator guide says to choose a stable control plane host name before
    enrolling: renaming it re-enrols the fleet.
11. **Clones.** A copied `state_dir` copies the credential; each new link
    supersedes the other (`4002`). Past the supersede limit the control
    plane marks the instance `conflict` and closes both links with `4009`;
    the daemon sets `conflict` and retries hourly. The operator enrols the
    clone with a token for a new instance; `conflict` ends once a window
    passes without a supersede. (No rotation in v1: re-enrol instead.)

## Messages

Every message is one JSON text frame `{type, id, reply_to, body}`
(`Envelope`, plus one `*Message` schema per type); `id` is a ULID unique
per sender and connection. Receivers ignore unknown fields and answer an
unknown `type` with `error` `unsupported`.

| Type | From | Answer | Purpose |
| --- | --- | --- | --- |
| `hello` | daemon | `hello_ack` | First message: identity, capabilities, active revision and delivery |
| `hello_ack` | CP | | Capabilities, the event cursor, the CP's time |
| `status` | daemon | | C3 `Status`, delivery and `events_pending`, on change and periodically |
| `config_offer` | CP | `config_result` | A bundle to fetch and activate |
| `event_label` | CP | `event_label_ack` | A label set on the control plane |
| `api_request` | CP | `api_response` or `error` | A tunnelled admin API call |
| `error` | either | | A request that cannot be served |

Capabilities in v1: `config`, `events`, `labels`, `api`; a v1 daemon
announces all four. A sender uses only types the peer announced.

**Order and liveness.** `hello` comes first; anything else, or no
`hello_ack` in time, closes the link with `4003`. Then the control plane
may offer a bundle and sends pending labels. The daemon pings; either side
drops a link that delivered no frame for the silence limit. The control
plane shows the instance online while its link is open, and the offset
between `status.time` and its own clock. Above the inbound limits the
daemon answers `error` `busy`.

| Close code | Sent by | Meaning | Daemon's reaction |
| --- | --- | --- | --- |
| `1000` | either | Normal close | backoff |
| `1001` | either | Going away (stopping, restarting) | from the CP: the wider first wait, then backoff |
| `1009` | either | Message over the limit | backoff, log error |
| `4001` | CP | Credential rejected or revoked | hourly (enrolment rule 9) |
| `4002` | CP | Superseded by a newer link of this instance | backoff, log warn |
| `4003` | either | Protocol error, or `hello_ack` timeout | backoff, log error |
| `4009` | CP | Instance in conflict (clones) | hourly (enrolment rule 11) |

Unknown codes count as `1000`. Close reasons and `error.message` are the
peer's free text: logged truncated, control characters replaced.

## Configuration delivery

A **bundle** (schema `Bundle`) is every control-plane resource and
`sha256:` artifact for one instance, each resource naming its config set.
The control plane merges config sets, resolves their conflicts and runs
staged rollout; the daemon only sees offers.

1. **Fetch.** The daemon fetches `GET /v1/link/bundles/<digest>` and
   checks its SHA-256, then each missing artifact from
   `GET /v1/link/artifacts/<ref>`, streamed to `.upload-<random>.tmp` in
   the artifact store, resumed with `Range` within the offer, verified and
   renamed. If the fetch would leave less than the free-space minimum, it
   answers `failed` naming bytes needed and free. Temporary files go when
   an offer ends without activating, and at start (the existing crash
   cleanup); fetches do not resume across restarts.
2. **Scope** (control plane rule). An instance gets only bundles offered
   to it and the artifacts they reference; anything else is `404`.
3. **Validate exactly as spec 6.3.** The bundle replaces all control-plane
   resources as one change set, validated with the file and api resources,
   and activates atomically as one revision with cause `delivery`. Any
   failure changes nothing.
4. **Result.** `revision` is always the revision active afterwards.
   Outcomes: `activated`; `unchanged`; `rejected` (validation; capped
   `errors`, `path` into the bundle, plus `errors_omitted`); `failed`
   (fetch, digest, disk; one error); `superseded`. Unknown outcomes read
   as `failed`.
5. **One offer at a time.** A new offer supersedes the running one; a
   link break abandons it.
6. **Re-offers** (control plane rule). After `hello` the control plane
   offers the desired bundle if it differs from `delivery`, except a
   digest it saw `rejected`: that is offered again only once the
   instance's `revision` (in `hello` or `status`) differs from the one
   rejected against, or on operator action. After `failed`, it re-offers
   with backoff.
7. **State.** The revision is written first, then
   `state_dir/control-plane/delivery.json` (digest, config sets, owning
   config set per kind and name); after a crash between the two, `hello`
   reports the old digest, the offer returns, the answer is `unchanged`.
   At start, delivered resources come from the newest revision.
8. **Artifacts** fetched follow the deletion rule of uploaded ones (spec
   6.6); the store does not track which were fetched.

### Origins and clashes

Delivered resources have origin `control_plane` and are read-only locally.
Names stay unique per kind across the three origins.

1. **Local writes** to a delivered resource, or a `PUT` creating one under
   a delivered name, get `409` `read-only` naming the control plane and
   config set, with the extension member `control_plane` `{url,
   config_set}`.
2. **Explicit sources take names from api.** A file or delivery defining a
   name an api resource holds replaces it: listed in the revision's
   `changes` and `config_result.replaced`, logged, kept in revisions. A
   later delivery dropping the name does not restore it. (The defaults are
   api-origin; this lets a config set define Site `default`.)
3. **File versus control plane is rejected both ways**: a delivery naming
   a file resource is `rejected` (naming the file); a start or reload
   bringing a file resource under a delivered name fails as invalid.
4. **Rollback** (spec 6.5) restores api resources only, leaving out (and
   listing) those whose names a file or delivery now owns. The control
   plane rolls back by offering an earlier bundle.
5. **References cross origins.** A delivery that removes a resource
   another references is `rejected`, naming the referrer.
6. A delivery or detach that leaves no Site `default` logs a warning
   (spec 6.3 rule 4).

### Unassigned, unreachable, detached

1. **Unassigned:** delivered resources stay (an empty config set removes
   them). **Unreachable:** retries for ever; the last configuration serves.
2. **Detach:** with the block absent at start or reload and delivered
   resources present, the daemon adopts them as api resources in one
   revision with cause `detach` (logged at `warn`) and deletes
   `delivery.json`. The credential stays, so re-attaching needs no token;
   the next delivery takes the names back (rule 2).

## Event upload

1. **Content.** One C3 `Event` per event as `GET /v1/events/{id}` returns
   it (redacted under the instance's settings), with the C7 export
   evidence rule: no evidence window on a finding whose field was redacted
   or withheld. The client address is kept in full. Tunnelled event reads
   follow the same rule. This is the default pending the product owner
   (open point 2). `unredacted` events go as stored, flag included.
2. **Control plane duties.** Events belong to the authenticated instance
   whatever a record says, are deduplicated by `id` per instance, and get
   the C7 export rules (address truncation included) when exported for
   training.
3. **Cursor.** Upload follows commit order (`stored_at`, then `id`; C7).
   The cursor `<stored_at ms>-<id>` is the control plane's: sent in
   `hello_ack` and after each batch, held by the daemon in memory only. It
   compares as the pair (integer ms, ULID); `null` is before every event.
   A cursor above the store's newest pair (store replaced, clock stepped
   back) makes the daemon upload from `null`; deduplication absorbs it.
4. **First link** uploads the whole stored history, events from before
   enrolment included; the operator guide says so.
5. **Batches.** `POST /v1/link/events`, gzip NDJSON, at least one event
   even over the byte limit, one in flight, under the byte rate. `429` and
   `503` wait `Retry-After` and resend; other errors back off like the
   link. A batch whose answer is lost is resent (at least once).
6. **Reads** use the store's read interface in chunks, like the export,
   never the writer. `events_pending` may be approximate (never a scan).
7. **Retention is unchanged**: events deleted before upload are never
   uploaded, so the store bounds the backlog.
8. **Labels go from control plane to instance only (v1).** The label at
   upload is part of the record. A label set on the control plane is
   queued there persistently and sent as `event_label` until acknowledged
   (idempotent). It sets the label only: no exception is created, and
   earlier exceptions and their bookkeeping stay (exceptions reach
   instances as config sets). A deleted event answers `not_found`. Local
   label changes after upload are not synced in v1.

## Tunnelled API calls (gateway)

The gateway serves `/v1/instances/{id}/api/<rest>` by sending
`api_request`. The daemon runs it in process through the same router,
handlers and state as its local listener (artifact write lock and
preconditions included) and returns the answer unchanged.

1. **Bodies.** Up to the inline limit, in `body_base64`. A larger request
   body is announced as `body_fetch` and streamed from
   `GET /v1/link/calls/<request id>/body` into the handler; a larger
   response body is streamed to `PUT` on the same path and announced as
   `body_upload`. Size and `sha256` are checked. The control plane serves
   these only to the instance the call went to, while it is open, and
   accepts the `PUT` once.
2. **Authorization.** The link authenticates the control plane; the call
   runs as an authenticated local call, without the token check, its rate
   limit, or the `Origin` and `Host` checks. Who may use the gateway is
   the control plane's decision. `caller` is a stable principal id, never
   an e-mail address, for the daemon's log.
3. **Paths.** Daemon and gateway check the operation the local router
   resolves, not a string prefix; dot segments and encoded `/` or `.` are
   `400`. Only `/v1/` operations are reachable. Event pages are cut at the
   inline limit (C3 point 7 allows short pages).
4. **Time.** Past the call limit the daemon answers `error` `timeout` but
   does not cancel the handler, so the gateway's `504` means "outcome
   unknown: read again and compare the `ETag`". Over the response limit:
   `too_large` (gateway `502`); `busy`: gateway `503`.
5. **Logging.** Tunnelled writes are logged at `info` with method, path,
   `caller` and status, never a body.

## Reconnect, logs, metrics and status

**Backoff** (values in "Limits"). Full jitter: before attempt `n` (from 0)
wait a random time up to `min(cap, 2^n s)`; `n` resets once a link stays
up for the cap. The first attempt after start, and the first after a
control plane `1001` or a `503` (added to `Retry-After`), use their own
wider windows. `401`, `4001`, `426` and `4009` switch to hourly.

**Logs.** `info`: enrolled, link up, delivery activated, names taken from
api. `warn`: link down (first time, then at most once a minute),
superseded, detach. `error`: enrolment or credential rejected, token file
permissions, unsupported version, conflict, delivery rejected (first error
and count), certificate failure. Never: credential, token, event
contents, tunnel bodies.

**`Status.control_plane`** (planned C3) answers "did it work?" without
logs: `state` (`enrolling`, `enrol_failed`, `connecting`, `connected`,
`credential_rejected`, `version_unsupported`, `conflict`), `last_error`
`{time, message}`, url, instance id, `last_contact_at`, config sets,
`events_pending`. `shrikectl status` exits non-zero when the block is set
and the state is not `connected`.

**Metrics** (planned C8; no label value comes from the control plane's
free text):

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `shrike_control_plane_connected` | gauge | | 1 while the link is up (after `hello_ack`) |
| `shrike_control_plane_connects_total` | counter | `result`: `ok`, `network`, `tls`, `proxy`, `rejected`, `version`, `protocol` | Connection attempts; a 3xx is `protocol` |
| `shrike_control_plane_last_contact_timestamp_seconds` | gauge | | Last frame received from the control plane |
| `shrike_control_plane_deliveries_total` | counter | `outcome` | Offers answered, by `config_result` outcome |
| `shrike_control_plane_event_batches_total` | counter | `result`: `ok`, `slowed`, `error` | Batch uploads |
| `shrike_control_plane_events_uploaded_total` | counter | | Events accepted (duplicates included) |
| `shrike_control_plane_events_pending` | gauge | | Events after the cursor |
| `shrike_control_plane_api_calls_total` | counter | `result`: `ok`, `busy`, `timeout`, `too_large`, `bad_request` | Tunnelled calls; `ok` is any status from the handler |

## `shriked.yaml`: the `control_plane` block

Absent (the default): no link, nothing outbound (spec 6.1).

| Key | Default | Rule |
| --- | --- | --- |
| `control_plane` | `null` | object; `null` or absent means no link (and detach, above) |
| `control_plane.url` | none; required in the block | `https://host` or `https://host:port`; no path, query, fragment or userinfo |
| `control_plane.enrolment_token_file` | `/etc/shrike/enrolment-token` | absolute path |
| `control_plane.ca_file` | `null` | absolute path to PEM CA certificates; when set, only these are trusted |
| `control_plane.proxy` | `null` | `http://host:port`; no userinfo, path or query |

State: `state_dir/control-plane/` (0700; files 0600, written via a
`fsync`ed temporary file and rename): `credential.json` (`url`,
`instance_id`, `secret`, `token_sha256`, `enrolled_at`), `delivery.json`.

## Limits

Each value is stated here only; `openapi.yaml` repeats those that bound a
shape.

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
| Supersedes before `conflict` | more than 3 in 10 min |
| Token file; logged peer text (`error.message`, detail, `last_error`); close reason; `caller` | 512 B; 512 B; 123 B; 256 B |
| Failed enrolments per source address | bucket of 10, refilled at 1 per 6 s |
| Bundle | 4 MiB |
| Artifact | 256 MiB (C3 upload limit) |
| Free space left on the artifact store's file system after a fetch | 1 GiB |
| Re-offer after `failed` | 1 min to 1 h backoff |
| `config_result.errors` | 100 items |
| Event batch | 1000 events or 8 MiB uncompressed; one in flight; gzip level 1 |
| Event upload rate | 8 MiB/s uncompressed |
| Tunnel inline body; request body; response body | 1 MiB; 256 MiB; 16 MiB |
| Tunnel call: daemon answers within; gateway waits | 30 s; 35 s |
| HTTPS bulk request without progress | 60 s |
| Enrolment token: entropy, lifetime; instance secret | at least 128 bits, 24 h default and 7 days at most; 256 bits |

## Versioning

1. The link version is the subprotocol `shrike-link.<n>`. New message
   types, fields, outcomes, close codes and problem types are additive
   within a version (new behaviour behind a capability); anything else is
   a new version.
2. A control plane speaks the link versions of every daemon release it
   supports, at least current and previous: upgrade it first, then
   instances in any order.
3. The bundle has its own `format_version`; `/v1/enrol` is frozen.
4. **Downgrade.** A pre-M5 `shriked` treats an unknown origin or cause as
   a corrupt revision, so it will not start on a `state_dir` with
   `control_plane` resources or `delivery`/`detach` revisions. Team 4
   puts this in the upgrade guide.

## Planned changes to other contracts

Not made here; each lands with M5 through its owner's process.

- **C3** (additive): `Origin` gains `control_plane`; `cause` gains
  `delivery` and `detach`; `read-only` gains the extension
  `control_plane`; `Status` gains the optional `control_plane` object;
  tunnelled event reads drop evidence of redacted fields. Gateway problem
  types, beside C3 in M5, provisionally `urn:shrike:problem:`
  `instance-offline` (503), `busy` (503), `timeout` (504, outcome
  unknown), `upstream-too-large` (502).
- **Generated clients** (teams 3 and 4): the `shrike-admin-client` enums
  (`Origin`, `cause`) are closed today, against the C3 README's "accept
  unknown enum values"; they are opened before the new values ship.
- **C4:** the block above (pointer in [daemon-config.md](daemon-config.md)).
- **C7:** none (no label time needed; upload reuses the export rule).
- **C8:** the metrics above.
- **C9** (team 5 approves): the unit's `IPAddressDeny=any` /
  `IPAddressAllow=localhost` blocks the link and a non-loopback resolver.
  The package ships a drop-in, off by default, that opens
  `IPAddressAllow`; the docs give one command to enable it. The base unit
  and its `systemd-analyze security` score (spec 12.3) do not change. The
  install docs give one `install -m 0600 -o shrike -g shrike` line for the
  token file.

## Sequences

### First enrolment

```text
operator   CP: create token T; paste the snippet: token file (0600 shrike), control_plane.url, systemctl reload shriked
daemon     no credential for the origin -> secret S; write credential.json {instance_id: null, S, sha256(T)}
daemon  -> CP  POST /v1/enrol  Bearer T  {secret: S, name, labels, version, commit}
CP         T valid and unused -> new instance 01JF..; store SHA-256(S); mark T used
CP      -> daemon  201 {instance_id: 01JF..}
daemon     rewrite credential.json with 01JF..
daemon  -> CP  GET /v1/link  Upgrade  Bearer 01JF...S  Sec-WebSocket-Protocol: shrike-link.1
daemon  -> CP  hello {instance_id, capabilities, revision: 3, delivery: null}
CP      -> daemon  hello_ack {events_cursor: null}
daemon  -> CP  status {...}; uploads every stored event from the oldest
operator   shrikectl status -> control_plane.state: connected (exit 0)
```

### Config rollout with a validation failure

```text
operator   CP: config set prod-web v12 for env=prod; stage 1 = web-01
CP      -> daemon  config_offer {id: A, digest: sha256:c1.., config_sets: [prod-web v12]}
daemon  -> CP  GET /v1/link/bundles/sha256:c1..       (digest verified)
daemon  -> CP  GET /v1/link/artifacts/sha256:9f..     (80 MiB, free space checked, verified)
daemon     validate with file and api resources: Policy "edge" references EngineConfig "crs-strict", absent
daemon  -> CP  config_result {reply_to: A, outcome: rejected, revision: 9,
                 errors: [{path: "/resources/1/resource/engines/0/config", kind: Policy, name: edge,
                           message: "EngineConfig \"crs-strict\" does not exist"}]}
CP         stage 1 failed -> rollout stops; shows the error; sha256:c1.. not offered again at revision 9
operator   CP: fixes the set -> v13
CP      -> daemon  config_offer {id: B, digest: sha256:d2..}
daemon     fetch (artifact held), validate, activate revision 10 (cause delivery)
daemon  -> CP  config_result {reply_to: B, outcome: activated, revision: 10, replaced: []}
daemon  -> CP  status {status: {revision: 10, ...}}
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
     file, not the block; uploads drop redacted evidence but keep the
     address; labels flow one way;
   - spec 15.5 and 15.7 (answer unchanged): event pages cut at the inline
     limit, oversize responses fail (`502`), `504` is outcome unknown;
   - conventions: `control_plane.url` is required inside an optional
     block; team 4 records it as an exception, not a precedent.
