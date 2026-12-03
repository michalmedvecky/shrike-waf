# Admin API contract (C3)

[`openapi.yaml`](openapi.yaml) is the OpenAPI 3.1 description of the admin
API of `shriked` (spec section 7). It is the source of truth: it is written
before the implementation, the daemon (W6, W7) is tested against it, and the
contract test suite (X8), the Rust and Go clients, `shrikectl`, the OpenTofu
provider and the control plane gateway are generated from it. Its location
is fixed by [decision 0003](../../decisions/0003-admin-api-contract-location.md).

Owner: team 3. Work package X2, issue #14.

## Changing the contract

Every change goes through a pull request approved by:

- the team 3 lead (owner);
- the leads of the consuming teams: team 1 (the daemon serves it), team 4
  (the provider, `shrikectl`, the AI skill and the API reference use it) and
  team 5 (tests run against it);
- the product owner, when the change alters the public interface (anything
  beyond a fix to wording or examples).

### Versioning

`info.version` follows semantic versioning for the document. All paths are
under `/v1` (except `/healthz` and `/metrics`).

Additive changes stay in `/v1`: new paths, new optional request fields, new
response fields, new enum values in responses, new problem types. Clients
must therefore ignore unknown response fields and accept unknown enum values
in responses; generators used in X8 must be configured that way. Anything
else is breaking and needs `/v2`: removing or renaming a field or path,
making an optional request field required, narrowing what a request accepts,
changing a type or a meaning.

### Lint

```sh
scripts/check openapi
```

This runs Redocly CLI (MIT), pinned to an exact version, with
[`redocly.yaml`](redocly.yaml): the `recommended-strict` ruleset (every
recommended warning is an error) plus tighter rules, none turned off. The
result must be zero errors and zero warnings. CI runs the same step in the
`openapi` job. To bump Redocly, change the version in `scripts/check` and fix
whatever the new version reports in the same pull request.

## Model in brief

The details are in `openapi.yaml` (its `info.description` and the
descriptions of each operation and schema). This is the overview.

### Authentication and request forgery

- `Authorization: Bearer <token>`. With `api.auth: none` no header is
  needed. `/healthz` and `/metrics` need none while `api.metrics_public` is
  true; this is expressed as optional security (`[{}, {bearer: []}]`).
- Requests with an `Origin` header, or with a `Host` that is not the listen
  address, get `403 forbidden-origin`. For a loopback listen address,
  `localhost:<port>` is accepted too.
- More than 10 failed authentication attempts per second for the whole API
  turn further failing requests into `429 rate-limited` with `Retry-After`.

### Errors

Problem details (RFC 9457), `application/problem+json`. `title` is fixed per
type; `detail` says what failed, where and what to do (see the conventions,
section "Messages").

| `type` (`urn:shrike:problem:` + ) | Status | Title | Extension members |
| --- | --- | --- | --- |
| `bad-request` | 400 | The request is malformed | |
| `unauthorized` | 401 | Authentication is required | |
| `forbidden-origin` | 403 | Cross-origin requests are refused | |
| `not-found` | 404 | The resource does not exist | |
| `method-not-allowed` | 405 | The method is not allowed here | |
| `file-origin` | 409 | The resource is defined in a file | `file` |
| `in-use` | 409 | The resource is in use | `referrers` (resources) or `revisions` (artifacts) |
| `builtin-artifact` | 409 | Packaged artifacts cannot be deleted | |
| `precondition-failed` | 412 | The resource has changed | |
| `payload-too-large` | 413 | The request body is too large | |
| `unsupported-media-type` | 415 | The content type is not supported | |
| `validation-failed` | 422 | The configuration is invalid | `errors: [{path, message, file?, line?}]` |
| `rate-limited` | 429 | Too many failed authentication attempts | |
| `internal-error` | 500 | Internal error | |
| `unavailable` | 503 | The daemon cannot serve verdicts | |

`errors[].path` is a JSON Pointer into the request body. Every operation
lists the error responses it can return; `405` can come from any path and is
not listed per operation.

### Writes and revisions

- Writes are whole-resource `PUT`s, the one `PATCH` of an engine entry's
  mode, `DELETE`, `POST /v1/apply`, reload, rollback and labelling. All of
  them return the same `WriteResult`:
  `{"revision": 8, "dry_run": false, "changes": [{"kind", "name", "operation"}]}`.
- A write that changes nothing creates no revision; `revision` is then the
  unchanged current revision and `changes` is empty.

### Concurrency

Strong `ETag` on every resource response (and on the `PUT`/`PATCH`
response, for the stored result). `If-Match` on `PUT`, `PATCH`, `DELETE`;
mismatch is `412`. `If-None-Match: *` on `PUT` makes it create-only.

### Pagination

`cursor` (opaque) and `limit` (default 100, maximum 1000). Lists return
`{"items": [...], "next_cursor": "..." | null}`. Resources are ordered by
name, engines by kind, artifacts by `ref`, revisions and events newest
first.

## Gaps filled and readings chosen

Each point below is where spec 7 (or a section it relies on) was silent or
open to more than one reading. Each is a proposal for the reviewers of this
contract; none changes the spec text.

### Shape of the API

1. **One write result for every write.** Spec 7.3.5 only says that write
   responses include the new revision. `WriteResult` (revision, `dry_run`,
   changes) fits single-resource writes and multi-resource ones (apply,
   reload, rollback, labelling) with one generated type, and the change list
   is what `shrikectl` and a dry run need to show. Single-resource writes do
   not echo the resource: the stored resource is what was sent with the
   documented defaults filled in, and the `ETag` header lets the next
   conditional write go ahead without a `GET`.
2. **No-op writes create no revision.** An identical `PUT` returns `200`
   with empty `changes` and the current revision. This keeps `PUT`
   idempotent (the OpenTofu provider re-applies freely) and stops the 50
   kept revisions from filling with no-ops.
3. **`PUT` returns `201` on create, `200` on replace.** Standard HTTP; lets
   clients tell the cases apart.
4. **`DELETE` returns `200` with a body**, not `204`, because it must carry
   the revision. Artifact `DELETE` returns `204`: artifacts are not
   configuration and create no revision (see 14).
5. **`kind` and `name` are required in `PUT` bodies too**, so the body is
   exactly what a resource file holds. A `name` that differs from the path
   is a `422`.
6. **`origin` sent by a client is ignored**, so a `GET` body can be edited
   and sent back with `PUT` (`shrikectl edit`, provider import). It is
   `readOnly` in the schema.
7. **Apply only creates and replaces.** Spec 7.2 says "apply several
   resources"; deleting through apply would need a second list or a marker
   per resource. Delete with `DELETE`. Naming a file-origin resource in an
   apply is `409 file-origin`, as for `PUT`. Duplicates in one body are a
   `422`.
8. **`dry_run=true`** returns `200` with what would change, `dry_run: true`
   and the current revision.
9. **Unknown keys** are rejected (`additionalProperties: false` on request
   bodies), following the conventions ("Unknown keys are an error").
10. **JSON request bodies are limited to 1 MiB** (`413`). Resources are
    small; the limit bounds memory (spec 6.1). The artifact upload limit is
    left open (see "Open points").

### Concurrency and pagination

11. **`If-Match` is optional.** Spec 7.1 says writes "accept" it. Requiring
    it would force a `GET` before every write in scripts and the AI skill.
    Clients that must not overwrite (the provider) send it.
12. **`If-None-Match: *` on `PUT`** was added so that a client can create
    without overwriting a resource it does not know about (provider
    `create`). It is one standard header, not a new knob.
13. **`limit` default 100; above 1000 is a `400`**, not silently reduced
    (conventions: invalid values are rejected, never silently changed). A
    cursor is bound to the filters it was issued with.

### Artifacts

14. **Upload and delete create no revision.** Artifacts become part of the
    configuration only when an EngineConfig references them, and that write
    creates the revision. So 7.3.5 does not apply to them.
15. **`{ref}` path parameter** takes `sha256:<digest>` or `builtin:<name>`,
    so packaged artifacts can be read too (spec 7.2 names the parameter
    `{digest}`; the URL is unchanged). Deleting a packaged artifact is
    `409 builtin-artifact`.
16. **Contents are verified when referenced, not at upload.** Upload is
    content-agnostic (model bundles now, rulesets later); the engine that
    loads the artifact verifies it during change set validation.
17. **Re-uploading the same bytes** returns `200` with the existing
    artifact; a new one returns `201`.
18. `revisions` lists the kept revisions that reference an artifact, so a
    client can see why a delete is refused.

### Exceptions and labelling

19. **`Exception.engines[]` holds EngineConfig names**, the same names as
    `Policy.engines[].config`. This settles the `Exception.engines[]` point
    of issue #41 for the API (and, because the schema is shared, for
    resource files).
20. **`match.path` is `{kind: exact|prefix|pattern, value}`.** Spec 6.4 lists
    the three kinds but no syntax. An object keeps the kind explicit and
    generates cleanly, and matches the `{kind, name}` shape of `field`. `*`
    in a pattern matches any run of characters including `/`.
21. **`match.field` is `{kind, name}`**, the same `FieldRef` as in findings,
    so a finding can be copied into an exception unchanged. `name` is the
    empty string for `path` and `body_raw`. Header names compare without
    regard to case.
22. **`match` needs at least one condition.** An empty match would switch an
    engine off for a whole site; that is what `mode: off` is for.
23. **"Without `field` must use `skip_engine`"** is expressed in the schema
    with `if`/`then` (generators ignore it; the server and the lint enforce
    it). With `exclude_field` the field is therefore required.
24. **`method`** is one upper-case method name, compared exactly.
25. **`site`, `engines`, `match` and `action` are required** (they link or
    identify, conventions "Defaults"); `reason` defaults to empty;
    `source_event` is optional and may be set by any client.
26. **Labelling creates one exception per distinct finding field, not one
    exception.** Spec 7.3.4 says "an Exception … one `exclude_field` entry
    per finding, scoped to the engine that produced it", but spec 6.4 gives
    an exception a single `field` and one `engines[]` list. Keeping the
    resource as specified, the label creates one exception per distinct
    field, with `engines` the configs whose findings named it, all in one
    revision. The response therefore carries `exceptions: [...]` (usually
    one entry) and `exception_outcome`: `created`, `no_findings` or
    `not_requested`. Names are `event-<ulid lowercase>-<n>`; labelling the
    same event again replaces them.
27. **`create_exception: true` with a label other than `legit` is a `422`.**
28. **Labelling without creating exceptions** is still a write in the
    `WriteResult` shape (empty `changes`, current revision), so the response
    is one type.

### Events

29. **List items are events without headers and body** (`EventListItem`;
    `Event` extends it). The decisions and their findings stay in the list,
    so step 3 of the acceptance scenario (spec 14.3: each attack "appears in
    `GET /v1/events` with a finding that names the right field and class")
    needs one call, while a 1000-item page stays free of request payloads.
30. **Body** is `{state, size_bytes, prefix_base64}`. `size_bytes` is `null`
    when the full size is unknown (truncated without `Content-Length`). The
    base64 rule was added to the conventions ("Binary data").
31. **Header values** are `value` when valid UTF-8, otherwise
    `value_base64`; exactly one is present.
32. **Decisions** are one `EngineDecision` per engine entry *and phase*:
    `{config, engine, mode, phase, duration_ms, decision, failure_reason}`,
    where `decision` is the agreed core shape
    (`verdict, score, reason, message, findings, tags`). Spec 3.4 says an
    engine returns one decision per phase, so `phase` is needed to keep both.
    `decision` is `null` when the engine failed, and `failure_reason` says
    why.
33. **`range` in a finding** is a half-open byte range `[start, end)` in the
    field's decoded value.
34. **`would_block`** (spec 3.5) is an event flag, beside `partial_parse`
    and `sampled` (clean sampling). Flags are open strings; clients ignore
    unknown ones.
35. **Event-level `failure_reason`** (deadline, engine_error, overloaded)
    is set when `action` is `fail_open` or `fail_closed`.
36. **`site` in an event is the Site that handled the request**, after the
    fallback to `default` of spec 6.3 rule 4. Exceptions derived from the
    event then reference an existing Site. Requests that match no Site and
    find no `default` run no engine and produce no event.
37. **Filters**: all optional, combined with AND, single-valued. `engine`
    is an engine kind; `reason` matches a decision's reason exactly;
    `min_score` matches any decision's score; `client` is an IP address or
    CIDR range; `path` is a prefix of the target's path (query removed);
    `until` is exclusive. Durations in `since`/`until` are a positive
    integer with unit `s`, `m`, `h` or `d`.
38. **Summary** takes the same filters plus `group_by` (required) and
    `limit` (groups, default 100), defaults `since` to `24h`, returns groups
    largest first and counts the rest in `other_count`. With
    `group_by=reason` an event with several reasons counts in each.

### Status, engines, revisions

39. **Uptime is `started_at`** (a point in time, conventions "Units and
    time") rather than a duration that changes on every read and depends on
    the server's clock.
40. **Connectors** are listed one per connection with `kind` (`unix`,
    `tcp`), `peer`, `connected_at` and `streams_in_flight`.
41. **Engine health** is per engine instance (one per EngineConfig used by
    an active policy): `state` `ready`, `degraded` or `failed` with a
    `reason`.
42. **`GET /v1/engines`** returns kind, version and declared phases. It is
    paginated like every list, although short, so all lists generate the
    same way.
43. **Revisions** carry `time`, `cause` (`start`, `reload`, `write`,
    `apply`, `rollback`, `label`), `source_revision` for rollbacks and the
    `changes` against the previous revision. The snapshot in
    `GET /v1/revisions/{revision}` holds the resources of both origins. The
    path parameter is named `revision` (spec: `{n}`; the URL is unchanged).
44. **Rollback to an equal snapshot** changes nothing and creates no
    revision; a rollback whose snapshot no longer validates (it references a
    removed file-origin resource) is a `422`.

### Health and metrics

45. **`/healthz`** returns `200` `text/plain` `ok`, or `503 unavailable` as a
    problem. **`/metrics`** returns Prometheus text format 0.0.4.

### Request forgery

46. **`localhost:<port>` is accepted as `Host`** when the listen address is
    loopback. Spec 12.1 says "not its own listen address"; read literally,
    `curl http://localhost:7480/...` would be refused, which breaks the
    default path for people and agents.
47. **429 applies only to requests that fail authentication.** Spec 7.3.6
    limits failed attempts; limiting valid requests too would let any local
    process lock the operator out.

## Open points

- **Wildcard listen address and `Host`.** With `api.listen: 0.0.0.0:7480`
  (allowed with TLS and a token), no `Host` equals the listen address. The
  daemon needs a rule (for example: accept any `Host` when TLS and token are
  on, since the token is then the defence). To settle with team 1 before W6.
- **Artifact upload size limit.** Depends on the model bundle format (C6,
  team 2). Until then the limit is the daemon's and is stated in the `413`
  detail.
- **Third origin in M5.** Spec 15.5 calls it `control-plane`; the
  conventions require enum values in `snake_case` (`control_plane`). To
  settle before M5.
- **Redaction placeholder.** The header example shows `[redacted 41 bytes]`;
  the exact placeholder belongs to the event record contract (C7, team 1).
- **Lists have no filters** (for example exceptions by site). Not in the
  spec; additive later if a client needs them.
