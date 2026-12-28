# Admin API contract (C3)

[`openapi.yaml`](openapi.yaml) is the OpenAPI 3.1 description of the admin
API of `shriked` (spec section 7). It is the source of truth: it is written
before the implementation, the daemon (W6, W7) is tested against it, and the
contract test suite (X8), the Rust and Go clients, `shrikectl`, the OpenTofu
provider and the control plane gateway are generated from it. Its location
is fixed by [decision 0003](../../decisions/0003-admin-api-contract-location.md).

Owner: team 3. Work package X2, issue #14.

The behaviour of each operation is described in `openapi.yaml` itself (its
`info.description` and the descriptions of operations and schemas). This page
holds what a reviewer needs: who approves changes, versioning, the error
model in brief, and the places where the contract adds to or departs from
the spec.

## Changing the contract

Every change goes through a pull request approved by:

- the team 3 lead (owner);
- the leads of the consuming teams: team 1 (the daemon serves it), team 4
  (the provider, `shrikectl`, the AI skill and the API reference use it) and
  team 5 (tests run against it);
- the product owner, when the change alters the public interface (anything
  beyond a fix to wording or examples). Changes to what spec section 7 says
  also need the architect (spec 14.4).

### Versioning

`info.version` follows semantic versioning for the document. All paths are
under `/v1` (except `/healthz` and `/metrics`).

Additive changes stay in `/v1`: new paths, new optional request fields, new
response fields, new enum values in responses, new problem types. Clients
must therefore ignore unknown response fields and accept unknown enum values
in responses. Anything else is breaking and needs `/v2`: removing or
renaming a field or path, making an optional request field required,
narrowing what a request accepts, changing a type or a meaning. Until
`v0.1.0` ships, breaking changes stay in `/v1`, raise the minor version of
the document, and are listed under the departures below.

To keep that promise for generated clients, response schemas are open (no
`additionalProperties: false`); only request-only schemas (`ApplyRequest`,
`EngineModePatch`, `LabelRequest`) are closed. The server still rejects
unknown keys in every request body with `422 validation-failed`, naming the
key (conventions: "Unknown keys are an error"). The contract test suite
checks that, not the generated client.

Schema style for generators: a nullable reference is
`anyOf: [{$ref: ...}, {type: 'null'}]`, a nullable inline scalar is
`type: [T, 'null']`, and a description sits next to `$ref` (no one-element
`allOf` wrappers).

Lengths of request and response data are limits in bytes (conventions,
"Binary data"). JSON Schema `maxLength` counts characters, so it is only an
upper bound; the server enforces the stated byte limit with `422`, and X8
tests the byte limit, not the schema.

### Lint

```sh
scripts/check openapi
```

This installs Redocly CLI (MIT) from the lockfile in
[`tools/openapi/`](../../../tools/openapi/) with `npm ci --ignore-scripts`
and lints with [`redocly.yaml`](redocly.yaml): the `recommended-strict`
ruleset (every recommended warning is an error) plus tighter rules, none
turned off. The result must be zero errors and zero warnings. CI runs the
same step in the `openapi` job.

### API reference

[`docs/api-reference.md`](../../../docs/api-reference.md) is the user-facing
reference, generated from this file by `scripts/generate-api-docs`
(`tools/apidocs/generate.py`, Python 3 with PyYAML). Like the clients
([decision 0010](../../decisions/0010-admin-api-clients.md)) the output is
committed: after a contract change run

```sh
scripts/generate-api-docs
```

and commit `docs/api-reference.md` with it. `scripts/check apidocs` (CI job
`apidocs`) regenerates into a temporary directory and fails on any
difference. The generator handles only the constructs this file uses and
fails on anything else (an unknown keyword, a dangling `$ref`, a list or
table inside a description that renders in a table cell); extend it in the
same change. Validation rules written as `not` or `if`/`then` are not
rendered, only named under the schema, so their meaning must also be in the
schema's `description`.

## Errors

Problem details (RFC 9457), `application/problem+json`. `title` is fixed per
type; `detail` says what failed, where and what to do (conventions,
"Messages"). Clients treat an unknown `type` like the generic error of its
status.

| `type` (`urn:shrike:problem:` + ) | Status | Title | Extension members |
| --- | --- | --- | --- |
| `bad-request` | 400 | The request is malformed | |
| `unauthorized` | 401 | Authentication is required | |
| `forbidden-origin` | 403 | Cross-origin requests are refused | |
| `not-found` | 404 | The resource does not exist | |
| `method-not-allowed` | 405 | The method is not allowed here | |
| `read-only` | 409 | The resource is read-only through the API | `file` (when defined in a file) |
| `in-use` | 409 | The resource is in use | `referrers` (resources) or `revisions` (artifacts) |
| `precondition-failed` | 412 | The resource has changed | |
| `payload-too-large` | 413 | The request body is too large | |
| `unsupported-media-type` | 415 | The content type is not supported | |
| `validation-failed` | 422 | The configuration is invalid | `errors: [{path, message, kind?, name?, file?, line?}]` |
| `query-too-broad` | 422 | The query reads too much of the event store | |
| `rate-limited` | 429 | Too many failed authentication attempts | |
| `internal-error` | 500 | Internal error | |
| `unavailable` | 503 | The daemon cannot serve verdicts | |

Client-only types are registered here so that names stay unique, but a
server never sends them: clients (`shrikectl`) use them for failures they
detect themselves, and they carry no `status` (issue #176).

| `type` (`urn:shrike:problem:` + ) | Status | Title | Extension members |
| --- | --- | --- | --- |
| `daemon-unreachable` | none (client only) | The daemon cannot be reached | |
| `token-unreadable` | none (client only) | The API token cannot be read | |
| `confirmation-required` | none (client only) | The change was not confirmed | |
| `config-unreadable` | none (client only) | The daemon configuration cannot be read | |
| `usage-error` | none (client only) | The command line is invalid | |
| `not-ready` | none (client only) | An engine is not ready | |
| `unexpected-response` | none (client only) | The response does not match the contract | |
| `client-error` | none (client only) | The request cannot be built | |
| `invalid-file` | none (client only) | The file cannot be read as resources | |

A path parameter that does not match its schema is `400`; a well-formed one
that names nothing is `404`. `405` can come from any path and is not listed
per operation.

## Where the contract adds to or departs from the spec

Each point is a deliberate choice for the reviewers to approve. The points
marked **(PO)** change or narrow spec text and are listed again below for
the product owner and the architect.

1. **Default resources are api-origin (PO; spec 6.3 rule 5, 13.1).** On
   first start, when `state_dir` holds no revision, the daemon creates the
   three defaults from a file the package installs outside `resources_dir`
   and activates them as revision 1 (`cause: start`); `resources_dir` ships
   empty. Otherwise acceptance steps 5 (`PATCH` to block) and 8 (rollback to
   revision 1) fail, because file-origin resources cannot be changed or
   rolled back through the API. Rollback to revision 1 also removes later
   api-origin resources, such as the exception from step 4.

   Since #63 M4 and #60 R5 the daemon creates each default once, at the
   first start that can build it, unless a resource of that name exists;
   a file resource of an api-origin resource's kind and name shadows it
   until the file no longer defines it, and a rollback restores the
   target revision's shadowed resources (`openapi.yaml`, "Resources and
   writes" and `rollbackRevision`).
2. **One write result (7.3.5).** Every write returns
   `{revision, dry_run, changes}`; single-resource writes send the stored
   `ETag` instead of echoing the resource. A write that changes nothing
   creates no revision, so `PUT` is idempotent and no-ops do not push real
   revisions out of the 50 kept.
3. **`dry_run` on every write**, not only apply, so `shrikectl` and the AI
   skill can preview protection-reducing changes (spec 15.1).
4. **`If-Match` is optional** (7.1 says writes "accept" it), and **`PUT`
   accepts `If-None-Match: *`** for create-only, so the provider's create
   cannot race a `GET 404`. The latter extends 7.1 and needs the team 4
   lead's approval.
5. **`ETag` depends only on stored content**: stable across restarts and
   unchanged by writes to other resources. Resource-level defaults are
   filled in when stored; `EngineConfig.spec` is stored and returned exactly
   as sent. Both are needed for the provider to see no drift.
6. **Apply only creates and replaces.** Deleting is `DELETE`; a delete
   marker in apply would be a second mechanism.
7. **Pagination**: `limit` defaults to 100; above 1000 is `400`, not
   silently reduced. A page may hold fewer items than `limit` with a
   non-null `next_cursor`, so the daemon can cut event pages at a memory
   budget (spec 6.1). `Decision.message` is capped at 512 bytes and `tags`
   at 16 of 64 bytes each for the same reason.
8. **Artifacts (6.6).** Upload and delete create no revision (artifacts are
   not configuration until referenced). Contents are verified when an
   EngineConfig referencing them is validated. Uploads stream to disk and
   are limited to 256 MiB. A revision references an artifact when an engine
   built for it opened the artifact; delete is refused while a kept revision
   does.
9. **`Exception.configs` (PO; spec 6.3, 6.4 call it `engines`).** It holds
   EngineConfig names, like `Policy.engines[].config`; the glossary reserves
   `engine` for a kind. This settles that point of issue #41.
10. **Exception path matching (6.4).** `match.path` is
    `{kind: exact|prefix|pattern, value}`, compared with the normalised,
    decoded `path` field the engines see, never the raw target. A path with
    a `.` or `..` segment never matches an exception, so `/health/../admin`
    cannot use a `/health/` exception to skip inspection.
11. **One exception per finding field (PO; 7.3.4).** 7.3.4 asks for "an
    Exception" with one `exclude_field` entry per finding, scoped to its
    engine, but 6.4 gives an exception one `field` and one config list.
    Keeping the resource as specified (the provider and the M6 bulk
    reclassification rely on it), labelling creates one exception per
    distinct field, with `configs` the configs whose findings named it, in
    one revision, on the event's method and exact decoded path. Names are
    `event-<id>-<kind>-<hash of name>`, so a relabel updates rather than
    renumbers. Every label call replaces the exceptions
    earlier labels of that event created (labelling `none` or `attack`
    removes them), but only those still unmodified since creation (`ETag`
    unchanged); exceptions the operator edited are kept and listed in
    `kept_exceptions`. Label accepts `If-Match` on the event's `ETag`.
    Only fields of an allow-list of kinds become exceptions (`path`,
    `query`, `query_name`, `header`, `cookie`, `cookie_name`, `form`,
    `form_name`, `json`, `json_name`, `multipart`, `multipart_name`,
    `multipart_filename`; a kind added to C5 later is not derivable until
    listed). `body_raw` never is: it also holds the unsplit rest of a
    request (another media type, a parse error, the 512-field limit), so a
    label excluding it would let any later request on the path skip
    inspection (amended after the review of #78, approved by the team 1
    lead; it narrows behaviour). Findings of class `budget` (a field the
    engine could not inspect) never become exceptions, nor do names at the
    1024-byte cut (under `events.redaction: none` they are stored cut, and
    an exception would match every name with that prefix). Label calls are
    serialised; the label is stored before the exceptions are activated
    and put back, with its `ETag`, if activating fails, so a failure never
    leaves label-made exceptions without their bookkeeping. The path match uses the decoded path the event record
    stores (C7); if it has a `.` or `..` segment or is not valid UTF-8, no
    exception is created and `exception_outcome` is `path_not_matchable`.
    Exceptions a label created stay when retention deletes the event; with
    the event's bookkeeping gone, they then behave as operator-owned (no
    later label can replace or remove them).
12. **Event decisions are per engine entry and phase.** Spec 3.4 has one
    decision per phase, so each entry carries `phase`, wraps the core
    `Decision` and has `failure_reason` when the engine produced none.
    Events also carry `status` and `enforced_by` from the core `Outcome`.
13. **Addresses** are `{address, port}` objects for `client` and `peer`,
    `null` for address family 0 (a web server on a Unix socket). The
    `client` filter (IP or CIDR) and `group_by=client` use `address` only.
14. **Redaction in the API (6.7).** A redacted header has `value: null` and
    `redacted_bytes`; `target` is redacted like other parameters, with the
    placeholder `__redacted_<n>__`; bytes that may not be UTF-8 use
    `_base64` fields (body prefix, method, target, header names and values,
    field names, summary group keys), per the conventions' "Binary data"
    rule. The `path` filter and `group_by=path` work on the stored,
    redacted target bytes. A finding whose
    field is not readable in the event carries an evidence window
    (`evidence_base64`, `evidence_offset`). The rules are contract C7
    ([events.md](../events.md)).
15. **An event's `site` is the Site that handled the request**, after the
    fallback to `default` (6.3 rule 4), so derived exceptions reference an
    existing Site.
16. **Summary counts each event once**, by the reason of the decision that
    ended the pipeline, else the highest-scoring detecting decision; `pass`
    decisions without findings never count. The `reason` filter matches
    detecting decisions only.
17. **Engine phases belong to instances.** `GET /v1/engines` lists kind and
    version; the phases each built instance declared are in
    `EngineHealth.phases` in `/v1/status`, matching the core types.
    `EngineHealth.reason` is present only for `degraded` and `failed`.
18. **Uptime is `started_at`**, a point in time (conventions "Units and
    time"), not a duration that depends on the server's clock.
19. **Host check (PO; narrows 12.1, team 1's answer).** It applies only
    when `api.listen` is loopback, and accepts the literal listen address,
    `localhost:<port>` and `[::1]:<port>` (case-insensitive, port required).
    A non-loopback listen address already requires TLS and a token
    (spec 6.2), which defeat rebinding, and no `Host` equals a wildcard
    address. The `Origin` check always applies.
20. **Rate limit (7.3.6)** is a token bucket of 10 refilled at 10 per
    second, taken only by requests that fail authentication, so a local
    process cannot lock the operator out.
21. **Path parameter names (PO; 7.2).** `{n}` is `{revision}` and `{digest}`
    is `{ref}` (which also accepts `builtin:<name>`). URLs are unchanged;
    generated parameter names follow the glossary.
22. **Daemon limits**: `deadline_ms` 1 to 1000, `body.max_bytes` at most
    16 MiB, JSON request bodies at most 1 MiB, artifact uploads at most
    256 MiB.
23. **`skip_engine` takes no field condition (PO; narrows 6.4, issue
    #57).** 6.4 lets `match` combine `field` with either action. An
    exception with `action: skip_engine` and `match.field` is rejected with
    `422 validation-failed` at `match.field`: a client controls which fields
    it sends, so "skip the engine when field X is present" would let any
    client switch inspection off by adding X. "This field is noisy" is
    `exclude_field`; skipping the configs needs a path or method condition.
    This narrows what `PUT /v1/exceptions` and apply accept; it stays in
    `/v1` because no release (`v0.1.0`) has shipped, and `info.version` went
    to 1.1.0. Upgrade note for dev and lab state: delete such an exception
    (or change it to `exclude_field`) before upgrading; otherwise the start
    leaves it out and activates the rest as a new revision with cause
    `start_repair` (1.4.0, issue #170; this applies to any resource that a
    later rule makes invalid, or whose engine cannot be built at start),
    whose `source_revision` is the revision repaired. That revision keeps
    the exception, to fix and write again; `shriked --check` lists it
    before the restart.
24. **Event filters, field grouping and client counts (issue #176,
    1.3.0, additive).** For the `set-mode block` preflight of
    `dev-docs/ux/shrikectl.md` section 9: `flag` and `config` filters on
    `GET /v1/events` and `/summary`; `group_by=field` and `path,field`;
    `clients` in every summary group. With `config`, `flag=would_block`
    is that config's own `detect`-mode `block` (C7's flag is per event,
    so it alone would count another config's blocks). `field` keeps "each
    event counts in exactly one group" (point 16): an event counts under
    the field of its highest-scoring finding. `clients` is a count only,
    so a client that must not see addresses (decision 0013) can still
    show how many clients a row affects. Flags and configs are read from
    the stored record JSON, so these filters and `field` cost a parse of
    each matching record; like every summary they are bounded by
    SQLite's cache and temporary files, not by the daemon's memory.
    Header names stored as `name_base64` (not UTF-8) fold to lower case
    too. For a would-block view by field, send `config` with
    `flag=would_block`: without it the grouped field can come from a
    config that did not block.
25. **Time budget on event reads (issue #176 review, 1.3.0).** An event
    list page reads for at most 2 s (shrike-events `READ_BUDGET`) and a
    summary for at most 10 s (`SUMMARY_BUDGET`; summaries have their own
    connection, so they never hold up list pages): a scan with JSON
    filters over a large store takes seconds. A list
    page cut by the budget returns what it found, possibly nothing, and a
    `next_cursor` after the last event it read (matching or not), so a
    rare filter pages through a large range in bounded steps; an empty
    page with a cursor is not the end. A summary cannot be resumed, so
    one over budget is `422 query-too-broad` (new problem type) asking
    the client to narrow `since`/`until` or add filters. `422` rather
    than `503`: retrying the same query does not help. Summaries run on
    their own read connection, so a list page never waits behind one.
26. **`Status.control_plane` (C10, issue #241, 1.5.0, additive).** The
    optional object of C10 "Planned changes" for `Status`, present exactly
    when `shriked.yaml` has a `control_plane` block: `state`,
    `last_error` `{time, code, message}`, `url`, `instance_id`,
    `last_contact_at`, `delivery` and `events_pending`, every key always
    present (`null` where not known yet). `state` and `last_error.code`
    are open enums written as plain strings with their values in the
    description, so the generated Rust client accepts values a newer
    daemon adds (typify makes an `enum` closed); the Go client's string
    types are open as long as `Valid()` is not called. The daemon sends
    the same object in the link's `status` message. Until configuration
    event upload lands, `events_pending` is `0`; `delivery` is filled in
    since 1.6.0 (point 27). `last_error.code` also lists `state_dir_permissions`
    (`state_dir/control-plane` unusable; the link stays off and the
    daemon serves), added with part A.
27. **Configuration delivery (C10, issue #241 part B, 1.6.0, additive).**
    The rest of C10's planned C3 changes. `Origin` gains `control_plane`
    (delivered resources, read-only through the API), which also carry
    `control_plane` `{url, config_set}` beside `origin` on `GET` (sent
    back, it is ignored like `origin`). A local write to a delivered
    resource or name is `409 read-only` with the extension `control_plane`
    and the fixed detail `<Kind> "<name>" is managed by the control plane
    <url> (config set <name>): change it there`. Revision `cause` gains
    `delivery` and `detach` (`detach` is written only once C10 part C
    lands; listed now so that the enum changes once). `changes[]` items
    gain operation `replaced` with `origin`, the origin now active: a file
    or delivery takes an api-origin resource's place, or the api-origin
    resource is active again. This applies to file resources too, which
    showed `updated` before (C10 "Origins and clashes" rule 2). The
    rollback result is `RollbackResult`: `WriteResult` and `skipped`, the
    api-origin resources of the target revision that a file or delivery
    keeps shadowed. `Origin`, `cause` and `operation` become open enums
    (plain strings with their values in the description), as C10's
    "Planned changes" asks of the clients, so that a client generated
    from this version decodes what a newer daemon sends. **Team 3 to
    approve** (C10 owner); team 4 for the clients.

### For the product owner and the architect

- One exception per finding field instead of one exception (7.3.4), point 11.
- Parameter renames `{n}` to `{revision}` and `{digest}` to `{ref}` (7.2),
  point 21.
- `Exception.engines` renamed to `configs` (6.3, 6.4), point 9.
- Default resources as api-origin resources in revision 1 (6.3 rule 5),
  point 1. Team 1 implements the seeding in W6; packaging (C9) installs the
  defaults file.
- Host check only for a loopback listen address (12.1), point 19.
- `skip_engine` with a field condition rejected (6.4), point 23.
- Event additions from C7, point 14: `_base64` twins for `method`, `target`
  and header names (so `method` and `target` are no longer always present),
  the flag `body_withheld`, and the finding evidence fields. Approved by the
  product owner with the merge of PR #74 (2026-12-09).

## Open points

- ~~**Client generation smoke tests** (Go and Rust)~~ Done in X8: the Rust
  client (`crates/shrike-admin-client`) and the Go client
  (`controlplane/adminapi`) are generated from this file, every example here
  is decoded by the Rust client's tests and validated by the contract suite's
  self-tests (`controlplane/contracttest`), and `scripts/check clients` fails
  when the committed clients are stale. Generator choices and the constructs
  they drop are recorded in `dev-docs/decisions/0010-admin-api-clients.md`.
- **Total size of uploaded artifacts.** Each upload is capped, but the store
  as a whole is not; a cap and its problem type (`413` or `507`) are to be
  decided with team 1.
- **Third origin in M5.** Spec 15.5 calls it `control-plane`; the
  conventions require `snake_case` (`control_plane`). To settle before M5.
- **Dot segments in the normaliser.** Point 10 relies on the `path` field
  keeping `.` and `..` segments visible; to confirm with team 1 for spec 3.2.
- **Lists have no filters** (for example exceptions by site). Additive later
  if a client needs them.
