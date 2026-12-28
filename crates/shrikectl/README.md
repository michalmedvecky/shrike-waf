# shrikectl

Command line client of the admin API, for operators, scripts and AI agents.
Owner: team 4. Design: [dev-docs/ux/shrikectl.md](../../dev-docs/ux/shrikectl.md);
what `--output redacted` may show:
[decision 0013](../../dev-docs/decisions/0013-agent-model-sees-decisions-and-counts-only.md).
Built on [shrike-admin-client](../shrike-admin-client) and clap.

M2: `status`, `engines list|schema`, `events list|show|summary|label`,
the four resource nouns (`sites`, `policies`, `engine-configs`,
`exceptions`: `list`, `show`, `delete`), `policies set-mode`, `apply -f`,
`reload`, `revisions list|show|rollback`, `artifacts
list|show|upload|delete`.

```sh
sudo shrikectl status                    # exit 0: reachable and every engine ready
sudo shrikectl --output json status      # the API's JSON, unchanged
sudo shrikectl --output redacted status  # only what the WAF produced, "redacted": true
sudo shrikectl status --wait 60s         # after enrolment: exit 0 once the control plane link is connected
sudo shrikectl events list --since 1h --action block --limit 20
sudo shrikectl events summary --group-by path --since 7d
sudo shrikectl events label 01JDZ3K7Q4R8S6T2V9W5X1Y0AB legit   # adds exceptions; prints the undo
```

### Status and the control plane link (C10)

- With a `control_plane` block, `status` adds the link: url, state, last
  contact, the last error (code, time, message), pending events and the
  active delivery (digest, config sets with versions). The link state does
  not change the exit code.
- `--wait <duration>` (`60s`, `2m`, `1h`; a bare number is seconds) reads
  the status every second while the link is `enrolling` or `connecting`,
  and while the daemon does not answer yet (just restarted). It then
  prints the status once and exits 0 on `connected`, 1 otherwise
  (`not-connected`: a state that needs the operator, the wait ran out, or
  no `control_plane` block), naming the state and `last_error`. A state
  this `shrikectl` does not know ends the wait. Engine readiness still
  applies after a connected link.
- Redacted: `state`, `last_error` `time` and `code`, `last_contact_at`,
  `events_pending`, `delivery` (digest, config set names and versions);
  never `url`, `instance_id` or `last_error.message` (control plane text,
  also left out of the `not-connected` message). A `null` `last_error` or
  `delivery` stays `null`.

### Events

- Filters are the API's query parameters with `-` for `_` (`--since`,
  `--until`, `--site`, `--action`, `--engine`, `--reason`, `--min-score`,
  `--label`, `--client`, `--path`). One page per call; the human view ends
  with the `more:` command for the next page.
- `summary --group-by` takes what the contract has today: `reason`, `path`,
  `client`, `site`. `field`, two-level grouping (`path,field`), `--flag` and
  the `clients` count wait for the API additions of design section 9.
- `label legit` creates exceptions by default (`--create-exception=false`
  only records the label); the output lists them and the undo (`label
  <id> none`). `--dry-run` previews; `--yes` is accepted and does nothing
  (a label asks no question, design section 6).
- Human views escape control characters and bidi and zero-width format
  characters in request data. Table times are
  `HH:MM:SSZ` in UTC (design section 4 asks for local time; that needs a
  time zone library, left for later). Lines are cut to `COLUMNS` when the
  shell exports it, and left whole otherwise.
- Redacted (decision 0013): events keep ids, times, site, action, flags,
  label, revision, durations, `enforced_by`, `failure_reason` and per
  decision config, engine, mode, phase, verdict, score, reason and finding
  `field.kind`, `class`, `score`. Summaries keep `key` only for `reason`
  and `site`; every group carries `row`, its line number in the human
  table. Label results show `{path}`, `{name}` and `{h}` (the field hash
  of a derived exception name) and drop `match.method` and `reason`.

## Layout

| File | What |
| --- | --- |
| `src/cli.rs` | The clap tree (noun, then verb) and the `--output` scan that makes it sticky. |
| `src/discovery.rs` | Endpoint and token: flag, `SHRIKE_ENDPOINT`/`SHRIKE_TOKEN`, `api.*` of `/etc/shrike/shriked.yaml`, defaults. Under `--output redacted`: flags are usage errors, the environment is ignored. |
| `src/problem.rs` | Exit codes 0/1/2/3 and the message table of design section 5. |
| `src/redact.rs` | The allow-list redaction. Every command declares a `Rule` for its response; fields it does not name are dropped. |
| `src/status.rs`, `src/engines.rs`, `src/events.rs` | One file per noun. |
| `src/resources.rs` | The four resource nouns, their redaction rules, `set-mode` and its preflight. |
| `src/config.rs` | `apply -f`, `reload`, `revisions`. |
| `src/artifacts.rs` | `artifacts`. |
| `src/write.rs` | Every write: dry-run preview, confirmation, write, revision and undo. |
| `src/yaml.rs` | `show` as YAML (a small emitter, no serializer dependency) and reading `apply -f` files (YAML 1.2 booleans, as `shriked`). |

## Writes and confirmation

Every write is sent with `dry_run=true` first. `--dry-run` stops there.
A change that needs confirmation (design section 6) prints the preview and
asks `[y/N]` on stderr, reading stdin, only when stdin is a terminal;
`--yes` skips the question; no terminal and no `--yes` is exit 3
(`confirmation-required`) with the preview on stdout and nothing changed.
What asks:

| Command | Asks |
| --- | --- |
| `policies set-mode` | always (block can stop real users; detect and off reduce protection) |
| `revisions rollback` | always |
| `apply -f` | when a policy's engine entry gets a lower mode or is removed, or a `skip_engine` exception is new or changed |
| `sites delete`, `engine-configs delete` | always |
| `policies delete`, `exceptions delete`, `reload`, `artifacts` | never |

Delivered resources (origin `control_plane`): `list` shows ORIGIN as
`control_plane (<config set>)`, `show` names the config set and control
plane in a comment above the YAML, a `replaced` change prints `(by
<origin>)`, and `revisions rollback` lists its `skipped` names (shadowed
by a file or the control plane). The `read-only` message adds "edit the
file, then: shrikectl reload" only when the problem names a `file`;
otherwise (delivered, packaged artifact) the daemon's detail is shown
alone.

`set-mode` and `delete` send `If-Match` with the `ETag` read before the
preview. `apply` and `rollback` have no `If-Match` in the API, so a change
made between preview and write is not detected there.

`apply -f -` reads the file from stdin, so it cannot ask: with a change
that needs confirmation it exits 3 unless `--yes` is given.

`apply -f` sends the file's documents as they are (`Api::send_json`), not
through the generated `ApplyRequest`: the generated types ignore unknown
keys and fill defaults, and the daemon's validation (unknown keys, the
exact path of each error) must see the file. The response is still
decoded with the generated `WriteResult`.

`set-mode block` shows a preflight in human mode. Until the API has the
would-block filter of design section 9 (issue #176) it shows, for the
last 7 days, the allowed events with a detection by an engine of the
entry's kind, by reason: an upper bound, and says so.

## What `--output redacted` shows of resources and problems

| Field | Shown as |
| --- | --- |
| Site, Policy (all fields), EngineConfig `engine`, names, modes, revisions, changes (with `origin`), rollback `skipped` (kind, name), artifact metadata | as is |
| `control_plane` of a delivered resource or a `read-only` problem | `config_set` only; `url` dropped |
| A name derived from an event, `event-<id>-<kind>-<8 hex>` (the hash is of the field name), wherever a resource name is shown | `event-<id>-<kind>-{h}` (`Rule::Name`) |
| Exception `match.path.value` | `{path}` (`match.path.kind` is kept) |
| Exception `match.field.name`, `name_base64` | `{name}` (`match.field.kind` is kept) |
| Exception `match.method` | `{method}` |
| Exception `reason` | `{text}` |
| EngineConfig `spec` | `{spec}` (engine-specific; can hold paths or rules) |
| Engine schema (`engines schema`) | whole: compiled into the daemon |
| Daemon problem `detail`, `errors[].message` | `{detail}`, `{message}` |
| Daemon problem `file`, `errors[].file` | `{path}` |

Problems: `detail` and `errors[].message` could only quote the operator's
own file, which decision 0013 allows, except that exceptions derived from
events by labelling carry request paths and field names, and a reload or
rollback error can quote them. So every daemon problem keeps only its
`type`, `title`, `status`, `errors[]` `kind`/`name`/`path`/`line`,
`referrers`, `revisions` and `control_plane.config_set`. The `invalid-file` problem (a YAML error
quotes the file) and `unexpected-response` are reduced the same way (see
[Errors](#errors)). The other client-side problems are built from
`shrikectl`'s own text and are kept. The human message and `--output json`
keep everything.

## Coverage

`tests/coverage.rs` maps every `operationId` in `openapi.yaml` to a
command line and checks that clap accepts it, or lists it as exempt
(`getMetrics` and the four `put*` covered by `apply -f`). It also checks
the path `apply -f` sends by hand (`APPLY_PATH`) against `applyResources`.

A new command: add a variant to `cli::Command`, a file with its `Rule` and
human view, and print through `emit` in `lib.rs`. A rule that lets through
anything from a client or the application breaks decision 0013; each rule
has a test that seeds canary strings into the fields it must drop.

## Errors

In `--output human` an error is one `error: ` line on stderr. In `json` and
`redacted`, stderr carries the problem details object: the daemon's
(unchanged in `json`; in `redacted` through `redact::PROBLEM`, which keeps
`type`, `title`, `status` and the structure of `errors` but replaces
`detail`, `errors[].message` and `file` with placeholders), or one of these
client-side types, which have no `status` because no HTTP response exists
(`unexpected-response` is redacted the same way, since its detail can quote
the response):

| `urn:shrike:problem:` | When |
| --- | --- |
| `daemon-unreachable` | no connection (exit 1) |
| `token-unreadable` | the token file cannot be read (exit 1) |
| `config-unreadable` | `shriked.yaml` exists but cannot be read or parsed (exit 1) |
| `usage-error` | bad command line; `set-mode` on a policy with several entries and no `--config` (exit 2) |
| `confirmation-required` | a change needs confirmation: declined, or no terminal and no `--yes` (exit 3) |
| `invalid-file` | `apply -f` or `artifacts upload`: the file cannot be read, or is not YAML resources (exit 1) |
| `not-ready` | `status`: the daemon answers, but an engine is not `ready` (exit 1) |
| `not-connected` | `status --wait`: the control plane link is not `connected` (exit 1) |
| `unexpected-response` | a success body the contract does not describe, or in `redacted` one that is not JSON (exit 1) |
| `client-error` | the request could not be built, or the endpoint is https (`api.tls`), which is not supported yet (exit 1) |

## Tests

```sh
cargo test -p shrikectl
```

Unit tests next to the code (discovery precedence, `--output` stickiness,
exit codes, problem messages, redaction). `tests/status.rs` starts a real
`shriked` in-process (the `noop` engine, API on an ephemeral loopback port,
files under `/tmp`) and runs `status` in all three modes, `engines list`,
and the built binary for its exit codes. `tests/events.rs` adds an event
store and a scripted connector that sends requests with canary strings in
every client-controlled place (method, path, query, headers, user agent,
cookie, form and JSON fields, client and peer addresses); every `events`
command runs with `--output redacted` and fails on any canary in stdout or
stderr, while `--output json` must show them (so the seeding is checked).
Unit tests in `src/events.rs` cover what no real engine produces yet (the
decision message, tags, evidence, `_base64` twins) with fixtures checked
against the contract's generated types.
`tests/writes.rs` (harness in
`tests/daemon/`) runs detect to block and rollback, `apply` with invalid
input, confirmation exit 3 through the binary with no terminal,
file-origin resources and `reload`, and canary checks of the redacted
views. Unit tests with a fake transport (`api::fake`) check that
`set-mode` and `delete` send `If-Match` and that a 412 changes nothing,
and that `apply` treats only a 404 as "new". One test is ignored:
`artifacts show|delete` with a `sha256:` reference get 400 because
`shrike-api` does not percent-decode path segments and the generated
client encodes `:` (issue #176, team 3).
