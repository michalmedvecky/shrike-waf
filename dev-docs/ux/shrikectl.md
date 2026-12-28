# `shrikectl` design note

Owner: team 4 (work package M2-prep, issue #34). With: team 3 (client,
API), team 5 (packaging). Status: proposal. Builds on spec 15.1, the admin
API contract (C3), [decision 0010](../decisions/0010-admin-api-clients.md)
and the [conventions](../conventions.md). The agent side is in
[ai-skill.md](ai-skill.md).

## 1. Who uses it, for what

| User | Where | Typical use |
| --- | --- | --- |
| Operator | a shell on the WAF host, `sudo` | the tasks below, by hand |
| AI agent | the same host, through the [skill](ai-skill.md) | the same tasks, redacted JSON output, confirmation in chat |
| Script, CI | the host or a pipeline | `apply`, `status` as a health gate |

The operator tasks are those of the acceptance scenario (spec 14.3):

| Task | Command |
| --- | --- |
| Is it running, and is it blocking? | `shrikectl status` |
| What did it see? | `shrikectl events list`, `events summary` |
| Look at one request | `shrikectl events show <id>` |
| Fix a false positive | `shrikectl events label <id> legit` |
| Detect to block | `shrikectl policies set-mode block` |
| Change config from a file | `shrikectl apply -f site.yaml` (`--dry-run` to validate) |
| Undo | `shrikectl revisions rollback <n>` |
| Re-read `/etc/shrike/resources/` | `shrikectl reload` |

## 2. The default path: zero flags

```console
$ sudo shrikectl status
shriked 0.2.0 on web-01, up 3d 4h, revision 7
connectors   2 (unix)
engines      ml-default (ml): ready
sites        default -> policy default: ml-default detect
events       24h: 1290 (would_block 31, blocked 0, fail_open 0)
```

No endpoint, no token, no config file. `shrikectl` finds both in this
order; the first hit wins:

| Setting | 1. Flag | 2. Environment | 3. `/etc/shrike/shriked.yaml` | 4. Default |
| --- | --- | --- | --- | --- |
| Endpoint | `--endpoint URL` | `SHRIKE_ENDPOINT` | `api.listen` (and `api.tls`: `https`) | `http://127.0.0.1:7480` |
| Token | `--token-file PATH` | `SHRIKE_TOKEN` | `api.token_file`; none if `api.auth: none` | `/etc/shrike/api-token` |

- Reading `shriked.yaml` is what makes the default path flagless: an
  operator who moved the port or the token file does not have to tell
  `shrikectl` again.
- The token file is `shrike:shrike 0600` (contract C9), and must stay so,
  because `www-data` is in group `shrike`. So the default path is `sudo`.
  Same as X7 S10. See open question 1. An agent gets an opt-in sudoers
  drop-in limited to `shrikectl --output redacted *` instead
  ([ai-skill.md, section 3](ai-skill.md#enforcement-a-sudoers-drop-in)).
- With `--output redacted`, `--endpoint` and `--token-file` are usage
  errors (exit 2): under the agent's sudoers drop-in they would let root
  read any file or send the token anywhere. Endpoint and token then come
  from `shriked.yaml` or the defaults.
- There is **no `--token` flag**: a token on the command line shows in `ps`
  and shell history. `SHRIKE_TOKEN` exists for remote use (the M5
  gateway), where no file is local.
- There is **no `shrikectl` config file** in M2. Spec 15.1 allows one; the
  daemon's own file and two environment variables cover a single host. A
  file with named contexts (many instances) waits for M5, when there is
  more than one target.

## 3. Command tree

Noun, then verb. Nouns are the API's collection names, so one concept has
one name in the API path, the CLI, the provider and the UI. Verbs are few
and the same on every noun.

```text
shrikectl status                                   GET /v1/status (+ /healthz)

shrikectl events list    [filters] [--limit N] [--cursor C]   GET /v1/events
shrikectl events show    <id>                                 GET /v1/events/{id}
shrikectl events summary --group-by reason|path|field|client|site[,...]
                                                              GET /v1/events/summary
shrikectl events label   <id> legit|attack|none [--create-exception=false]
                                                              POST /v1/events/{id}/label

shrikectl sites          list | show <name> | delete <name>
shrikectl policies       list | show <name> | delete <name>
shrikectl policies       set-mode <mode> [--policy P] [--config C]
                                                              PATCH /v1/policies/{P}/engines/{C}
shrikectl engine-configs list | show <name> | delete <name>
shrikectl exceptions     list | show <name> | delete <name>

shrikectl apply  -f <file|->  [--dry-run]                     POST /v1/apply
shrikectl reload              [--dry-run]                     POST /v1/reload

shrikectl revisions list | show <n>
shrikectl revisions rollback <n> [--dry-run]                  POST /v1/revisions/{n}/rollback

shrikectl artifacts list | show <ref> | upload <file|-> | delete <ref>
shrikectl engines   list | schema <kind>
```

Rules:

- **Filters are the API's query parameters**, `_` to `-`:
  `--since 15m --site shop --action block --flag would_block --reason
  ml.sqli --min-score 0.8 --label none --client 203.0.113.0/24 --path
  /search`.
- **`show` prints the resource as YAML in human mode**, the same schema as a
  resource file, so `show` then edit then `apply -f` is a round trip.
- **Every write accepts `--dry-run`** (the API has `dry_run` on every
  write) and **`--yes`** (skip the confirmation of section 6).
- **One page per call.** Lists print one page (the API's `limit`, default
  100) and, if there is more, the command for the next page. There is no
  `--all`: an agent that pulls a week of events into its context is the
  failure we want to avoid.
- **CI checks coverage**: every `operationId` in `openapi.yaml` maps to a
  command, the way the contract suite checks its own coverage (0010).

### One deliberate departure from spec 15.1

Spec 15.1 says "every API operation is a subcommand". Three kinds of
operation get no command of their own:

- `PUT` on the four kinds: `apply -f` does the same for one resource or
  many, atomically. Four `put` commands would be a second way to do one
  thing.
- `getHealth` is folded into `status`, which is where an operator looks.
- `getMetrics`: its reader is Prometheus, and the endpoint needs no token
  by default (`api.metrics_public: true`). A person who wants the raw text
  runs `curl -s http://127.0.0.1:7480/metrics`; a `metrics` command would
  only repeat that. The CI coverage check lists these three as exempt.

### `set-mode` finds its target

On a default install there is one policy (`default`) with one engine entry
(`ml-default`). `set-mode` defaults `--policy` to `default` and `--config` to
the policy's only entry, so detect to block is:

```console
$ sudo shrikectl policies set-mode block
Policy default, config ml-default: detect -> block

In the last 7 days, 31 requests would have been blocked:
  reason     path            field        events  clients
  ml.sqli    /search         query q          22       19
  ml.xss     /comment        form body         6        6
  ml.sqli    /api/orders     json id           3        1
  (label any legitimate one first: shrikectl events label <id> legit)

Switch to block? [y/N] y
revision 8: Policy default updated
undo: shrikectl revisions rollback 7
```

When the policy has several entries:

```text
error: Policy "default" has 2 engines (ml-default, crs); name one with --config
```

`clients` is the number of distinct client addresses in the row, so the
operator (and the skill, which sees no addresses) can tell one noisy client
from many ordinary users. The preflight uses the would-block filter, the
`path,field` grouping and the distinct-client count of section 9 (API
additions).

## 4. Output

**Human by default; `--output json` prints the API's JSON unchanged**
(conventions, "Command line"). `--output redacted` is the JSON with every
piece of request data removed, for every command (events, summaries,
exceptions, revisions); it exists for agents and is specified in
[ai-skill.md, section 3](ai-skill.md#3-privacy-what-the-model-may-see).

- **`--output` is sticky**: given twice, exit 2. Otherwise
  `--output redacted --output json` would escape the sudoers drop-in.
- **No `SHRIKE_OUTPUT` variable.** Debian's `sudo` resets the environment
  (`env_reset`), so a variable set by an agent harness would be dropped
  silently and the agent would get full output. The sudoers drop-in
  enforces the format instead.

Human output rules:

- Columns use the API field names in capitals (`ACTION`, `REASON`).
- Times are local in tables, RFC 3339 UTC in `show` and in JSON.
- Every write ends with the new revision and the undo command.
- Request data is shown to the operator (it is their terminal) but cut to
  the width of the terminal.

```console
$ sudo shrikectl events list --since 1h --limit 3
TIME      ID                          SITE     ACTION  REASON   SCORE  FIELD    TARGET
09:15:30  01JDZ3K7Q4R8S6T2V9W5X1Y0AB  default  allow*  ml.sqli  0.97   query q  /search?q=1%27%20OR%201%3D1--
09:14:02  01JDZ3J1A0B2C3D4E5F6G7H8J9  default  allow*  ml.xss   0.88   form c   /comment
09:11:47  01JDZ3EZ0000000000000000KM  default  allow   -        -      -        /index.html (sampled)
* would_block: an engine in detect mode would have blocked it
more: shrikectl events list --since 1h --limit 3 --cursor eyJ0IjoiMjAy...
```

```console
$ sudo shrikectl events label 01JDZ3K7Q4R8S6T2V9W5X1Y0AB legit
event 01JDZ3K7Q4R8S6T2V9W5X1Y0AB labelled legit
exception created: event-01jdz3k7q4r8s6t2v9w5x1y0ab-query-6b86b273
  site default, GET /search exact, field query q, exclude_field from ml-default
revision 9
undo: shrikectl events label 01JDZ3K7Q4R8S6T2V9W5X1Y0AB none
  (none clears the label; it does not restore an earlier attack label)
```

`legit` creates exceptions by default (the API's `create_exception: true`),
because removing the false positive is why an operator labels. The undo is
the label `none`, which removes exactly the exceptions this label created
(C3, `labelEvent`). `--create-exception=false` only records the label.

## 5. Errors and exit codes

| Exit | Means |
| --- | --- |
| 0 | done; for `status`: reachable, and every engine `ready` |
| 1 | error (API problem, unreachable daemon, unreadable token); for `status`: degraded or unreachable |
| 2 | usage error (unknown command or flag, bad value) |
| 3 | not done: confirmation declined, or needed and no terminal to ask |

`status` exits 1 both when the daemon is degraded and when it is
unreachable, deliberately for M2: a health gate needs only "ready or not",
and the message says which. A separate code waits for a caller that must
tell them apart.

Exit 3 is the one addition to the conventions (0, 1, 2). Reason: a script
or agent that forgot `--yes` must be able to tell "nothing happened, ask the
user" from "it failed"; reading stderr for that is fragile.

Errors go to stderr in the conventions' shape: what failed, where, what to
do. With `--output json` or `redacted`, stderr carries the problem details
object unchanged (client-side errors get a problem object of the same shape),
so an agent parses one format.

| API problem `type` | `shrikectl` says |
| --- | --- |
| (no connection) | `cannot reach shriked at http://127.0.0.1:7480: connection refused; is it running? (systemctl status shriked)` |
| (token unreadable) | `cannot read the API token /etc/shrike/api-token: permission denied; run with sudo` |
| `unauthorized` | `the API token was rejected (/etc/shrike/api-token); if the daemon was reinstalled, its token changed` |
| `rate-limited` | `too many failed logins to the API; wait a second and check the token` |
| `forbidden-origin` | `the API refused the request's Host or Origin; use the address in api.listen, not a host name` |
| `not-found` | `Policy "defualt" does not exist (Policies: default)` |
| `read-only` | `Policy "default" is defined in /etc/shrike/resources/web.yaml; edit the file, then: shrikectl reload` |
| `in-use` | `cannot delete EngineConfig "ml-default": used by Policy "default"` |
| `precondition-failed` | `Policy "default" changed since it was read (revision 9); run the command again` |
| `validation-failed` | one line per `errors[]` entry: `web.yaml line 9: Policy "default" /engines/0/mode: "detct" must be off, detect or block` |
| `payload-too-large` | `the artifact is larger than the API accepts (256 MiB)` |
| `unavailable` | `shriked is up but cannot serve verdicts: <detail>; see journalctl -u shriked` |
| `internal-error` | `shriked failed: <detail>; nothing was changed. See journalctl -u shriked` |
| unknown type | the problem's `title` and `detail`, by status |

The daemon's `detail` is printed as is when it already names the thing;
`shrikectl` adds only the next step it knows better (a command to run).
Client-side errors get `urn:shrike:problem:` types too
(`daemon-unreachable`, `token-unreadable`, `confirmation-required`), so the
table of types stays one table; team 3 registers them in the contract
README as client-only.

## 6. Confirmation

Spec 15.1: commands that reduce protection ask first. `shrikectl` adds one
case, switching to block, because blocking legitimate users is the main way
a WAF breaks a site.

| Asks | Why |
| --- | --- |
| `set-mode detect` or `off` | reduces protection (spec) |
| `set-mode block` | can block real users; shows the preflight of section 3 |
| `revisions rollback` | reduces protection (spec); shows what changes |
| `apply` that sets a mode lower, adds `skip_engine`, or removes an engine entry | reduces protection (spec) |
| `apply` that sets an engine entry to `block` (a new entry or policy included) | can block real users, as `set-mode block` |
| `delete` of a policy entry's config or of a site | reduces protection |
| `events label ... legit` | **no**: the derived exceptions are `exclude_field`, one exact path and field; the output shows them and the undo |

Every confirmation shows the dry-run result first (the API's `dry_run`), and
the write sends `If-Match` with the `ETag` read for the preview, so nothing
changes between "what you saw" and "what you approved". `--yes` skips the
question; without a terminal and without `--yes`, exit 3.

## 7. Files or API

Two homes for resources, one rule: **each resource lives in one home.**

| | Files in `/etc/shrike/resources/` | API (`apply`, `label`, `set-mode`) |
| --- | --- | --- |
| For | configuration management (Ansible, Salt), reviewed in git | operators by hand, agents, the provider (M7) |
| Origin | `file`, read-only through the API | `api`, kept in `state_dir` |
| Activate | `shrikectl reload` (or `SIGHUP`) | the write itself |
| Validate | `shrikectl reload --dry-run`; `shriked --check` offline (X7 S7) | `shrikectl apply --dry-run -f` |
| Rollback | revert the file | `shrikectl revisions rollback` |

`apply -f` takes the same multi-document YAML as the resource files, so a
file can move between homes unchanged. `list` shows an `ORIGIN` column, and
a write to a file-origin resource says which file to edit (section 5).
`reload` exists although `SIGHUP` does the same, because it prints the
validation errors instead of leaving them in the journal.

## 8. Language and packaging

- **Rust, on `crates/shrike-admin-client`.** The client is generated from
  the contract and CI fails when stale (0010), so the CLI cannot drift from
  the API. It is blocking (ureq), which fits a CLI. `clap` for arguments.
  Crate `crates/shrikectl/` (spec 2.2).
- **In the `shrike` package**, as `/usr/bin/shrikectl`, with bash and zsh
  completion. Reason: the operator installs one package and has the tool;
  CLI and daemon come from the same commit, so they speak the same API
  version. Size cost is a few MB.
- **Also a static binary** (musl, x86-64 and ARM64) on each GitHub release,
  for a workstation or an agent that talks to the M5 gateway.
- **TLS:** the client is plain HTTP today (0010). Loopback needs nothing
  more. `https` is needed before M5 (gateway) or for `api.tls`; team 3 adds
  it to the transport, rustls only.

## 9. What the API needs for M2 (additive, `/v1`)

For team 3. Without these, the preflight and the false-positive view page
through every event on the client.

| Need | Addition | Used by |
| --- | --- | --- |
| would-block events only | `flag` filter on `GET /v1/events` and `/summary` (`flag=would_block`) | `set-mode block` preflight, skill |
| one config among several | `config` filter (EngineConfig name) | preflight with two engines |
| false-positive clusters | `group_by=field` (finding field kind and name) on `/summary`, and two-level grouping `path,field` | preflight table, skill, M6 grouping |
| how many clients per row | `clients` (distinct client addresses) in every `/summary` row | preflight `clients` column, skill (which sees no addresses) |
| learning to protective | site coverage report and state switch (spec 15.1); shape from team 2 and team 3 | skill procedure, `sites` commands |

## 10. Not in `shrikectl`

| Not | Instead |
| --- | --- |
| Editing `shriked.yaml`, the token, TLS | the file and `systemctl restart shriked`; the API never changes daemon config (spec 7.3.7) |
| Installing, nginx config | the packages and `docs/`; the skill guides an agent through it |
| Event export | `shriked events export` reads the store directly (no API) |
| `--follow`, TUI, watch mode | `watch shrikectl events list --since 5m`; revisit with demand |
| Several instances, contexts | M5 gateway |
| Calling a language model | M3 rule authoring adds it, behind the provider setting of 15.3 |
| A `put` per kind, an `edit` that opens `$EDITOR` | `show` then `apply -f` |
| Metrics | Prometheus, or `curl -s http://127.0.0.1:7480/metrics` (section 3) |

## 11. The same nouns and flows in the provider (M7) and the dashboard (M6)

Not designed here; this fixes only what they must share with `shrikectl`.

| Concept | API | `shrikectl` | OpenTofu (M7) | Dashboard (M6) |
| --- | --- | --- | --- | --- |
| Site | `/v1/sites` | `sites` | `shrike_site` | Policy page, per site |
| Policy, mode | `/v1/policies`, `PATCH .../engines/{config}` | `policies`, `set-mode` | `shrike_policy` (`engines[].mode`) | Policy page, mode switch |
| EngineConfig | `/v1/engine-configs` | `engine-configs` | `shrike_engine_config` | Policy page |
| Exception | `/v1/exceptions` | `exceptions` | `shrike_exception` | Event explorer, reclassify |
| Label | `POST /v1/events/{id}/label` | `events label` | none (exceptions from labels are not in state, spec 15.7) | bulk reclassify = one label call per event |
| Revision | `/v1/revisions` | `revisions`, `rollback` | none (the plan is the history) | Policy page, history |
| Artifact | `/v1/artifacts` | `artifacts` | `shrike_artifact` | Inventory |

Shared flows:

- **Detect to block** shows the same would-block preflight (section 3) in
  the CLI, the dashboard's mode switch and the skill. The provider cannot
  ask; its docs tell the operator to run the preflight before `tofu apply`.
- **Preview, confirm, write with `If-Match`** (section 6) is the pattern
  for every protection-reducing change in the dashboard too.
- **Every write shows its revision and its undo.**
- **One home per resource** (section 7): files, OpenTofu, or the API by
  hand. The provider owns what it creates; `ORIGIN` and, in M5,
  `control-plane` show who owns the rest.
- The dashboard is served from the operator's own `shrike-cp`, so it shows
  request data in full. If it ever gets an assistant backed by a cloud
  model, that assistant uses the redacted view of
  [ai-skill.md](ai-skill.md#3-privacy-what-the-model-may-see).

## 11a. As built (M2)

The resource and write commands follow sections 3 to 7, with these
differences; details in [crates/shrikectl/README.md](../../crates/shrikectl/README.md):

- **Preflight of `set-mode block`** shows allowed events with a detection,
  by reason, over 7 days, and says it is an upper bound, until the
  would-block filter, `path,field` grouping and `clients` count of
  section 9 exist (issue #176).
- **`apply` and `revisions rollback` have no `If-Match`** in the API, so
  for them "what you saw is what is changed" is not enforced; `set-mode`
  and `delete` send it.
- **What asks** for `apply`: a lower mode, a removed engine entry, a new
  or changed `skip_engine` exception, and an engine entry that becomes
  `block` (from a lower mode, or new), like `set-mode block`, but without
  its preflight. A site moved to a weaker policy or a less sensitive
  engine config does not ask. To decide, `apply` reads each policy and
  `skip_engine` exception of the file; only a 404 means "new". Any other
  error (401, 500, no answer) stops `apply` before it writes, so a failed
  read never skips the question.
- **Undo after `apply` and `revisions rollback`** says that the rollback
  also undoes any other write made since the preview, since without
  `If-Match` such a write is not detected.
- **Derived exception names** (`event-<id>-<kind>-<8 hex>`, the hash of
  the field name) show the hash as `{h}` in every redacted view (events,
  writes, revisions, resources, problems; one rule, `redact::Rule::Name`):
  a dictionary attack on 8 hex digits recovers common field names.
- **Redacted problems** keep only `type`, `title`, `status` and the
  structure of `errors[]`; `detail` and messages become placeholders,
  because a reload or rollback error can quote an exception derived from
  an event.
- **Control plane link (C10, M5).** `status` shows the link; `status
  --wait <duration>` waits out `enrolling`/`connecting` and exits 0 only
  on `connected` (new client problem `not-connected`). Redacted views keep
  the link's state, error code and time, counts, delivery digest and
  config sets, a change's `origin`, rollback `skipped` and a delivered
  resource's config set; never the control plane url or its error text.
  Delivered resources show their config set in `list` and `show`.

## 12. Open questions for the product owner

Ranked by how much M2 depends on the answer. The skill's questions are in
[ai-skill.md, section 7](ai-skill.md#7-open-questions-for-the-product-owner);
the two lists share one ranking there.

1. **Token access: `sudo` only, or an admin group?** The token must not be
   readable by group `shrike` (`www-data` is in it). A second group,
   `shrike-admin` with the token at `0640`, would let named users run
   `shrikectl` without `sudo`, but adds a group, a packaging rule and a
   second way to hold a secret, and could not force redacted output for an
   agent. **Recommendation:** `sudo` only in M2; agents through the opt-in
   sudoers drop-in (ai-skill.md open question 2).
2. **Ask before switching to block.** Spec 15.1 asks only before reducing
   protection. **Recommendation:** ask in both directions, with the
   preflight; a false block outage is the costliest WAF mistake.
3. **No per-kind `put` and no `metrics` command** (departure from 15.1,
   section 3). **Recommendation:** accept; `apply -f` and `curl` cover
   them.
4. **Exit code 3 for "not confirmed"**, added to the conventions.
   **Recommendation:** accept.
5. **`shrikectl` in the `shrike` package** plus a static release binary,
   not a separate package. **Recommendation:** accept; a `shrike-cli`
   package only if M5 users want it without the daemon.
