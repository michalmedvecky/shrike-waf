# shrikectl

Command line client of the admin API, for operators, scripts and AI agents.
Owner: team 4. Design: [dev-docs/ux/shrikectl.md](../../dev-docs/ux/shrikectl.md);
what `--output redacted` may show:
[decision 0013](../../dev-docs/decisions/0013-agent-model-sees-decisions-and-counts-only.md).
Built on [shrike-admin-client](../shrike-admin-client) and clap.

M2 so far: `status`, `engines list` and `events list | show | summary |
label`. Writes and the other nouns of design section 3 come next.

```sh
sudo shrikectl status                    # exit 0: reachable and every engine ready
sudo shrikectl --output json status      # the API's JSON, unchanged
sudo shrikectl --output redacted status  # only what the WAF produced, "redacted": true
sudo shrikectl events list --since 1h --action block --limit 20
sudo shrikectl events summary --group-by path --since 7d
sudo shrikectl events label 01JDZ3K7Q4R8S6T2V9W5X1Y0AB legit   # adds exceptions; prints the undo
```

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
- Human views escape control characters in request data. Table times are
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
| `usage-error` | bad command line (exit 2) |
| `not-ready` | `status`: the daemon answers, but an engine is not `ready` (exit 1) |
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
