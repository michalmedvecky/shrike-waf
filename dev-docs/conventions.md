# Naming and UX conventions

Owned by team 4 (work package X4). Applies to every identifier an operator,
an agent or another team sees. Product and component names are fixed in
[decision 0001](decisions/0001-product-names.md). When a case is not covered
here, copy the nearest example in the [spec](spec/spec.md) and add the rule
to this page in the same pull request.

This page guides new names. Where a rule here adds something to a contract
(name formats, time formats, filter syntax), it binds only once the owning
team writes it into that contract (C3 `openapi.yaml`, C4 config schemas) with
the usual approvals; until then the spec wins.

## The one rule

One concept has one name everywhere: in config, API, CLI, metrics, logs and
docs. `fail_mode` is `fail_mode` in Site resources, in the API's JSON, in
`shrikectl` output and in the docs. Never introduce a synonym.

## Glossary

| Term | Means | Not to be confused with |
| --- | --- | --- |
| `engine` | An engine implementation, by kind: `ml`, `noop` | `config` |
| `config` | An `EngineConfig` resource, by name: `ml-default` | `engine` |
| `verdict` | What one engine returns for a transaction | `action` |
| `mode` | How a policy applies an engine: `off`, `detect`, `block` | `verdict` |
| `action` | The final outcome of a transaction: `allow`, `block`, `fail_open`, `fail_closed` | `verdict` |
| `kind` | The kind of a resource (`Site`, `Policy`) or of an engine | |
| `id` | A transaction ULID, which is also its event id | |
| `revision` | The number of an activated configuration snapshot | |
| `site` | The site name a connector sends | |

## Spelling per surface

| Surface | Style | Example |
| --- | --- | --- |
| Binaries, packages, crates, Go modules | lowercase, hyphen | `shriked`, `shrike-nginx-1.26`, `shrike-proto` |
| Config keys (`shriked.yaml`) and resource fields | `snake_case` | `max_streams_per_connection`, `deadline_ms` |
| Resource kinds | `PascalCase` | `Site`, `EngineConfig` |
| API JSON fields and query parameters | `snake_case`, the same as config | `create_exception`, `min_score` |
| Enum values (config, API, labels) | lowercase `snake_case` | `skip_engine`, `exclude_field` |
| Protocol constants (wire only) | `UPPER_SNAKE` | `NEED_BODY` |
| Metrics | `shrike_` + `snake_case`, Prometheus suffixes | `shrike_requests_total`, `shrike_engine_inspect_duration_seconds` |
| nginx directives and variables | `shrike_` + `snake_case`; the switch itself is `shrike on\|off` | `shrike_timeout`, `$shrike_id` |
| CLI flags | the API field with `_` replaced by `-` | `min_score` is `--min-score` |
| Environment variables | client tools only (`shrikectl`), `SHRIKE_` + `UPPER_SNAKE`; the daemon reads none, except `NOTIFY_SOCKET`, set by systemd | `SHRIKE_ENDPOINT`, `SHRIKE_TOKEN` |

## Names chosen by operators

Resource names, site names and `instance.name` are RFC 1123 labels:
`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`. `instance.name` defaults to the
short hostname, lowercased. An invalid name is rejected where it is set
(API, resource file, `nginx -t`), never silently changed.

## API paths

- Collections are plural nouns: `/v1/engine-configs/{name}`.
- Singletons are singular nouns: `/v1/status`.
- Actions are `POST` to a verb, at the top (`/v1/apply`) or on an item
  (`/v1/revisions/{n}/rollback`).
- A sub-resource of an item or collection is a noun under it: setting an
  event's label is `POST /v1/events/{id}/label`, a computed view is
  `GET /v1/events/summary`.
- Unversioned paths are only `/healthz` and `/metrics`.
- Query booleans are `true` or `false`.

## Units and time

Put the unit in the name and use one unit per kind:

- Durations: `_ms` in config and API (`deadline_ms`), nginx time syntax in
  directives (`50ms`), `_seconds` in metrics (Prometheus base unit).
  Retention is the one exception: `max_age_days`.
- Sizes: `_bytes` (`capture_body_bytes`, `max_bytes`).
- Fractions from 0 to 1 are plain numbers. Scores are named `score`.
- Points in time are RFC 3339 in UTC with milliseconds
  (`2026-12-02T10:15:30.123Z`) in config, API, CLI output and logs. The
  field of a record's own time is `time`; other points in time end in `_at`
  (`created_at`). Time filters (`since`, `until`) also accept a duration
  back from now, such as `15m`.

## Binary data

Request data may hold any bytes, so the API never puts it in a JSON string
as if it were text. Bytes that are not guaranteed to be valid UTF-8 are
sent as standard base64 with padding (RFC 4648 section 4) in a field whose
name ends in `_base64`, for example `prefix_base64`. Where the value is
usually text (a header value), the field carries the text when it is valid
UTF-8 and is replaced by its `_base64` twin when it is not, so exactly one
of the two is present and nothing is lost. Lengths count bytes, never
characters.

## Defaults

- Every `shriked.yaml` key and every optional resource field has a default
  that is safe and works. A missing key means the default; there is no
  "required unless". Fields that identify or link resources (`name`,
  `policy`, `engine`) are required.
- A key that names what an optional block connects to is required inside
  that block (`control_plane.url`); the block itself is optional and absent
  by default. This is the only such key.
- A new key needs a sentence in its pull request saying why the default is
  not enough (AGENTS.md principle 1).
- Booleans are positive statements (`inspect`, not `skip_inspect`). The
  default is the safe, working choice, whatever its value.
- Unknown keys are an error that names the key and the file.

## Messages

Errors, logs and API problem details have one shape: **what failed, where,
and what to do**.

- Lowercase first word (except names and kinds such as `Policy`), no
  trailing period, so that messages chain cleanly
  (`loading resources: invalid config ...`).
- Name the thing: the key path, file and line, resource kind and name, or
  the referrer that blocks a delete.
- Suggest the fix when there is one obvious fix.
- Never print secrets, tokens or request payloads.
- A value error is `<key path>: <value> <rule>`, the value as written in
  the input (quoted when it is a string), the rule naming what is allowed.
  The key path is dotted in `shriked.yaml` and a JSON Pointer in resources.

```text
invalid config /etc/shrike/shriked.yaml line 7: api.listn: unknown key (did you mean api.listen?)
invalid config /etc/shrike/shriked.yaml line 9: events.redaction: "detct" is not one of: default, none
/etc/shrike/resources/a.yaml line 5: /engines/0/mode: "detct" is not one of: off, detect, block (did you mean detect?)
cannot delete Policy "default": used by Site "default"
```

API problem `type` values are `urn:shrike:problem:<kebab-case>`: absolute, so
they mean the same when relayed through the control plane, and tied to no
domain. The namespace is deliberately unregistered. `title` is a fixed
sentence per type; `detail` carries the specifics.

## Logs

JSON lines with the keys `time`, `level`, `msg`, then context fields from
the glossary (`site`, `id`, `revision`, `engine`, `config`). Levels: `error`
(an operator must act), `warn` (degraded but serving), `info` (state
changes: start, stop, reload, revision), `debug`, `trace`. The default is
`info`.

## Command line

Applies to `shriked` subcommands (such as `shriked events export`) and to
`shrikectl`:

- Commands are lowercase words: `shrikectl events list`.
- Every command that prints data accepts `--output json` and then prints
  the API's JSON unchanged.
- Exit codes: 0 success, 1 error, 2 usage error. Errors go to stderr in the
  message format above.

## Known gaps in the spec

The spec predates these rules in a few places. Each is a contract change
for the owning team (spec 14.4) and is tracked as an issue, not changed here:

- Addresses use two formats: `connector.socket` takes a bare path, while
  `shrike_socket` takes `unix:/path`. Proposed: one format (`unix:/path` or
  `host:port`) everywhere.
- `Exception.engines[]` does not say whether it holds engine kinds or config
  names.
