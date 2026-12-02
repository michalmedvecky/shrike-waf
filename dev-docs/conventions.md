# Naming and UX conventions

Owned by team 4 (work package X4). Applies to every identifier an operator,
an agent or another team sees. Product and component names are fixed in
[decision 0001](decisions/0001-product-names.md). When a case is not covered
here, copy the nearest existing example in the [spec](spec/spec.md) and add
the rule to this page in the same pull request.

## The one rule

One concept has one name everywhere: in config, API, CLI, metrics, logs and
docs. `fail_mode` is `fail_mode` in `shriked.yaml`, in the JSON of the API, in
`shrikectl` output and in the docs. Never introduce a synonym.

## Spelling per surface

| Surface | Style | Example |
| --- | --- | --- |
| Binaries, packages, crates, Go modules | lowercase, hyphen | `shriked`, `shrike-nginx-1.26`, `shrike-proto` |
| Config keys (`shriked.yaml`) and resource fields | `snake_case` | `max_streams_per_connection`, `deadline_ms` |
| Resource kinds | `PascalCase` | `Site`, `EngineConfig` |
| Resource names (operator-chosen) | lowercase, digits, `-`, at most 63 chars | `ml-default` |
| API paths | lowercase, plural nouns, hyphen | `/v1/engine-configs/{name}` |
| API JSON fields and query parameters | `snake_case`, same as config | `create_exception`, `min_score` |
| Enum values (config, API, labels) | lowercase `snake_case` | `fail_open`, `skip_engine` |
| Protocol constants (wire only) | `UPPER_SNAKE` | `NEED_BODY` |
| Metrics | `shrike_` + `snake_case`, Prometheus suffixes | `shrike_requests_total`, `shrike_engine_inspect_duration_seconds` |
| nginx directives and variables | `shrike_` + `snake_case` | `shrike_timeout`, `$shrike_id` |
| CLI commands and flags | lowercase words, `--kebab-case` flags | `shrikectl events list --min-score 0.9` |
| Environment variables (only if unavoidable) | `SHRIKE_` + `UPPER_SNAKE` | `SHRIKE_CONFIG` |
| Files and paths | `/etc/shrike/`, `/var/lib/shrike/`, `/run/shrike/`, `/usr/share/shrike/` | `/etc/shrike/shriked.yaml` |

## Units

Put the unit in the name and use one unit per kind:

- Durations: `_ms` in config and API (`deadline_ms`), nginx time syntax in
  directives (`50ms`), `_seconds` in metrics (Prometheus base unit).
- Sizes: `_bytes` everywhere (`capture_body_bytes`, `max_bytes`).
- Ages: `_days` for retention (`max_age_days`).
- Ratios: a plain number from 0 to 1, named `_rate` (`sample_clean_rate`).

## Defaults

- Every key has a default that is safe and works. A missing key means the
  default; there is no "required unless".
- A new key needs a sentence in its pull request saying why the default is
  not enough (AGENTS.md principle 1).
- Booleans read as positive statements and default to `false` unless the
  safe choice is `true` (`metrics_public: true` is the exception and is
  documented as such).
- Unknown keys are an error, with the key and the file in the message.

## Messages

Errors, logs and API problem details follow the same shape: **what failed,
where, and what to do**.

- Plain English, sentence case, no trailing period in one-line messages.
- Name the thing: the key path, file and line, resource kind and name, or
  the referrer that blocks a delete.
- Suggest the fix when there is one obvious fix.
- Never print secrets, tokens or request payloads.

```text
invalid config /etc/shrike/shriked.yaml line 7: unknown key api.listn (did you mean api.listen?)
cannot delete Policy "default": used by Site "default"
```

API problem `type` values are stable URNs, `urn:shrike:problem:<kebab-case>`
(no domain to own or keep alive); `title` is a fixed sentence per type and
`detail` carries the specifics.

## Logs

JSON lines with the keys `ts`, `level`, `msg`, then context fields in
`snake_case` (`site`, `revision`, `engine`). Levels: `error` (needs an
operator), `warn` (degraded but serving), `info` (state changes: start,
stop, reload, revision), `debug`, `trace`. The default is `info`.

## Versions

Product versions are semver tags `vX.Y.Z`. The protocol, the API (`/v1`) and
the model bundle format carry their own integer versions (spec 13.2) and are
never derived from the product version.
