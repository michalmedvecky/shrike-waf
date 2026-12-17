# shrikectl

Command line client of the admin API, for operators, scripts and AI agents.
Owner: team 4. Design: [dev-docs/ux/shrikectl.md](../../dev-docs/ux/shrikectl.md);
what `--output redacted` may show:
[decision 0013](../../dev-docs/decisions/0013-agent-model-sees-decisions-and-counts-only.md).
Built on [shrike-admin-client](../shrike-admin-client) and clap.

First slice (M2): `status` and `engines list`. Events, writes and the
other nouns of design section 3 come next.

```sh
sudo shrikectl status                    # exit 0: reachable and every engine ready
sudo shrikectl --output json status      # the API's JSON, unchanged
sudo shrikectl --output redacted status  # only what the WAF produced, "redacted": true
```

## Layout

| File | What |
| --- | --- |
| `src/cli.rs` | The clap tree (noun, then verb) and the `--output` scan that makes it sticky. |
| `src/discovery.rs` | Endpoint and token: flag, `SHRIKE_ENDPOINT`/`SHRIKE_TOKEN`, `api.*` of `/etc/shrike/shriked.yaml`, defaults. Under `--output redacted`: flags are usage errors, the environment is ignored. |
| `src/problem.rs` | Exit codes 0/1/2/3 and the message table of design section 5. |
| `src/redact.rs` | The allow-list redaction. Every command declares a `Rule` for its response; fields it does not name are dropped. |
| `src/status.rs`, `src/engines.rs` | One file per noun. |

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
and the built binary for its exit codes.
