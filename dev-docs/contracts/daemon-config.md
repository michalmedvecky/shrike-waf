# C4 (draft): daemon configuration and fixed limits

Status: **draft**, proposed with W5 (PR for issue #18). Owner: team 1.
Consumers: team 3 (control plane, API), team 4 (docs, OpenTofu, AI skill),
team 5 (deployment tests). It needs approval from those leads before it
counts as a contract.

This page states what `shriked` accepts in `shriked.yaml` (spec 6.2), the
limits that are fixed in code and not configurable, and the validation
rules for resources that go beyond the C3 OpenAPI document.

## `shriked.yaml`

Default path `/etc/shrike/shriked.yaml`. A missing file at the default path
means every default; a path given with `--config` must exist. Unknown keys
are errors. Every error names the file and the full key path, then the
value and what is allowed (`connector.max_streams_per_connection: 0 must
be from 1 to 65536`, `api.listn: unknown key (did you mean api.listen?)`).
Syntax, type and unknown-key errors also give the line. Resource errors
have the same shape with a JSON Pointer as the path
(`/engines/0/mode: "detct" is not one of: off, detect, block`); the admin
API returns that pointer and message in a `422`. The file is read at start
only; `SIGHUP` re-reads resources, not this file.

| Key | Default | Rule |
| --- | --- | --- |
| `instance.name` | host name, else `shriked` | RFC 1123 label |
| `instance.labels` | `{}` | keys snake_case, at most 63 characters |
| `connector.socket` | `/run/shrike/shriked.sock` | a bare absolute path (no `unix:` prefix: the key names the transport), at most 100 bytes |
| `connector.tcp_listen` | `null` | loopback address and port only |
| `connector.max_streams_per_connection` | `4096` | 1 to 65536; sent in `HELLO_ACK` |
| `api.listen` | `127.0.0.1:7480` | loopback address and port only in this build (no TLS yet); spec 6.2 allows a non-loopback `listen` with `auth: token` and `tls` once TLS exists |
| `api.auth` | `token` | `token` or `none` |
| `api.token_file` | `/etc/shrike/api-token` | absolute path |
| `api.tls` | `null` | `{cert_file, key_file}`, absolute paths; not implemented yet, so a config that sets it is invalid (also for `shriked --check`) |
| `api.metrics_public` | `true` | |
| `runtime.worker_threads` | `auto` | `auto` or 1 to 1024 |
| `resources_dir` | `/etc/shrike/resources` | absolute path |
| `state_dir` | `/var/lib/shrike` | absolute path |
| `events.max_bytes` | `1073741824` | at least 1 MiB and at least 64 times `events.capture_body_bytes`, so that one event always fits; bytes in use by the event store, its WAL excluded (C7) |
| `events.max_age_days` | `7` | 1 to 3650 |
| `events.capture_body_bytes` | `8192` | at most 1 MiB |
| `events.clean_sample_ratio` | `0.0` | 0 to 1 (renamed from `sample_clean_rate`, #41) |
| `events.redaction` | `default` | `default` or `none`; `none` turns redaction and withholding off for lab and honeypot instances only, with an error log at every start and reload and the gauge `shrike_events_redaction_disabled` (C7, product owner decision 2026-12-09) |
| `events.redact_names` | `[]` | extra sensitive-name strings, added to the default list of contract C7; each 1 to 64 printable ASCII characters, compared like the default list (ASCII case, `-` and `_` ignored); at most 64 entries. Spec 6.7 lets operators extend redaction, and application-specific secret names (`pin`, `iban`) cannot be listed in advance. A string that is empty once `-` and `_` are removed is rejected (it would match every name). |

| `control_plane` | `null` | object; `null` or absent means no link and nothing outbound. Defined by C10, [control-plane-link.md](control-plane-link.md) ("`shriked.yaml`: the control_plane block"); the rows below repeat its rules as `shriked` enforces them |
| `control_plane.url` | none; required in the block | `https://host` or `https://host:port`: a DNS name (letters, digits, `.`, `-`), an IPv4 literal or a bracketed IPv6 literal, a port from 1 to 65535; no path (not even a trailing `/`), query, fragment or userinfo. The scheme and host are compared without case; the port defaults to 443, so `https://cp.example` and `https://cp.example:443` are the same origin for the credential |
| `control_plane.enrolment_token_file` | `/etc/shrike/enrolment-token` | absolute path |
| `control_plane.ca_file` | `null` | absolute path to PEM CA certificates; when set, only these are trusted |
| `control_plane.proxy` | `null` | `http://host:port`, the port required; no userinfo, path or query |

`shriked --check` checks the block's syntax and these rules. It does not
read the token file or `ca_file`: neither affects serving, and a reload
(which runs `--check`) must not be refused for them; the link reports
them in `Status.control_plane` instead. Like every key here, the block
takes effect at restart; a reload does not re-read it.

YAML is read with strict booleans: only `true` and `false` are booleans, so
`mode: off` stays the string `off`.

## Fixed limits

Not configurable; changing one is a change to this contract.

| Limit | Value | Source |
| --- | --- | --- |
| Time to receive `HELLO` after connect | 5 s | C2 |
| Time for a started frame to complete | 5 s | C2 |
| Open connector connections | 256 | C2; further connections are closed at once |
| Drain time on graceful stop | 5 s | spec 6.1 |
| Idle limit while waiting for the request body after `NEED_BODY`: the longest gap before the first `REQ_BODY` and between two of them (the deadline is paused meanwhile; past it the fail mode applies with reason `deadline`) | 60 s | spec 3.6, decision 0007; `shrike_core::pipeline::BODY_WAIT` |
| A write to a connector that makes no progress (it stopped reading) closes the connection | 5 s | C2 frame timeout |
| Size of a YAML file (config or resources) | 4 MiB | |
| Revisions kept | 50 | C3 |
| Observer (log phase) queue | 4096 | dropped and counted when full |
| Event queue | 4096 events or 64 MiB of records, whichever is reached first; a record counts against the 64 MiB from the moment it is queued until its batch is committed or dropped | C7; dropped and counted when full |
| Event writer batch | at most 512 events or 100 ms | C7 |
| Event retention run | every 60 s, and when the store is full; deletes down to 90% of `events.max_bytes`, at most 1000 events per transaction | C7 |
| Event store WAL | truncated to 64 MiB after each checkpoint (`journal_size_limit`) | C7 |
| Event evidence window | 256 bytes | spec 6.7, C7 |

## Resource validation beyond C3

| Field | Rule |
| --- | --- |
| `Site.deadline_ms` | 1 to 1000 |
| `Policy.body.max_bytes` | 1 to 16777216 (16 MiB). 0 is rejected because it would ask for a body and inspect none; use `inspect: false` instead. C3 says the same (minimum 1). |
| `Policy.block.status` | 400 to 599, not 444 (C2) |
| `Exception.match.method` | 1 to 16 uppercase letters |
| `Exception.match.path.value` | starts with `/`, at most 2048 bytes |
| `Exception.reason` | at most 1024 bytes |
| `Exception.source_event` | ULID, canonical upper case |
| names | RFC 1123 labels |
| `EngineConfig.spec` | an object, validated by the engine's factory |

Resource files: every `*.yaml` and `*.yml` file directly in
`resources_dir`, read in name order, with several resources per file
separated by `---`. A name used twice among the files is an error. The
`kind` and `origin` keys inside a resource file are accepted; the origin of
a file resource is always `file`.

## Open points

- Whether the fixed limits above should be configurable. The principle
  "every knob needs a reason" says no until someone needs one.
