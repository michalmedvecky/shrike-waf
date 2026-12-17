# X7: UX review of the default path

Owner: team 4 (work package X7, issue #21). With: teams 1 and 3.

The yardstick is AGENTS.md principle 2: **install the package and it works,
safely, with no configuration.** Principle 3 adds that an agent or a devops
person must get there using only `docs/`.

## What was reviewed

| Surface | Source |
| --- | --- |
| `shriked`, `shriked.yaml`, resource files, start and reload logs | `origin/p2/daemon` at `3b151f7` (PR #59, with the pipeline of #55): `crates/shriked`, `dev-docs/daemon.md`, draft C4 `dev-docs/contracts/daemon-config.md` |
| nginx module: directives, variables, error log, block page | `origin/p2/nginx` at `0d595bf` (PR #58): `connectors/nginx`, `dev-docs/nginx-connector.md` |
| Admin API: paths, fields, problem types | `dev-docs/contracts/admin-api/openapi.yaml` on `main` |
| Spec | 6.2, 6.3, 7, 8.2 to 8.5, 13, 14.3 |

Method:

- `shriked` was built from `p2/daemon` and run about 25 times: with no
  config, with typos, with wrong types and values, with broken resource
  files, and with `SIGHUP` reloads. Every message quoted below is real
  output.
- The nginx module was read, not run (it builds on Linux only); its
  messages are quoted from the source.
- The API is not served yet (W6), so it was reviewed on paper.
- Items that are already tracked elsewhere are linked. This review gives
  them a rank for the MVP.

## Summary

Most of the default path is already good:

- Every `shriked.yaml` key has a working default, and a missing file means
  every default.
- Unknown keys are rejected with a "did you mean" hint.
- Invalid resources never replace a running configuration.
- `nginx -t` rejects bad directive values with a fix in the message.
- The API's problem types are complete, stable and well worded.

The gaps are at the edges an operator meets first:

- the nginx config is not one line;
- the fail mode is invisible in a stock nginx log;
- traffic for a site that does not exist passes uninspected without a word;
- the default resources can be missing for good after one unlucky first
  start;
- several validation messages are parser jargon.

Seven items must be fixed before the MVP, because without them the
acceptance scenario (spec 14.3) fails or needs knowledge only the code
holds.

| Rank | Count | Owners |
| --- | --- | --- |
| Must fix before MVP | 7 | team 1 (M2 to M6), team 5 (M1, M7), with teams 2 and 3 |
| Should fix | 10 | team 1 (7), team 3 (2), team 4 (1) |
| Nice | 8 | team 1, team 4, team 5 |

## Must fix before MVP

### M1. The nginx configuration is two or three lines, not one

**Current.**

- Spec 8.2: "The minimal configuration is `load_module`, then `shrike on;`
  in the `http` block."
- Spec 13.1: the module package "prints the three lines to add to the
  nginx configuration".
- The connector README shows `load_module /path/to/libngx_http_shrike_module.so;`.

So the operator must find the module's path, which differs between
distributions, and write it by hand. The two spec sections also disagree
on how many lines there are.

**Proposed.**

- The module package installs the loading snippet where the distribution's
  stock `nginx.conf` already includes it:
  - Debian and Ubuntu: `/usr/share/nginx/modules-available/mod-http-shrike.conf`,
    symlinked from `/etc/nginx/modules-enabled/`, as every
    `libnginx-mod-*` package does;
  - RHEL family: `/usr/share/nginx/modules/mod-http-shrike.conf`.
- Loading the module changes no behaviour, because `shrike` defaults to
  `off`. So this does not break the rule that the package does not edit
  the nginx configuration.
- The snippet name sorts after other access modules (load order for
  `satisfy any`, #61).
- The operator's whole configuration is then one line in `http`:

  ```nginx
  shrike on;
  ```

- The package's post-install message prints exactly that line, then
  `nginx -t && systemctl reload nginx`.
- Spec 8.2 and 13.1 say "one line".

**Owner.** Team 5 (W15, #35) for the package; team 1 for spec 8.2 and
13.1.

### M2. The fail mode does not show in a stock nginx log

**Current.** The module logs every operator-relevant event at `warn`:

```text
shrike: connection 0 cannot connect to the daemon at unix:/run/shrike/shriked.sock: ...; requests get the fail mode until it is reachable (is shriked running? see shrike_socket)
shrike: fail mode applied to 12 requests in the last 10s: 12 timeout, 0 unavailable, 0 overloaded, 0 error
```

nginx's default `error_log` level is `error`, and the Debian and RHEL
`nginx.conf` set no level. The access log carries `$shrike_action` only if
the operator writes a `log_format`.

So on a stock install, stopping the daemon (spec 14.3 step 6: "nginx's log
shows the fail mode") leaves no trace in any nginx log. Protection is off,
and nobody is told.

**Proposed.**

- Log "cannot connect to the daemon" (once per outage per connection) and
  the fail-mode summary (at most every 10 s per worker) at `error`. Both
  are already rate-limited.
- Log the matching "ready again after Ns unreachable" line at `error` too,
  so the pair is visible together.
- Per conventions, `error` means "an operator must act", and "inspection
  is off" qualifies.
- Docs (X10) give a one-line `log_format` with `$shrike_action`,
  `$shrike_reason` and `$shrike_id` (see also N7).

**Owner.** Team 1 (connector). Team 4 for the docs line.

### M3. Requests for a site that does not exist pass silently

**Current.** `conn.rs` answers `ALLOW` with an empty reason when neither
the site name nor `default` resolves. It counts `stats.unknown_site` and
logs nothing.

The crate README's own example creates Site `shop`, while nginx sends
`default` unless `shrike_site` is set. Run that way, every request passes
uninspected:

- `$shrike_action` is `allow`;
- `$shrike_reason` is empty;
- the start line gives no hint:

```json
{"level":"info","msg":"shriked started","engines":"noop","instance":"shriked","revision":1,"socket":"..."}
```

A typo in `shrike_site` quietly falls back to `default` with no message.

**Proposed.**

1. Rate-limited `warn`, once per site name per minute:
   `site "shpo" does not exist and there is no site "default"; its requests are allowed uninspected (create Site "default" or fix shrike_site)`.
2. The verdict reason is `unknown_site`, so `$shrike_reason` and the event
   show it.
3. A fallback to `default` logs `info` once per site name:
   `site "shpo" does not exist; using site "default"`.
4. The start line and the "configuration activated" line carry `sites`
   (the count). When no Site `default` exists, add one `warn`:
   `no Site "default": requests for unknown site names are allowed uninspected`.
   This closes the `revision: 0` case too: "every request is allowed" is
   today said only in an `error` line that may have scrolled away.

**Owner.** Team 1. Related to #60 K3.

### M4. The default resources can be missing for good, and customising them logs an error

**Current.** `dev-docs/daemon.md`: "Once file resources have created
revision 1, the defaults are never seeded later." Also, when the defaults
cannot be built at first start, they are skipped.

So an operator who drops one resource file before the first start, or
whose first start fails to build `ml-default` (a missing model file, for
example), never gets Site `default`. Every later request then hits M3.

The natural way to customise the defaults, a file that defines Policy
`default`, logs at every start:

```json
{"level":"error","msg":"resource is defined both in a file and through the API; the file wins","kind":"Policy","name":"default"}
```

After that, the api-origin default is replaced and never comes back (#60
R5).

**Proposed.**

- On every start, seed each of the three default resources whose name is
  defined neither in a file nor in the API and has never been deleted
  through the API. A `state_dir/defaults` marker records deletions, so a
  deliberate delete sticks.
- A file resource that shadows one of the three defaults logs `info`
  (`Policy "default" from /etc/shrike/resources/x.yaml replaces the built-in default`),
  not `error`. The `error` stays for clashes with resources an operator
  created through the API.
- Settle #60 R5 with this (keep the shadowed API resource and restore it
  when the file goes away). C3 "Resources and writes" gets one sentence.

**Owner.** Team 1. Team 3 approves the C3 wording. Tracked as #60 K3 and
R5, both non-blocking there; this review makes them blocking.

### M5. Validation messages leak parser jargon and lose the key path

**Current** (real output; the same messages become the API's 422
`errors[].message` once W6 reuses the validation):

| Input | Message |
| --- | --- |
| `api: {listn: ...}` | `invalid config c1.yaml line 2: unknown key listn (did you mean listen?)` |
| `mode: detct` in a Policy | `` .../a.yaml line 9: unknown variant `detct`, expected one of `off`, `detect`, `block` `` |
| `max_streams_per_connection: "lots"` | `invalid config c6.yaml line 2: expected a whole number` |
| `metrics_public: yes` | `invalid config c7.yaml line 2: invalid boolean (strict mode expects true/false)` |
| `api: [` | `invalid config c9.yaml line 1: expected mapping start` |
| `worker_threads: 0` | `invalid config c5.yaml line 2: expected auto or a number of threads from 1 to 1024` |

Against the conventions ("name the thing: the key path"):

- four of these do not name the key at all;
- one names it without its path (`listn`, not `api.listn`);
- "variant", backticks and "strict mode" are serde terms.

The same file uses the right shape elsewhere:
`EngineConfig "noop" /spec/verdict: must be one of pass, block, allow`.

**Proposed.** One shape for every value error: full key path, the value,
and the allowed values.

```text
invalid config /etc/shrike/shriked.yaml line 2: unknown key api.listn (did you mean api.listen?)
invalid config /etc/shrike/shriked.yaml line 2: api.metrics_public "yes" must be true or false
invalid config /etc/shrike/shriked.yaml line 2: connector.max_streams_per_connection "lots" must be a whole number from 1 to 65536
invalid config /etc/shrike/shriked.yaml line 2: runtime.worker_threads 0 must be auto or from 1 to 1024
/etc/shrike/resources/a.yaml line 9: Policy "default" /engines/0/mode: "detct" must be off, detect or block (did you mean detect?)
```

- YAML syntax errors say what is unclosed or unexpected, as the parser
  reports at its best (`unclosed [ at line 1`), not "expected mapping
  start".
- A unit test pins one message per error class.

**Owner.** Team 1. Team 3 should know, because these strings reach C3
clients. Partly tracked as #60 T4-3.

### M6. "Blocking resumes within 5 seconds" has no margin

**Current.**

- The module reconnects with exponential backoff from 100 ms to 5 s
  (spec 8.4, `util::next_backoff`). A request does not trigger an attempt.
- After a daemon outage of more than about 10 s, the next attempt can be
  up to 5 s after the daemon is back.
- Spec 14.3 step 6 needs blocking to resume within 5 s of starting the
  daemon. That window includes the daemon's own start (model load).

The gate can fail by a few milliseconds, at random.

**Proposed.**

- Cap the backoff at 1 s. Connecting to a local socket once a second per
  worker connection costs nothing, and the outage line is logged once
  anyway.
- Alternative: start an attempt when a request arrives and the last
  attempt is older than 1 s.
- Spec 8.4 changes "5 s" to "1 s".

**Owner.** Team 1.

### M7. Step 4's "test kit" does not exist

**Current.** Spec 14.3 step 4: "Send a legitimate request that the model
flags (the test kit contains one)." No package, document or work package
defines the test kit. The SQLi and XSS requests of step 3 and the expected
field and class are not written down either.

**Proposed.**

- A small, versioned test kit, `testdata/acceptance/` (later shipped in
  `/usr/share/doc/shrike/`), with:
  - the ordinary requests;
  - one SQLi and one XSS request, each with the field and class its
    finding must name;
  - one legitimate request that `builtin:general` flags at `medium`.
- The kit is a `curl` script, so a person or an agent runs it as is.
- Team 2 picks the false-positive request from the evaluation set (W13)
  and keeps it valid for each model release (a release gate).

**Owner.** Team 5 (X11, W16) with team 2 (W13).

## Should fix

### S1. `$shrike_action` and the metric `action` disagree on the same request

**Current.**

- When the daemon applies the site's fail mode (deadline, engine error),
  it sends `ALLOW` or `BLOCK 503` with reason `deadline`.
- nginx then logs `$shrike_action` `allow` or `block`, while
  `shrike_requests_total{action}` counts `fail_open` or `fail_closed`.
- `$shrike_action` `fail_open` only ever means "the connector itself
  failed open".

So one word means two scopes, and the same request has two actions.

**Proposed.** The module maps an `ALLOW` whose reason is a daemon failure
reason (`deadline`, `engine_error`, `overloaded`) to `fail_open`, and such
a `BLOCK` to `fail_closed`. The reason tells which side failed (S2). No
protocol change. **Owner.** Team 1.

### S2. `overloaded` names two different failures

**Current.**

- `dev-docs/nginx-connector.md` says the module's four fail reasons
  (`timeout`, `unavailable`, `overloaded`, `error`) "appear only with
  `fail_open` or `fail_closed`; the daemon's reasons never use them".
- But spec 6.8 (`failures_total{reason}`) and `dev-docs/daemon.md` make
  `overloaded` a daemon reason too (an engine reported overload). The
  module's `overloaded` means "the daemon said OVERLOADED, or the send
  buffer is full".
- #61 asks the daemon to avoid the four words, which contradicts 6.8.

**Proposed.** Rename the module's reasons to say what the connector saw:

- `daemon_timeout`
- `daemon_unreachable`
- `daemon_overloaded`
- `daemon_error`

They can never clash with daemon reasons (bare words) or engine reasons
(`<kind>.<code>`). Write the reason vocabulary once, in C4. **Owner.**
Team 1.

### S3. Two timeouts and two fail modes, with no rule between them

**Current.**

- `Site.deadline_ms` (1 to 1000, default 20) and `Site.fail_mode` act in
  the daemon.
- `shrike_timeout` (default 50 ms) and `shrike_fail_mode` act in nginx.
- A Site with `deadline_ms: 80` behind a default nginx never reaches its
  own fail mode: nginx times out first and applies its own, with a
  different reason.
- A Site with `fail_mode: closed` behind `shrike_fail_mode open` is closed
  only while the daemon answers.

**Proposed.**

- Docs: one table, "which fail mode applies when".
- The daemon logs `warn` on activation when a Site's `deadline_ms` is 40
  or more:
  `Site "shop" deadline_ms 80 is not below the default nginx shrike_timeout 50ms; raise shrike_timeout, or nginx's fail mode applies first`.
- C4 states the rule `deadline_ms` < `shrike_timeout`.

**Owner.** Team 1. Team 4 for the docs table.

### S4. A `unix:` prefix in `connector.socket` gets a misleading message

**Current.** #41 settled that `connector.socket` takes a bare path and
`shrike_socket` takes `unix:/path`. An operator who copies the nginx value
gets:

```text
invalid config c4.yaml: connector.socket must be an absolute path
```

**Proposed.**

```text
invalid config /etc/shrike/shriked.yaml: connector.socket "unix:/run/shrike/shriked.sock" takes a bare path; remove the unix: prefix
```

The team 4 follow-up of #41 (record the exception in conventions "Known
gaps") is still open; team 4 does it with the fix of this message.
**Owner.** Team 1 (message), team 4 (conventions).

### S5. "Permission denied" on the socket gets the wrong hint

**Current.**

```text
shrike: connection 0 cannot connect to the daemon at unix:/run/shrike/shriked.sock: Permission denied (os error 13); requests get the fail mode until it is reachable (is shriked running? see shrike_socket)
```

The likely cause is that the nginx user is not in group `shrike`.

**Proposed.** On `EACCES`, end with
`(add nginx's user to group shrike, then reload nginx)`. On `ENOENT` or
`ECONNREFUSED`, keep `(is shriked running? see shrike_socket)`.
**Owner.** Team 1.

### S6. Several validation errors are packed into one log string

**Current.** A start or reload with several errors writes one line, with
the errors joined by `; ` and each repeating the full file path:

```json
{"level":"error","msg":"configuration rejected at start; no configuration is active and every request is allowed","error":"3 error(s) in the change set; nothing was changed: /…/a.yaml line 11: Site \"Default\" /name: …; /…/a.yaml line 1: EngineConfig \"noop\" /spec/colour: unknown key; …"}
```

The same start also printed the file errors a second time, inside the
"default resources not seeded" line.

**Proposed.**

- One summary line, then one `error` line per validation error. Each has
  the fields of the API's `ValidationError` (`file`, `line`, `kind`,
  `name`, `path`, `msg`), so an agent reading journald and one reading a
  422 parse the same shape.
- Each error is printed once.
- Use one key name, `errors`, never both `error` and `errors`.

**Owner.** Team 1.

### S7. `shriked --check`

**Current.** The only way to validate a config change is to restart or
send `SIGHUP` and read the log. **Proposed.** `shriked --check [--config <path>]`,
as #60 T5-3 describes. Agents and packaging scripts need it the way they
use `nginx -t`. **Owner.** Team 1.

### S8. `engine_decisions_total{engine}` cannot tell two configs apart

**Current.** Spec 6.8 labels decisions by `engine` (the kind, per the
glossary). EngineConfigs `ml-default` and `ml-strict` (both kind `ml`) collapse into one series,
while logs and events use `config`. **Proposed.** Add the `config` label.
It is bounded: values come from configuration. **Owner.** Team 3 (W6,
#24).

### S9. `Exception.action: skip_engine` skips configs

**Current.** C3 renamed `Exception.engines` to `configs`, because `engine`
means a kind. The action is still `skip_engine`, described as "the configs
are not called". **Proposed.** `skip_config`, before C3 has clients (see
also #57). **Owner.** Team 3 (C3), with team 1.

### S10. The detect-to-block call needs knowledge no doc gives yet

**Current.**

- Step 5 is one `PATCH`, but the operator must know three things:
  - the token is in `/etc/shrike/api-token`, mode 0600, so reading it
    needs `sudo`;
  - the header is `Authorization: Bearer`;
  - the body must be sent as `application/json`.
- With `curl -d '{"mode":"block"}'`, curl's default content type returns
  415.

**Proposed.** The operator guide uses one pattern for every call:

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
curl --json '{"mode":"block"}' -X PATCH \
  -H "Authorization: Bearer $TOKEN" \
  http://127.0.0.1:7480/v1/policies/default/engines/ml-default
```

`curl --json` exists from curl 7.82 (Debian 12 has 7.88). **Owner.**
Team 4 (X10, #37).

## Nice

| # | Current | Proposed | Owner |
| --- | --- | --- | --- |
| N1 | Run without root and with no config: `cannot create directory /var/lib/shrike: Permission denied (os error 13)` | Add `; run it as the shrike user (systemctl start shriked) or set state_dir` | Team 1 |
| N2 | At start: `3 error(s) in the change set; nothing was changed` | `3 errors in the resource files` at start (nothing existed to change); `1 error` / `N errors` everywhere, as C3's example already does | Team 1 |
| N3 | Operator-facing text says `max streams` / `max_streams` (`ready (max streams 4096)`, nginx-connector.md) | Use the key the operator can set: `connector.max_streams_per_connection` | Team 1 |
| N4 | `configuration activated` logs only `"changes":3` | Add up to 10 `kind/name` entries, so the log shows what changed | Team 1 |
| N5 | Block page: "Request blocked / Status 403, transaction id …" | One sentence telling the visitor to quote the id to the site's operator (#61) | Team 1 |
| N6 | The module file is `libngx_http_shrike_module.so` | Install it as `ngx_http_shrike_module.so` in the distribution's module directory (#61) | Team 5 |
| N7 | `$shrike_*` variables need a hand-written `log_format` | The package ships `log_format shrike` in a `conf.d` snippet; the operator turns it on with `access_log … shrike;` | Team 5, team 1 |
| N8 | Start-up errors are plain text on stderr, run-time errors are JSON on stdout | Keep (conventions allow it), but say it in the troubleshooting page, with one example of each (#60 T5-4) | Team 4 |

## Naming across surfaces

One concept, one name (conventions). State after #58 and #59:

| Concept | nginx | `shriked.yaml` and resources | API | Metrics | Logs | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| site | `shrike_site` | `Site.name` | `site` | `site` | `site` | consistent |
| fail mode | `shrike_fail_mode` | `Site.fail_mode` | `fail_mode` | `action` values | | consistent since #58 |
| socket | `shrike_socket unix:/p` or `host:port` | `connector.socket /p`, `connector.tcp_listen` | | | `socket` | two formats, settled in #41; fix the message (S4) |
| time budget | `shrike_timeout` (connector) | `deadline_ms` (daemon) | `deadline_ms` | | | distinct concepts, distinct names; rule missing (S3) |
| action | `$shrike_action` | | event `action` | `requests_total{action}` | | same values, different meaning for daemon fail modes (S1) |
| reason | `$shrike_reason` | | event and filter `reason` | `failures_total{reason}` | | `overloaded` clash (S2) |
| engine / config | | `engine` = kind, `config` = name | `configs`, `skip_engine` | `engine` only | `engine`, `config` | S8, S9 |
| id | `$shrike_id`, block page "transaction id" | `source_event` | `id`, `/v1/events/{id}` | | `id` | consistent |
| events setting | | `events.clean_sample_ratio` | | | | consistent since #59 |

## Acceptance scenario (spec 14.3), walked on paper

For each step: what the operator must know that is not obvious, and so
what `docs/` (X10) must supply. **Blocker** marks a step that fails today,
whatever the docs say.

1. **Install nginx, the two packages, add the configuration lines, reload.**
   - Which package matches the installed nginx (`shrike-nginx-<version>`,
     from `nginx -v`).
   - The order: `shrike` first, so the daemon is up when nginx loads the
     module.
   - The exact line to add (one line after M1; today the module path too).
   - That `nginx -t` checks it.
   - That group membership takes effect on reload (nginx re-runs
     `initgroups` for new workers).
   - How to see the daemon is up: `systemctl status shriked`,
     `curl -s 127.0.0.1:7480/healthz`.
   - **Blocker today:** the module path (M1).
2. **Ordinary requests pass; `shrike_requests_total` counts them.**
   - `curl -s 127.0.0.1:7480/metrics | grep shrike_requests_total` (no
     token while `metrics_public` is true).
   - That the label is `site="default"`.
3. **SQLi and XSS pass (detect) and appear in `GET /v1/events`.**
   - The token and the curl pattern (S10).
   - The filter (`?since=15m`, or `?min_score=`).
   - How to read a finding: `location`, `name`, `class`.
   - The attack requests themselves (M7).
   - **Blocker today:** the requests and expected findings are not defined
     (M7).
4. **Label the flagged legitimate request; send it again; no event.**
   - Where the request is (M7).
   - Finding its event id: from `GET /v1/events`, filtered by `path`
     (the request's own response does not carry it unless blocked).
   - The call `POST /v1/events/{id}/label` with
     `{"label":"legit","create_exception":true}`.
   - How to read `exception_outcome`.
   - That the exception is scoped to the exact path and field.
   - **Blocker today:** M7.
5. **One API call switches to block; attacks get 403 with the matching id.**
   - Policy and config names (`default`, `ml-default`).
   - The `PATCH` path and body.
   - Where the id is on the block page.
   - That the `$shrike_id` of the request equals the event `id`.
6. **Stop the daemon; requests pass and nginx's log shows the fail mode;
   restart; blocking resumes within 5 s.**
   - Which log, and at which level (M2).
   - The `log_format` line.
   - That `shrike_fail_mode open` is the default.
   - **Blockers today:** nothing appears in a stock nginx log (M2); the
     5 s budget has no margin (M6).
7. **An invalid config through the API is rejected with a message naming
   the error; blocking continues.**
   - An example invalid change (`PUT` a Policy with an unknown config)
     and how to read the 422 `errors[]`.
   - Messages must be readable (M5).
8. **Roll back to the first revision; detect mode again.**
   - `GET /v1/revisions`, `POST /v1/revisions/1/rollback`.
   - That rollback is itself a new revision.
   - That it also removes the exception of step 4 (revision 1 predates
     it), so the flagged request produces events again.
   - **Depends on M4:** revision 1 holds the defaults only if they were
     seeded at the first start.

## Out of scope here

- The ML engine's own config (`EngineConfig.spec`, W12) and the event
  store (W7) are not built yet. Their messages get the same review when
  they land.
- Packaging details (unit file, directory modes) are reviewed in W15
  (#35); only the parts an operator types or reads are covered here.
