# Troubleshoot

Find your symptom below. Where the logs and metrics are is at the end of
the page.

Set the token and address first, as in
[Configure](configure.md#talk-to-the-admin-api):

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
API=http://127.0.0.1:7480
```

## The daemon is down

nginx keeps serving. When `shriked` is not running, or does not answer in
time, requests pass without inspection and are not recorded. This is
called failing open, and it is the default (`shrike_fail_mode open`).

Check the daemon:

```sh
systemctl is-active shriked      # prints: active
curl -s $API/healthz             # prints: ok
```

Start it again with `sudo systemctl start shriked`. nginx reconnects by
itself, within 5 seconds; no nginx reload is needed.

### What nginx logs

With the access log format from
[Go from detect to block](detect-to-block.md#put-the-id-in-nginxs-access-log),
every request that passed uninspected shows `shrike=fail_open`:

```text
127.0.0.1 [17/Dec/2026:12:50:56 +0000] "GET /products?id=1'%20OR%20'1'='1 HTTP/1.1" 200 shrike=fail_open id=- score=- reason=unavailable
```

| `reason` | Meaning |
| --- | --- |
| `unavailable` | No connection to the daemon. |
| `timeout` | No verdict within `shrike_timeout` (default 50ms). |
| `overloaded` | The daemon refused more work, or the connection was full. |
| `error` | The connection broke or the daemon sent something invalid. |

nginx's error log shows the outage only at level `warn` or lower. The stock
`error_log` level is `error`, so these lines do not appear unless you set
it, for example `error_log /var/log/nginx/error.log warn;`:

```text
[warn] 8252#8252: shrike: connection 0 cannot connect to the daemon at unix:/run/shrike/shriked.sock: No such file or directory (os error 2); requests get the fail mode until it is reachable (is shriked running? see shrike_socket)
[warn] 8252#8252: shrike: fail mode applied to 3 requests in the last 12s: 0 timeout, 3 unavailable, 0 overloaded, 0 error
[warn] 8252#8252: shrike: connection 0 to the daemon at unix:/run/shrike/shriked.sock ready (max streams 4096) after 16s unreachable
```

If the line says `Permission denied (os error 13)` instead, nginx's user
cannot open the daemon's socket: it must be in group `shrike`. Check with
`id -nG www-data`, then reload nginx so its workers pick up the group.

To block instead of failing open while the daemon is down, set
`shrike_fail_mode closed;` in nginx. Requests then get `503` whenever
nginx gets no verdict from the daemon.

There are two fail modes. nginx's `shrike_fail_mode` and `shrike_timeout`
(default 50ms) apply when nginx gets no answer from the daemon: it is
down, unreachable or too slow. The Site's `fail_mode` and `deadline_ms`
(default 20 ms) apply inside a running daemon, when an engine fails or
misses the deadline ([Configure](configure.md#resources)). Set both to
`closed` to block in both cases.

## Requests are not inspected

`shrike_requests_total` in `/metrics` stays at 0, or `/healthz` does not
answer `ok`.

| Check | Fix |
| --- | --- |
| `curl -s $API/healthz` answers `503` with `no configuration is active` | No site is configured, so every request passes uninspected. Read `journalctl -u shriked` for the reason, and see [The default resources](configure.md#the-default-resources). |
| `curl -s $API/metrics \| grep connector_connections` shows `kind="unix"} 0` | nginx is not connected. Check `shrike on;` is in the `http` block, the module is loaded (`nginx -T \| grep shrike`), and the error log as above. |
| nginx sends a `shrike_site` name that has no Site | The request uses site `default`. If there is no Site `default` either, it passes uninspected and `shrike_unknown_site_requests_total` grows. Create the Site, or fix `shrike_site`. |

## Resources left out at start

At start, a resource can fail that ran before: after an upgrade a rule can
reject a resource that the previous version accepted, or an engine cannot
be built right now (for example its model file is missing). The daemon
then leaves out that resource and every resource that depends on it, and
activates the rest as a new revision with cause `start_repair`. The other
sites stay protected.

Dependents can be many: an EngineConfig or Policy left out takes with it
every Site that uses it, and their Exceptions. Requests for a Site left
out are inspected by Site `default`; if Site `default` is left out too,
they pass uninspected. `journalctl -u shriked` has one error per resource
left out, and says this for each Site:

```json
{"level":"error","msg":"resource left out at start: it no longer validates; revision 7 keeps it (GET /v1/revisions/7); fix it and write it again","kind":"Exception","name":"debug-skip","errors":"Exception \"debug-skip\" /match/field: is not allowed with action skip_engine (a client could send the field to skip inspection): use action exclude_field to ignore this field, or remove match.field and skip by path or method","revision":7}
```

**If the engine could not be built** (the log says `its engine could not
be built; retried at the next start or reload`), fix the cause, for
example restore the model file, then run `sudo systemctl reload shriked`
(or restart). Everything left out comes back as it was, as long as you
have not changed the configuration through the API in between. Until
then, every start and reload tries again.

**If it no longer validates**, read it from the revision the log names,
fix what the error says, and write it again with `PUT`. Then write again
the resources that depended on it, in dependency order: EngineConfig,
Policy, Site, Exception.

```sh
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/revisions/7 | jq '.resources[] | select(.name == "debug-skip")'
```

A resource file that depended on it comes back with `sudo systemctl reload
shriked` once the resource it needs exists again. Run `sudo -u shrike
shriked --check` before a restart: it fails and lists the resources a start
would leave out.

## A change is rejected with 422

Shrike checks every change as a whole. If anything is wrong, nothing
changes, the running configuration stays, and the API answers `422`. Each
entry of `errors` names the resource (`kind`, `name`), the place in it
(`path`) and the problem (`message`):

```sh
curl -s -X PUT -H "Authorization: Bearer $TOKEN" $API/v1/policies/default \
  --json '{"kind": "Policy", "name": "default", "engines": [{"config": "ml-strict", "mode": "block"}]}'
```

```json
{"detail":"1 error in the change set; nothing was changed: /engines/0/config: EngineConfig \"ml-strict\" does not exist","errors":[{"kind":"Policy","message":"EngineConfig \"ml-strict\" does not exist","name":"default","path":"/engines/0/config"}],"status":422,"title":"The configuration is invalid","type":"urn:shrike:problem:validation-failed"}
```

A wrong value:

```json
{"detail":"1 error in the change set; nothing was changed: /resources/0/spec/sensitivity: must be one of low, medium, high","errors":[{"kind":"EngineConfig","message":"must be one of low, medium, high","name":"ml-default","path":"/resources/0/spec/sensitivity"}],"status":422,"title":"The configuration is invalid","type":"urn:shrike:problem:validation-failed"}
```

An error in a resource file names the file and line. After
`POST /v1/reload` it is in the answer; after `sudo systemctl reload
shriked` it is in the log:

```json
{"level":"error","msg":"reload rejected; the running configuration stays","error":"1 error(s) in the change set; nothing was changed: /etc/shrike/resources/shop.yaml line 5: unknown variant `blok`, expected one of `off`, `detect`, `block`","revision":5}
```

Fix the file and reload again.

## Other API answers

| Status | Example `detail` | Fix |
| --- | --- | --- |
| `401` | `missing or invalid bearer token: send Authorization: Bearer <token> with the token from api.token_file` | Read the token again with `sudo cat /etc/shrike/api-token`; check the header is `Authorization: Bearer <token>`. |
| `429` | `too many failed authentication attempts; retry after 1 second` | More than 10 failed attempts per second. Fix the token, then retry. |
| `415` | `Content-Type application/x-www-form-urlencoded is not accepted here: send application/json` | Use `curl --json`, or add `-H 'Content-Type: application/json'`. |
| `409` | `Site "shop" is defined in /etc/shrike/resources/shop.yaml; edit the file and reload` | The resource comes from a file. Change the file. |
| `409` | `Site "default" is managed by the control plane https://cp.example (config set prod-web): change it there` | The resource comes from a control plane. Change it there, in the config set named ([While attached](control-plane.md#while-attached)). |
| `409` | `cannot delete Policy "default": used by Site "default"` | Change or delete the resource named in `referrers` first. |
| `412` | `Site "default" has changed since it was read; read it again and retry` | Someone changed it after your `GET`. Read it again. |

The package creates the token at install. If `/etc/shrike/api-token` was
deleted, the daemon cannot write a new one there and does not start; on the
internal package, see
[Install the internal capture package](install-internal-deb.md#if-it-does-not-work).

## The daemon does not start

Read `journalctl -u shriked`. A mistake in `/etc/shrike/shriked.yaml` is
reported with its line and stops the start:

```text
invalid config /etc/shrike/shriked.yaml line 2: unknown key listn (did you mean listen?)
```

Errors before the start are plain text; once the daemon runs, its log lines
are JSON.

If the address is taken by another process:

```json
{"level":"error","msg":"shriked cannot start","error":"cannot listen on api.listen 127.0.0.1:7480: Address already in use (os error 98)"}
```

## The control plane link is not connected

This applies only to hosts with a `control_plane` block in
`/etc/shrike/shriked.yaml` ([Attach a daemon to a control plane](control-plane.md)).
Requests are inspected whatever the link does: the last configuration
keeps serving.

Read the link state:

```sh
sudo shrikectl status
```

```text
shriked 0.1.0 on web-01, up 2s, revision 1
connectors   0
engines      none
control plane https://cp.example: enrol_failed, no contact yet
  last error token_file_permissions at 2026-12-28T14:15:41.071Z: the enrolment token file /etc/shrike/enrolment-token is readable by group or others (mode 0644); run `sudo chown shrike:shrike /etc/shrike/enrolment-token && sudo chmod 0600 /etc/shrike/enrolment-token`, then restart shriked
  pending    0 events
  delivery   none
```

The state, after the url, and each `last error` code with its fix are
explained in [Check the link](control-plane.md#check-the-link), as is
`sudo shrikectl status --wait 60s`, which waits for the link after a fix
and a restart. The daemon logs the same line (`journalctl -u shriked`).

The attach lines in [Attach a daemon to a control plane](control-plane.md#attach)
write the token file and enable the drop-in that lets `shriked` connect
out. Each line is safe to run again.

## Logs and metrics

| What | Where |
| --- | --- |
| Daemon log | `journalctl -u shriked`. One JSON object per line. Request contents are never logged. |
| nginx | `/var/log/nginx/error.log` (level `warn` for Shrike's lines), access log with `$shrike_*` variables. |
| Metrics | `curl -s $API/metrics`, Prometheus format, no token needed. |
| Status | `sudo shrikectl status`: version, revision, connected nginx workers, engine state, and the control plane link when configured. |

Metrics worth an alert:

| Metric | Watch for |
| --- | --- |
| `shrike_requests_total{action="fail_open"}` | Requests that passed because an engine failed or missed the deadline. |
| `shrike_failures_total{reason}` | Why: `deadline`, `engine_error`, `overloaded`. |
| `shrike_connector_connections{kind="unix"}` | 0 means nginx is not connected. |
| `shrike_engine_health` | Below 2 means an engine is not ready. |
| `shrike_events_dropped_total` | Events lost; check disk space in `/var/lib/shrike`. |
| `shrike_unknown_site_requests_total` | Requests that passed because no Site matched. |
| `shrike_config_revision` | Changes when the configuration changes. |

`fail_open` in the daemon's metric counts only failures inside the daemon.
Requests that nginx let through because the daemon was down never reach it
and are counted only in nginx's access log.
