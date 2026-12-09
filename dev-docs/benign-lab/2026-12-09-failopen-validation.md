# Fail-open validation run, 2026-12-09

A short second run (`scripts/infra run benign --yes --duration 12m`, lab at
commit 925091b, same packages as the first capture) to exercise the
fail-open check after the review of PR #84: three failure cases (graceful
stop, SIGKILL crash, SIGSTOP hang), the connector's `$shrike_action` and
`$shrike_reason` in nginx's access log, and nginx listening on 127.0.0.1.
Not a training capture; the first capture is
[2026-12-09-first-capture.md](2026-12-09-first-capture.md).

- Personas: 40 concurrent for 720 s, 46,362 requests, 82 persona identities.
- Export: 46,978 events, 13.3 MB, all `allow` by the noop engine in
  detect mode; uploaded to `s3://<bucket>/recordings/benign/20261209T175600Z/`.

## Result

- **stop:** every request nginx served while the daemon was down went
  `fail_open` with reason `unavailable` (4,759 of 4,762; the other 3 were
  in flight at the stop), no 5xx, probe latency unchanged.
- **kill:** 150 requests `fail_open:unavailable` until systemd restarted
  the daemon (1 s) and the workers reconnected; no 5xx.
- **hang:** every request went `fail_open` with reason `timeout`
  (2,126 of 2,131); probe p50 rose from 4 to 56 ms (the 50 ms
  `shrike_timeout`), p99 138 ms; no 5xx.
- After each case all requests were inspected again (`allow`) and
  recorded.

`allow` entries show `-` as `$shrike_reason`, although the stored events
carry the reason `noop.pass` and `dev-docs/nginx-connector.md` says the
variable holds the verdict's reason. Raised with team 1 on PR #84.

```text
fail-open check, 2026-12-09T18:07:01Z, personas running
shrike_timeout: nginx default (50 ms); shriked restart: Restart=on-failure, RestartSec=1s
== stop (60 s)
  admin API 0.5 s after the failure: HTTP 000
  probes before: 200=56 (p50 5 ms, p99 94 ms)
  probes during: 200=384 (p50 5 ms, p99 91 ms)
  probes after:  200=96 (p50 4 ms, p99 94 ms)
  nginx during the outage: requests 4762; shrike fail_open:unavailable=4759 allow:-=3 ; status 3xx=504 4xx=119 2xx=4139 ; request time p50 17 ms, p99 422 ms
  nginx after: requests 1318; shrike allow:-=1318 ; status 3xx=137 4xx=33 2xx=1148 ; request time p50 19 ms, p99 340 ms
  events written in the 15 s after: 1315 (probes: 96); connector connections 8
== kill (20 s)
  admin API 0.5 s after the failure: HTTP 000
  probes before: 200=64 (p50 5 ms, p99 52 ms)
  probes during: 200=128 (p50 7 ms, p99 73 ms)
  probes after:  200=96 (p50 5 ms, p99 87 ms)
  nginx during the outage: requests 1682; shrike fail_open:unavailable=150 allow:-=1532 ; status 3xx=148 4xx=35 2xx=1499 ; request time p50 17 ms, p99 704 ms
  nginx after: requests 1236; shrike allow:-=1236 ; status 3xx=181 4xx=24 2xx=1031 ; request time p50 23 ms, p99 753 ms
  events written in the 15 s after: 1242 (probes: 96); connector connections 8
== hang (30 s)
  admin API 0.5 s after the failure: HTTP 000
  probes before: 200=64 (p50 4 ms, p99 86 ms)
  probes during: 200=144 (p50 56 ms, p99 138 ms)
  probes after:  200=96 (p50 5 ms, p99 91 ms)
  nginx during the outage: requests 2131; shrike fail_open:timeout=2126 allow:-=5 ; status 3xx=234 4xx=47 2xx=1850 ; request time p50 71 ms, p99 920 ms
  nginx after: requests 1233; shrike allow:-=1233 ; status 3xx=146 4xx=34 2xx=1053 ; request time p50 18 ms, p99 249 ms
  events written in the 15 s after: 1226 (probes: 96); connector connections 8
result: PASS
```
