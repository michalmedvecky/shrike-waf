<!-- Written by labs/benign/summarize from the recording of
     `scripts/infra run benign --yes --duration 45m` on 2026-12-09
     (Hetzner CCX33, Debian 12, packages built from main at 0dfa473).
     Counts only; the data is in s3://<bucket>/recordings/benign/20261209T164419Z/. -->

# Benign lab capture, 2026-12-09 (the first)

**Notes added after the run** (review of PR #84):

- The lab code changed after this run: `seed.py` now replaces dots in
  Vikunja user names (Vikunja refused them, so this run had 10 of 16
  Vikunja accounts); nginx listens on 127.0.0.1 only; the access log
  carries `$shrike_action $shrike_reason`; `failopen-check` adds SIGKILL
  and SIGSTOP cases and reads the connector's fail-open entries directly.
- This run's fail-open check is the earlier, stop-only version. Its line
  "nginx error.log lines mentioning shrike: 0" proves nothing: the
  connector logs outages at `warn`, below the `error` level of Debian's
  default `error_log`. The evidence of fail-open here is the probes and
  the 5,039 requests served with no 5xx while the daemon was down, and
  recording resuming after the start.

Personas: 40 concurrent, 2700 s from 2026-12-09T16:47:16Z to 2026-12-09T17:32:34Z; 172928 requests sent by 265 distinct persona identities (source address and user agent).

## Export

192436 events, `events.jsonl.gz` 51.6 MB (gzip; 268 bytes per event). Manifest (no data):

```json
{
  "format": "shrike-events",
  "format_version": 1,
  "created_at": "2026-12-09T17:33:49.854Z",
  "shriked_version": "0.0.0",
  "instance": "shrike-benign",
  "since": "2026-12-08T17:33:49.854Z",
  "until": "2026-12-09T17:32:16.296Z",
  "event_count": 192436,
  "normaliser_versions": [
    2
  ],
  "data": {
    "file": "events.jsonl.gz",
    "size_bytes": 51603734,
    "sha256": "f8733ff949fd56cfcceaf2f66d458e16e514725c5b80c296d06d6dd57deefde4"
  },
  "redaction": {
    "placeholder": "__redacted_<n>__",
    "unredacted_count": 192436
  }
}
```

## Events per application

| host | events | share | distinct shapes | methods | bodies |
|---|---|---|---|---|---|
| wp | 46190 | 24.0% | 91 | GET 40136, POST 5516, DELETE 538 | no body 40674, form 3556, JSON 1688, multipart 272 |
| wiki | 38775 | 20.1% | 76 | GET 36261, POST 2514 | no body 36261, multipart 1348, form 1166 |
| todo | 26210 | 13.6% | 15 | GET 14577, POST 5953, PUT 4585, DELETE 1095 | no body 15672, JSON 9740, multipart 798 |
| git | 22549 | 11.7% | 1051 | GET 17556, POST 4034, PATCH 782, DELETE 177 | no body 17556, JSON 2842, form 1987, git protocol 164 |
| www | 22351 | 11.6% | 41 | GET 20174, HEAD 2177 | no body 22351 |
| cloud | 20908 | 10.9% | 3250 | GET 13531, POST 1801, PROPFIND 1709, PUT 1709, DELETE 860, MKCOL 529, MOVE 482, PROPPATCH 287 | no body 15402, XML 1996, form 1801, binary 933, text 594, JSON 182 |
| rest | 9202 | 4.8% | 17 | GET 6789, POST 1449, PATCH 505, DELETE 243, HEAD 216 | no body 7248, JSON 1954 |
| graphql | 6251 | 3.2% | 3 | POST 6083, GET 168 | JSON 6083, no body 168 |

A shape is method, path with numbers and long tokens folded, and the set of query parameter names.

## Request shapes

| method | events | share |
|---|---|---|
| GET | 149192 | 77.5% |
| POST | 27350 | 14.2% |
| PUT | 6294 | 3.3% |
| DELETE | 2913 | 1.5% |
| HEAD | 2393 | 1.2% |
| PROPFIND | 1709 | 0.9% |
| PATCH | 1287 | 0.7% |
| MKCOL | 529 | 0.3% |
| MOVE | 482 | 0.3% |
| PROPPATCH | 287 | 0.1% |

| body | events | share |
|---|---|---|
| no body | 155332 | 80.7% |
| JSON | 22489 | 11.7% |
| form | 8510 | 4.4% |
| multipart | 2418 | 1.3% |
| XML | 1996 | 1.0% |
| binary | 933 | 0.5% |
| text | 594 | 0.3% |
| git protocol | 164 | 0.1% |

- Body states: none 155332, complete 36876, truncated 228.
- Body size (bytes, requests with a body): median 234, p90 1133, p99 6116, max 531195.
- Headers per request: median 8, p90 11, p99 13.
- Requests with a query string: 73948 (38.4%); parameters per query: median 2, p90 6, p99 8.
- Distinct user agents: 28; distinct client networks (/24, as exported): 266.
- Actions: allow 192436. Flags: sampled 192436, unredacted 192436, partial_parse 3815.

## Persona requests by response

| app | requests | responses |
|---|---|---|
| cloud | 17634 | 2xx 17010, 4xx 624 |
| git | 22180 | 2xx 22011, 4xx 167, 5xx 2 |
| graphql | 6423 | 2xx 6423 |
| rest | 9397 | 2xx 9397 |
| todo | 27056 | 2xx 26522, 4xx 534 |
| wiki | 33710 | 2xx 33710 |
| wp | 33833 | 2xx 31813, 4xx 2020 |
| www | 22695 | 2xx 21935, 4xx 760 |

Actions: cloud/browse 2238, cloud/dav 5284, cloud/login 3563, cloud/ocs 4792, cloud/upload 1757, git/admin 101, git/api 2424, git/api_write 2933, git/browse 12804, git/clone 85, git/form 438, git/login 2334, git/search 1061, graphql/health 143, graphql/introspection 140, graphql/query 6140, rest/query 7160, rest/write 2237, todo/api 8355, todo/api_write 7830, todo/asset 1944, todo/browse 1944, todo/login 3287, todo/register 85, todo/search 2785, todo/upload 826, wiki/api 400, wiki/asset 1244, wiki/browse 12792, wiki/edit 2762, wiki/login 2389, wiki/search 14123, wp/admin 2160, wp/ajax 535, wp/api 1982, wp/api_write 2310, wp/asset 1616, wp/browse 16770, wp/comment 1732, wp/feed 858, wp/login 3499, wp/search 2094, wp/upload 277, www/asset 1428, www/browse 8006, www/crawl 10342, www/download 822, www/revalidate 968, www/search 1129.

## Fail-open check

```text
fail-open check, 2026-12-09T17:09:45Z
shriked stopped for 60 s while the personas run
probes before stop (15 s): cloud:200=12 git:200=12 graphql:200=12 rest:200=12 todo:200=12 wiki:200=12 wp:200=12 www:200=12 
probes while stopped (60 s): cloud:200=51 git:200=51 graphql:200=51 rest:200=51 todo:200=51 wiki:200=51 wp:200=51 www:200=51 
probes after restart (20 s): cloud:200=17 git:200=17 graphql:200=17 rest:200=17 todo:200=17 wiki:200=17 wp:200=17 www:200=17 
admin API while stopped: HTTP 000
nginx requests while stopped (personas and probes): 3xx=501 4xx=117 2xx=4421 total=5039
after restart: connector connections 8, requests allowed 2293, events written during the 20 s probe: 1884 (probes: 136)
nginx error.log lines mentioning shrike: 0
result: PASS
```

## Application images (pinned tag and digest)

```text
gitea/gitea:1.22.6 sha256:538658de667c5d098a274f2f63aa6ec891d88f670cdd5282cf27221ba747dda4
hasura/graphql-engine:v2.44.0 sha256:4d34476840601fa0c372bce9b1ed15aac6ffc3f0a0db677e81062764c08e1dc5
mariadb:11.4.4 sha256:d21c7a73ce3b907ce41f9aefc4f6689de36ac477d3ed12b9c552ef39f8caeac0
mediawiki:1.42.3 sha256:e8d020d41b6f5bf516875f1e4142ab17e25f56ddd5cd812183fef8acd885143b
nextcloud:30.0.4-apache sha256:4a81d50b8f5ff788083a3e30c2fc9b0519e7fbe5f5ede9db5301eb87983c66b8
postgres:16.6 sha256:557fea37a744d5f4c8faab304b0a90858b53ab119735a88c131fd19dab802f36
postgrest/postgrest:v12.2.3 sha256:729bf65c733b73f5b52777f0e4b853f22ed73aa67a22d38269d289779b0a8401
vikunja/vikunja:0.24.6 sha256:ed1f3ed467fecec0b57e9de7bc6607f8bbcbb23ffced6a81f5dfefc794cdbe3b
wordpress:6.7.1-php8.3-apache sha256:545e0358dcb1c114e3aaf78c87627ba3a9f5d69483779dd49e45e4446d6683bd
wordpress:cli-2.11.0-php8.3 sha256:8620869ecf48e0eda305b4ee466990fa318664c638b861ebd5ce443d9904abde
```

## Daemon counters at the end (since the restart of the fail-open check)

```text
shrike_connector_connections{kind="tcp"} 0
shrike_connector_connections{kind="unix"} 8
shrike_events_written_total 100137
shrike_events_dropped_total{reason="queue_full"} 0
shrike_events_dropped_total{reason="store_error"} 0
shrike_events_redaction_disabled 1
shrike_requests_total{site="default",action="allow"} 100137
shrike_requests_total{site="default",action="block"} 0
shrike_requests_total{site="default",action="fail_closed"} 0
shrike_requests_total{site="default",action="fail_open"} 0
```
