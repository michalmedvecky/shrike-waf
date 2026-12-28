# Read events

Shrike stores an event for every request an engine flags, and for every
request it blocks or lets through because of a failure. The internal
capture package stores every request (below). This page shows
how to check that traffic is inspected, find events, and read what an
event says.

Set the token and address first, as in
[Configure](configure.md#talk-to-the-admin-api):

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
API=http://127.0.0.1:7480
```

## Check that traffic is inspected

Send a few ordinary requests through nginx (use a host name and port nginx
serves), then read the counters. No token is needed for `/metrics`:

```sh
curl -s -o /dev/null http://localhost/
curl -s $API/metrics | grep '^shrike_requests_total'
```

Expected, with your own numbers:

```text
shrike_requests_total{site="default",action="allow"} 4
shrike_requests_total{site="default",action="block"} 0
shrike_requests_total{site="default",action="fail_closed"} 0
shrike_requests_total{site="default",action="fail_open"} 0
```

`allow` grows with every request nginx sends to Shrike. If it stays at 0,
nginx does not reach the daemon: see [Troubleshoot](troubleshoot.md).

Events are written in batches, up to about a second after the request:
wait a second before you look for a request you just sent.

Requests without findings are not stored as events, so an empty event
list is normal on quiet, clean traffic. The exception is
`events.clean_sample_ratio` in `shriked.yaml`: the internal capture
package sets it to `1.0`, so there every request is an event, and clean
ones have the flag `sampled`. To see only flagged requests there, add
`min_score=0.5` to the calls below (see the table).

## List events

Newest first:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?since=1h&limit=20"
```

Or shorter, as a table, with `shrikectl` (it finds the address and token
itself; its filters are the ones below, written `--min-score` for
`min_score`):

```sh
sudo shrikectl events list --since 1h --limit 20
```

Filters, all optional and combined:

| Filter | Example | Meaning |
| --- | --- | --- |
| `since`, `until` | `since=24h`, `since=2026-12-17T08:00:00Z` | Time range: a duration back from now, or a time. |
| `path` | `path=/contact` | The request target starts with this text, compared byte for byte, not decoded. `/contact` also matches `/contacts` and `/contact?x=1`, but not `/%63ontact`. |
| `action` | `action=block` | `allow`, `block`, `fail_open`, `fail_closed`. |
| `reason` | `reason=ml.sqli` | Any engine flagged the request with this reason, whether or not that engine decided the action. |
| `min_score` | `min_score=0.5` | Any engine scored the request at least this, 0 to 1. Clean requests score low, so `0.5` leaves them out. If you set the ML engine's `thresholds.detect` below 0.5, use that value instead. |
| `site`, `client`, `engine`, `label` | `label=none` | Site name, client address, engine kind, label (`none`, `legit`, `attack`). |
| `limit` | `limit=100` | At most 1000, default 100. When there may be more, the answer has a `next_cursor`; pass it as `cursor=` for the next page. A page can be empty and still carry a cursor (it stopped at its time budget): stop only when `next_cursor` is absent. |

With `jq`, one line per event:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?since=1h" \
  | jq -c '.items[] | {id, method, target, action,
      reason: ([.decisions[] | select(.engine == "ml")] | max_by(.decision.score) | .decision.reason)}'
```

`reason` here is the ML engine's: an event has one decision per engine
and phase, and the [rules engine](rules-engine.md) decides too.

```text
{"id":"01MA20V3XRSYNX32P88WAQN9DY","method":"GET","target":"/search?q=%3Cscript%3Ealert(1)%3C/script%3E","action":"allow","reason":"ml.xss"}
{"id":"01MA20V3XDSYNG8TG7FR3J5ZJH","method":"GET","target":"/products?id=1'%20OR%20'1'='1","action":"allow","reason":"ml.sqli"}
```

In detect mode `action` stays `allow`: the requests passed. On the
internal capture package the list also has the clean requests, with
reason `ml.benign`; add `&min_score=0.5` to the URL to hide them.

## Counts by reason, path, client or site

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events/summary?group_by=reason&since=24h"
```

Or: `sudo shrikectl events summary --group-by reason --since 24h`.

```json
{"group_by":"reason","groups":[{"count":3,"key":"ml.sqli"},{"count":1,"key":"ml.xss"}],"other_count":0,"since":"2026-12-16T12:50:30.296Z","total":4,"until":"2026-12-17T12:50:30.296Z"}
```

`group_by` is required: `reason`, `path`, `client` or `site`. With
`group_by=reason`, events where no engine flagged anything count under the
key `""`. `since` defaults to `24h`. The other filters of the list work
here too.
`group_by=path` is the quickest way to spot a page that is flagged often,
which is usually a false positive.

An event counts under one reason. If an engine in block mode blocked or
allowed the request, it is that engine's reason. Otherwise it is the
reason of the highest-scoring detecting decision; on a tie, the earlier
decision keeps it: by phase, then in policy order. So in detect mode, when both the
ML engine and the [rules engine](rules-engine.md) flag a request, the
summary and `shrikectl events list` show the `rules.*` reason, because a
rule match scores 1.0, unless the model also scored exactly 1.0 in the
same phase or an earlier one. Once
`ml-default` is in block mode, a request it blocked shows its `ml.*`
reason. List the model's detections of one class with `reason=` instead,
such as `reason=ml.cmdi`.

## Read one event

```sh
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/events/01MA20V3XDSYNG8TG7FR3J5ZJH
```

Or: `sudo shrikectl events show 01MA20V3XDSYNG8TG7FR3J5ZJH`, which also
decodes the body.

The list leaves out headers and body; this call has them. An SQL injection
in a query parameter, shortened:

```json
{
  "id": "01MA20V3XDSYNG8TG7FR3J5ZJH",
  "time": "2026-12-17T12:50:10.989Z",
  "site": "default",
  "client": {"address": "127.0.0.1", "port": 48064},
  "method": "GET",
  "target": "/products?id=1'%20OR%20'1'='1",
  "headers": [{"name": "Host", "value": "127.0.0.1:8080"}, {"name": "User-Agent", "value": "curl/8.5.0"}, {"name": "Accept", "value": "*/*"}],
  "decisions": [
    {
      "config": "ml-default",
      "engine": "ml",
      "mode": "detect",
      "phase": "request_headers",
      "decision": {
        "verdict": "block",
        "score": 0.987153965048492,
        "reason": "ml.sqli",
        "message": "sqli detected in 1 field",
        "findings": [
          {
            "field": {"kind": "query", "name": "id"},
            "class": "sqli",
            "score": 0.987153965048492,
            "range": {"start": 0, "end": 12}
          }
        ]
      }
    }
  ],
  "action": "allow",
  "status": null,
  "enforced_by": null,
  "revision": 1,
  "flags": ["would_block"],
  "label": "none"
}
```

How to read it:

| Field | Meaning |
| --- | --- |
| `id` | The transaction id. nginx shows the same id on its block page and in `$shrike_id`. |
| `decisions` | One entry per engine and phase. `phase` is `request_headers` (URL and headers) or `request_body`. |
| `decision.verdict` | What the engine would do: `pass` or `block`. In `mode: detect` it is only recorded. |
| `findings[].field` | Where the engine found it: `kind` (`query`, `form`, `json`, `header`, `cookie`, `path`, ...) and `name` (the parameter or header). |
| `findings[].class` | What it looks like: `sqli`, `xss`, `cmdi`, `traversal`, `ssti`, `xxe`, `other_attack`; `budget` marks a field that was not scored ([The ML engine](ml-engine.md#settings)). |
| `findings[].score` | How sure the engine is, 0 to 1. A finding is reported at or above the detect threshold; the engine blocks at or above the block threshold ([The ML engine](ml-engine.md#settings)). |
| `findings[].range` | Byte range of the suspicious text in the decoded field value. |
| `action` | What happened to the request: `allow`, `block`, `fail_open`, `fail_closed`. |
| `status`, `enforced_by` | When blocked: the status sent and the engine config that blocked. |
| `flags` | `would_block`: a detect-mode engine would have blocked it. `body_withheld`: the body was not stored (below). `partial_parse`: part of the request could not be parsed. |
| `revision` | The configuration revision that handled the request. |
| `label` | `none`, or what you set: `legit` or `attack`. |

## What is not stored

Values of sensitive headers and parameters (names containing `pass`,
`token`, `secret`, `card`, `session`, `cookie`, `authorization` and
similar, plus your own `events.redact_names`) are replaced by
`__redacted_<length>__`. A form or JSON body that cannot be read cleanly,
for example a form body with raw spaces, is not stored at all: the event
gets the flag `body_withheld`, and a finding in it shows the field name as
`__redacted_<length>__`.

Events are kept for 7 days and up to 1 GiB by default
([Configure](configure.md#the-daemon-settings-shrikedyaml)).

## Next

- A legitimate request was flagged: [Handle a false positive](false-positives.md).
- The findings look right: [Go from detect to block](detect-to-block.md).
