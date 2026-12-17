# Go from detect to block

Shrike starts in detect mode: it records attacks and lets them pass. Once
the events look right, switch the engine to block mode with one API call.
You can switch back the same way, or roll back.

Set the token and address first, as in
[Configure](configure.md#talk-to-the-admin-api):

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
API=http://127.0.0.1:7480
```

## Before you switch

Every event with the flag `would_block` is a request that block mode would
have refused. Look at what would have been blocked over the last days:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events/summary?group_by=path&since=168h"
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?since=168h&limit=100" \
  | jq -c '.items[] | select(.flags | index("would_block")) | {id, method, target}'
```

For every legitimate request in the list, add an exception first
([Handle a false positive](false-positives.md)).

## Switch to block mode

```sh
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" \
  $API/v1/policies/default/engines/ml-default --json '{"mode": "block"}'
```

Expected:

```json
{"changes":[{"kind":"Policy","name":"default","operation":"updated"}],"dry_run":false,"revision":3}
```

Note the revision number before this one (here 2): you can roll back to it.

This changes only the mode of `ml-default` in Policy `default`. It takes
effect at once, without a restart.

## Check

An attack now gets `403` and a page with the transaction id:

```sh
curl -s -i "http://localhost/products?id=1'%20OR%20'1'='1"
```

```text
HTTP/1.1 403 Forbidden
Server: nginx/1.24.0 (Ubuntu)
Content-Type: text/html
Content-Length: 187

<html>
<head><title>Request blocked</title></head>
<body>
<center><h1>Request blocked</h1></center>
<center>Status 403, transaction id 01MA20W3BSSYNYM8WDEMQV0EE2</center>
</body>
</html>
```

The transaction id is the event id. When a user reports a block, ask for
it and read the event:

```sh
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/events/01MA20W3BSSYNYM8WDEMQV0EE2 \
  | jq -c '{id, target, action, status, enforced_by}'
```

```json
{"id":"01MA20W3BSSYNYM8WDEMQV0EE2","target":"/products?id=1'%20OR%20'1'='1","action":"block","status":403,"enforced_by":"ml-default"}
```

A request you made an exception for still passes:

```sh
curl -s -o /dev/null -w '%{http_code}\n' --data-urlencode "name=Dara O'Brien" \
  --data-urlencode "message=Hello" http://localhost/contact
```

```text
200
```

The block counter grows too:

```sh
curl -s $API/metrics | grep '^shrike_requests_total'
```

```text
shrike_requests_total{site="default",action="allow"} 11
shrike_requests_total{site="default",action="block"} 2
shrike_requests_total{site="default",action="fail_closed"} 0
shrike_requests_total{site="default",action="fail_open"} 0
```

## Put the id in nginx's access log

So that you can find the event of any logged request, add the Shrike
variables to nginx's access log. In the `http` block:

```nginx
log_format shrike '$remote_addr [$time_local] "$request" $status shrike=$shrike_action id=$shrike_id score=$shrike_score reason=$shrike_reason';
access_log /var/log/nginx/access.log shrike;
```

Then `sudo nginx -t && sudo systemctl reload nginx`. Lines look like this:

```text
127.0.0.1 [17/Dec/2026:12:50:52 +0000] "GET /products?id=1'%20OR%20'1'='1 HTTP/1.1" 403 shrike=block id=01MA20WC1ESYNQA6R89ZKNMG0B score=99 reason=ml.sqli
127.0.0.1 [17/Dec/2026:12:50:52 +0000] "GET / HTTP/1.1" 200 shrike=allow id=01MA20WC1QSYNRT5VC53KHMFXZ score=24 reason=-
```

`$shrike_score` is the score in percent. Only flagged requests have an
event; the id of a clean request matches none.

## Change the block page

The block status comes from the policy (`block.status`, default 403). To
show your own page, use nginx's `error_page` for that status in the
location; it replaces the built-in page.

## Switch back

Set the mode back to `detect`:

```sh
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" \
  $API/v1/policies/default/engines/ml-default --json '{"mode": "detect"}'
```

Or roll back to the revision before the switch (here 2):

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" $API/v1/revisions/2/rollback
```

```json
{"changes":[{"kind":"Policy","name":"default","operation":"updated"}],"dry_run":false,"revision":4}
```

Check that the policy is in detect mode again:

```sh
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/policies/default
```

```json
{"block":{"status":403},"body":{"inspect":true,"max_bytes":131072},"engines":[{"config":"ml-default","mode":"detect"}],"kind":"Policy","name":"default","origin":"api"}
```

Rolling back to an older revision also removes exceptions created after
it. Rolling back to revision 1, for example, restores detect mode and
removes the exception for `/contact`.

If the policy comes from a file in `/etc/shrike/resources/`, the `PATCH`
answers `409`: change `mode` in the file and reload
([Configure](configure.md#change-resources-through-files)).
