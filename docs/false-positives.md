# Handle a false positive

A false positive is a legitimate request that an engine flags. Example: a
contact form where the name `Dara O'Brien` looks like SQL injection to the
model. Handle it before you switch to block mode, or such requests get
`403`.

The fix is an exception: it hides one field on one path from the engine.
Shrike can write it for you from the event.

Set the token and address first, as in
[Configure](configure.md#talk-to-the-admin-api):

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
API=http://127.0.0.1:7480
```

## 1. Find the event

Filter by the start of the page's path. `min_score=0.5` leaves out
requests without findings, which the internal capture package also stores
([Read events](events.md#list-events)):

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?path=/contact&min_score=0.5&limit=5" \
  | jq -c '.items[] | {id, time, findings: [.decisions[].decision.findings[]? | {field, class, score}]}'
```

Or shorter, one line per event with the flagged field:
`sudo shrikectl events list --path /contact --min-score 0.5 --limit 5`.

```text
{"id":"01MA20VJ2RSYNZM2Q3FJ84Z7EP","time":"2026-12-17T12:50:25.496Z","findings":[{"field":{"kind":"form","name":"name"},"class":"sqli","score":0.9894968150183558}]}
```

Check the finding: the field (`form` parameter `name`) holds a person's
name, not an attack. If you are not sure, read the whole event
(`GET $API/v1/events/<id>`, see [Read events](events.md#read-one-event)).

## 2. Label it legitimate and create the exception

See what would be created first, with `dry_run=true`:

```sh
ID=01MA20VJ2RSYNZM2Q3FJ84Z7EP
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events/$ID/label?dry_run=true" \
  --json '{"label": "legit", "create_exception": true}'
```

If it looks right, send the same call without `?dry_run=true`:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events/$ID/label" \
  --json '{"label": "legit", "create_exception": true}'
```

Or with `shrikectl`, which creates the exceptions by default and prints
them with the undo command:

```sh
sudo shrikectl events label $ID legit --dry-run
sudo shrikectl events label $ID legit
```

Expected (formatted here):

```json
{
  "changes": [{"kind": "Exception", "name": "event-01ma20vj2rsynzm2q3fj84z7ep-form-82a3537f", "operation": "created"}],
  "dry_run": false,
  "exception_outcome": "created",
  "exceptions": [
    {
      "kind": "Exception",
      "name": "event-01ma20vj2rsynzm2q3fj84z7ep-form-82a3537f",
      "origin": "api",
      "site": "default",
      "configs": ["ml-default"],
      "match": {
        "path": {"kind": "exact", "value": "/contact"},
        "method": "POST",
        "field": {"kind": "form", "name": "name"}
      },
      "action": "exclude_field",
      "reason": "labelled legit from event 01MA20VJ2RSYNZM2Q3FJ84Z7EP",
      "source_event": "01MA20VJ2RSYNZM2Q3FJ84Z7EP"
    }
  ],
  "kept_exceptions": [],
  "revision": 2
}
```

The exception is narrow: only the field `name` of `POST /contact` on site
`default` is hidden from `ml-default`. Every other field of that request is
still inspected, and so is `name` on every other path.

`exception_outcome` says what happened:

| Value | Meaning |
| --- | --- |
| `created` | Exceptions were created, one per flagged field. |
| `no_findings` | Nothing to derive: the event has no findings Shrike can turn into an exception. The label is still set. |
| `not_requested` | The call had no `create_exception: true`. |
| `path_not_matchable` | The path contains `.` or `..` segments, so no exception could match it. Write one by hand (below). |

### When the flagged field's name is not stored

A finding can show the field's name as `__redacted_<n>__`: the body was
withheld (it could not be read as its type), or the name was too long to
check. Shrike does not know the real name, so it cannot write the
exception. If such fields are all the event has, the label call fails
with `422` and changes nothing. Example, for a contact form whose body
Shrike withheld:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events/$ID/label" \
  --json '{"label": "legit", "create_exception": true}' | jq -r '.errors[].message'
```

```text
no exception can be derived from event 01MA20VJ2RSYNZM2Q3FJ84Z7EP: the flagged form fields' names are not stored (withheld body, or a name too long to check). Nothing was changed. Label it without one (shrikectl events label 01MA20VJ2RSYNZM2Q3FJ84Z7EP legit --create-exception=false), then write each exception that follows to a file, replace <the field's name> with the field's real name, and run shrikectl apply -f FILE (or PUT /v1/exceptions/<name>).
exception event-01ma20vj2rsynzm2q3fj84z7ep: write it to a file, replace <the field's name> with the field's real name, then shrikectl apply -f FILE (or PUT /v1/exceptions/event-01ma20vj2rsynzm2q3fj84z7ep): {"action":"exclude_field","configs":["ml-default"],"kind":"Exception","match":{"field":{"kind":"form","name":"<the field's name>"},"method":"POST","path":{"kind":"exact","value":"/contact"}},"name":"event-01ma20vj2rsynzm2q3fj84z7ep","site":"default","source_event":"01MA20VJ2RSYNZM2Q3FJ84Z7EP"}
```

Find the real name in your application, here the contact form's field
`name`. Then label the event and apply the exception with that name:

```sh
sudo shrikectl events label $ID legit --create-exception=false
cat > contact-name.yaml <<'END'
{"action":"exclude_field","configs":["ml-default"],"kind":"Exception","match":{"field":{"kind":"form","name":"name"},"method":"POST","path":{"kind":"exact","value":"/contact"}},"name":"event-01ma20vj2rsynzm2q3fj84z7ep","site":"default","source_event":"01MA20VJ2RSYNZM2Q3FJ84Z7EP"}
END
sudo shrikectl apply -f contact-name.yaml
```

The example is JSON, which `apply -f` reads as YAML. If the field's name
changes from request to request, you cannot name it. The only exception
left is one without `match.field` and with `action: skip_engine`: the
engines in `configs` then inspect nothing of any `POST /contact` request,
attacks included. Use it only if you accept that, and keep its path as
exact as you can.

If the path also contains `.` or `..` segments, you get `no_findings`
instead of the `422`: no `match.path` can match such a path. Write the
exception by hand with a `prefix` or `pattern` path (below).

## 3. Check

Send the same request again, wait a second for the event to be written,
and count what was flagged since just before it:

```sh
T=$(date -u +%Y-%m-%dT%H:%M:%SZ)
curl -s -o /dev/null -w '%{http_code}\n' --data-urlencode "name=Dara O'Brien" \
  --data-urlencode "message=Hello" http://localhost/contact
sleep 1
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events/summary?group_by=reason&path=/contact&since=$T"
```

```text
200
{"group_by":"reason","groups":[],"other_count":0,"since":"2026-12-17T12:50:28.000Z","total":0,"until":"2026-12-17T12:50:29.932Z"}
```

With `shrikectl`, the last call is
`sudo shrikectl events summary --group-by reason --path /contact --since $T`;
it prints `no events` and `total 0 events from ...`.

`"total":0`: nothing was flagged. On the internal capture package the
request is stored anyway, so the answer is
`"groups":[{"count":1,"key":""}]`; the empty key means no engine flagged
it. A reason such as `ml.sqli` means the request is still flagged. An
attack in another field of the same form is still found and stored.

## Write an exception by hand

When Shrike cannot derive one, or you want a wider one, `PUT` it yourself:

```sh
curl -s -X PUT -H "Authorization: Bearer $TOKEN" $API/v1/exceptions/contact-name --json '{
  "kind": "Exception", "name": "contact-name", "site": "default", "configs": ["ml-default"],
  "match": {"path": {"kind": "exact", "value": "/contact"}, "method": "POST",
            "field": {"kind": "form", "name": "name"}},
  "action": "exclude_field", "reason": "names with apostrophes"}'
```

```json
{"changes":[{"kind":"Exception","name":"contact-name","operation":"created"}],"dry_run":false,"revision":7}
```

| Key | Values |
| --- | --- |
| `match.path` | `{"kind": "exact" \| "prefix" \| "pattern", "value": "/..."}`. In a `pattern`, `*` matches any text, `/` included. A path with `.` or `..` segments never matches. |
| `match.method` | For example `POST`. Leave it out to match every method. |
| `match.field` | `{"kind": ..., "name": ...}` as shown in the event's finding. |
| `action` | `exclude_field` hides the field. `skip_engine` does not run the engines in `configs` at all for matching requests; use it only without `match.field`, and as narrowly as you can. |

Give at least one of `path`, `method` and `field`. List exceptions with
`GET $API/v1/exceptions`, remove one with `DELETE $API/v1/exceptions/<name>`.

## Undo

Label the event again with anything other than `legit` and
`create_exception`, for example `{"label": "none"}`. This removes the
exceptions the label created, unless you edited them since. An exception
you wrote by hand, for example after the `422` above, is not the label's
and stays: delete it with `sudo shrikectl exceptions delete event-<id>`
or `DELETE $API/v1/exceptions/event-<id>`. Or delete the exceptions the label created, or roll
back to an earlier revision ([Configure](configure.md#revisions-and-rollback)).

## Next

[Go from detect to block](detect-to-block.md)
