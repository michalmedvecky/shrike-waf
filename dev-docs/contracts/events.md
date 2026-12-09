# C7: event record and export format

Status: **draft** for P3 (work packages W7a #23, W7b #25). Owner: team 1.
Consumers: team 2 (training pipeline reads exports), team 3 (event
endpoints, labelling), team 4 (docs, UI later). It needs approval from
those leads before it counts as a contract.

Spec 6.7 is the source. This page fixes what an event holds, when one is
written, how it is redacted, how the store is bounded, and the files that
`shriked events export` writes for the training pipeline (spec 10.5). The
JSON shape of an event is the C3 `Event` schema
([`admin-api/openapi.yaml`](admin-api/openapi.yaml)); this page does not
repeat it field by field but says where each value comes from. Core types
(decision, finding, field reference) are C1 ([core.md](core.md)); fields,
their names and their raw spans are C5 ([normaliser.md](normaliser.md));
configuration keys and fixed limits are C4
([daemon-config.md](daemon-config.md)).

## When an event is written

After the verdict was sent, the daemon writes an event for a transaction
when any of these hold (spec 6.7, C1 "Detections"):

1. a decision is a detection: verdict not `pass`, or at least one finding;
2. a verdict was enforced (`enforced_by` is not `null`);
3. the fail mode was applied (`action` is `fail_open` or `fail_closed`);
4. none of the above, and the transaction was picked by clean sampling.

A request for a site name that resolves to no Site (spec 6.3 rule 4) runs
no pipeline and writes no event; it is only counted (C8).

### Clean sampling

A transaction that matches none of rules 1 to 3 is clean. Each clean
transaction is stored with probability `events.clean_sample_ratio` (C4,
default `0.0`), by an independent random draw per transaction, and gets the
flag `sampled`. Events written for rules 1 to 3 never carry `sampled`, even
when the draw would have picked them.

So the `sampled` events of a time range are a uniform random sample of the
clean traffic in that range, and the other events are every flagged
transaction (minus drops, which C8 counts). The training pipeline relies on
exactly this: `sampled` events are the candidates for the benign set, and
anything else goes to the review queue (spec 10.5 rule 5). Clean sampling
stores the request as the pipeline received it: a body only when the policy
asked for one (spec 3.5 rule 2).

The draw comes first. Only a picked transaction is redacted, which may
build its normalised view if no engine did.

## The record

One event is one C3 `Event` object. Where each value comes from:

| Field | Source |
| --- | --- |
| `id` | The transaction ULID (spec 3.1). Unique; the store's key. |
| `time` | When the daemon received `REQ_HEADERS`, RFC 3339 UTC with milliseconds. Age retention uses it. |
| `site` | The resolved Site (C1 "Site", C3 README point 15). |
| `client`, `peer` | `Client::address`, `Client::peer` (C1 point 15); `null` for address family 0. Stored as received; truncated in exports (product owner decision 2026-12-09, below). |
| `method` / `method_base64` | The method as received. Text when valid UTF-8, else base64 (conventions "Binary data"); exactly one is present. |
| `target` / `target_base64` | The request target as received, redacted (below). Text when valid UTF-8, else base64; exactly one is present. The API's `path` filter and `group_by=path` work on these stored bytes. |
| `headers` | Every request header in received order and original case, redacted (below). Name as `name` or `name_base64`, value as `value` or `value_base64`. |
| `body` | `state` and `size_bytes` from the transaction; `prefix_base64` is the redacted body cut to `events.capture_body_bytes`. |
| `decisions` | One `EngineDecision` per engine entry and phase that ran, in run order (C3 README point 12), with findings. A finding may carry evidence (below). |
| `action`, `status`, `enforced_by`, `failure_reason` | The pipeline's `Outcome` (C1 point 19). |
| `duration_ms` | Receipt of the headers to the verdict, excluding the body wait (spec 3.6); the same span as `shrike_transaction_duration_seconds` (C8). |
| `revision` | The revision whose Sites ran the transaction (spec 11.2 case 4). |
| `flags` | `partial_parse` (normaliser), `would_block` (a `detect`-mode `block`), `sampled` (clean sampling), `body_withheld` (below), `unredacted` (stored while `events.redaction: none` was set, below). Readers ignore unknown flags. |
| `label` | `none` when written; set later through `POST /v1/events/{id}/label`. |

The store keeps four things beside the `Event` that the API does not
return and the export does not contain as event fields:

- **`stored_at`**: the commit time of the event's batch, in milliseconds,
  taken inside the write transaction that inserts the batch (a retried
  batch gets a new value), and always above the previous batch's value:
  the wall clock, or the previous value plus one when the clock is behind
  it (so a clock step back cannot reorder it). Export ranges use it
  (below).
- **The normaliser version**: `NORMALISER_VERSION` (C5) of the daemon that
  wrote the event. A finding's `field` and `range` mean something only for
  the normaliser version that produced them, and the store outlives daemon
  upgrades. The export manifest lists the versions it contains.
- **The decoded path**: the bytes of the normalised `path` field (C5). The
  label endpoint derives `match.path` from it (C3 README point 11). The path
  is not redacted, except the userinfo of an absolute-form target, which C5
  keeps in the `path` field: it is replaced in the decoded path by the same
  rule as in the target (below).
- **Label bookkeeping**: for each exception a label created, its name and
  its `ETag` at creation, so that a later label replaces only unmodified
  exceptions (C3 `labelEvent`). Deleted with the event; the exceptions
  themselves stay and then behave as operator-owned (C3 README point 11).

## Redaction

Redaction runs once, in `ReportSink::record`, before the event is queued
(spec 6.7). Nothing unredacted is queued, stored, returned by the API or
exported. It is never undone.

With `events.redaction: none` (C4; lab and honeypot instances only,
product owner decision 5 below) nothing in this section applies except
"Evidence": no name is sensitive, no userinfo or URL value is replaced, no
body is withheld, and the body prefix holds every byte up to
`capture_body_bytes`. The evidence rules stay as they are, and exports still
truncate addresses and drop evidence. Every event stored this way carries
the flag `unredacted`, in the store, the API and exports, and the export
manifest counts them (`redaction.unredacted_count`), so the training
`ingest` stage and people can tell unredacted live data from redacted data
(issue #80; approved by the team 1 lead, for the product owner).

### Sensitive names

A name is compared after removing `-` and `_` and folding ASCII case. It is
**sensitive** when it then contains one of these strings:

```text
authorization  cookie  apikey  pass  pwd  secret  token  card  cvv  ssn
signature  session  jwt  credential
```

plus the operator's own strings from `events.redact_names` (C4), compared
the same way. The list is the union of the spec's header list and
parameter list, applied to both, plus the last four strings and `apikey`
(which covers `api_key`, `api-key` and `X-Api-Key`); the additions were
confirmed by the product owner on 2026-12-09. So one rule covers
`Proxy-Authorization`, `Set-Cookie`, `X-Auth-Token`, `X-Amz-Signature` and
`sessionid`. Short strings such as `key` or `pin` are left out on purpose:
they match `monkey` and `shopping` and would destroy evidence. Matching is
on the decoded name (C5), so `pass%77ord` is sensitive.

A name longer than 1024 bytes (C1's name limit) is not matched: it is
**unchecked**, like data that did not become a named field. A query value
under it is replaced, a header with such a name is redacted, a form, JSON
or multipart body holding one is withheld, and a finding naming it stores
the placeholder as its field name. This keeps the cost of matching
constant per field: redaction costs the body prefix plus a constant per
field and per finding, whatever the body holds.

### How bytes are found

Redaction never parses the request. It replaces the raw spans the
normaliser reports for each field (C5 "Raw spans"), so it acts on exactly
the bytes the engines saw as that field (spec 12.1). When spans nest (a
sensitive JSON key whose value is an object), the outermost span is
replaced and the spans inside it are ignored. The one exception is the
URL headers (below), whose value is split with the normaliser's own target
code (C5 "Query and form parameters"), not a second parser.

### What is replaced

| Where | Rule |
| --- | --- |
| Header | A header with a sensitive name keeps its name; its value becomes `value: null` and `redacted_bytes` (the original length). The whole `Cookie` header is redacted this way, cookie names included. |
| URL headers | A header whose name is not sensitive and whose value, after leading spaces and tabs, starts with `/` and holds a `?`, or starts with `scheme://`: the values of query pairs with a sensitive name and the userinfo in its value are replaced by the placeholder, as in the target. The rule looks at the value, not the name: the next request carries the previous URL in `Referer`, and proxies and ingresses repeat the target in headers nobody can list in advance (`X-Original-URI`, `X-Original-URL`, `X-Forwarded-Uri`, `X-Rewrite-URL`, `X-Envoy-Original-Path`). |
| Query value | The `raw` span of a `query` field with a sensitive name is replaced by the placeholder. The name stays. |
| Userinfo | In an absolute-form target (`http://user:pw@host/...`), the bytes between `://` and the `@` before the first `/` are replaced by the placeholder. |
| Form value | The `raw` span of a `form` field with a sensitive name, in the body. |
| JSON | The `value` span of a `json_name` field with a sensitive key (the key itself, not the path to it, is matched) is replaced by the placeholder as a JSON string: a string keeps its quotes and loses its content; a number, literal, object or array becomes `"<placeholder>"` whole. |
| Multipart text part | The content of a part with a sensitive `name` is replaced by the placeholder; its part headers stay. |
| Multipart file part | The content of every file part that has no `multipart` field (an unambiguous file, which no engine inspects; C5 gives it `multipart_name` and `multipart_filename` fields only) is replaced by the placeholder, whatever its name. Its part headers, the filename included, stay: the filename is a field engines score. |
| Path, names, separators | Never replaced (the userinfo above aside). |
| Absent and empty values | Nothing to hide, so no placeholder: `?password` and `?token=` stay as they are, so a record read back has the same names. |

The **placeholder** is `__redacted_<n>__`, where `<n>` is the decimal number
of raw bytes it replaced (for example `__redacted_12__`). It uses only
unreserved characters, so it reads the same in a query, a form, a cookie, a
header and a JSON string, and every decoding round of C5 leaves it as it is.
The training pipeline recognises a field whose decoded value matches
`^__redacted_[0-9]+__$` and treats it as redacted. A client can send that
text itself, so the placeholder is never proof that redaction happened; a
faked one only makes the pipeline drop a field (a loss, not a leak).

Redaction comes first, then the body is cut to `capture_body_bytes`.
Redaction stops once it has produced `capture_body_bytes` of body output,
so its work is bounded by the prefix, not by the body (up to 16 MiB). A cut
may split a placeholder. Redaction runs on the request runtime after the
verdict was sent: it never delays that verdict, but it takes CPU from other
streams, so W7a benchmarks `record` at the largest body and prefix and
states a p99 budget.

### What cannot be checked is withheld

Data that did not become a named field cannot be checked by name, so:

- **Query overflow.** When the field limit cut the query (C5 "Limits"), the
  rest of the target from where the overflow field starts is replaced by
  one placeholder.
- **Bodies that cannot be read as their type.** When the body's media type
  is form, JSON or multipart and any of these holds, the body prefix is
  withheld: `prefix_base64` is empty, `state` and `size_bytes` stay, and the
  event gets the flag `body_withheld`:
  - the body (or part of it) ended up in a `body_raw` field: parse error,
    ambiguity, a limit, truncation that breaks the syntax;
  - the request has a `Content-Encoding` other than `identity` (C5 splits
    the coded bytes as usual, so a gzip login form would show no names);
  - the charset is one C5 flags (outside utf-8, us-ascii, iso-8859-1), in
    which `password` is not the ASCII bytes `password`;
  - a form body (`application/x-www-form-urlencoded`) holds a byte that a
    form serializer always percent-encodes: `"`, `{`, `}`, `<`, space, CR
    or LF. Such a body was not written as a form; the common case is JSON
    sent with the form type (jQuery's default), where the whole JSON
    becomes one form name, and names are never replaced. The part of the
    body the prefix would show is checked; a field beyond it is checked
    when a finding needs its evidence or name (a field over 64 KiB is not
    scanned and counts as not split), and such a field is treated like a
    field of a withheld body. Amended in the W7a review, approved by
    the team 1 lead.
- **Finding names in a withheld body.** A finding on a body field of a
  withheld body stores its field name as the placeholder: the name was cut
  from data that could not be read, so it can hold values.
- **Any other media type** (XML, plain text, binary, no `Content-Type`) is
  one `body_raw` field by design (C5). It has no names, so it is stored as
  spec 6.7 says, unredacted (product owner decision 2026-12-09: kept, so
  that XXE and similar evidence reaches training).

Known limits of name-based redaction, which follow from C5's splitting:

- a form or query whose pairs a backend separates with `;`
  (`a=1;password=x`) is one pair to C5, so `password` there is not found;
- a form pair without `=` whose name holds a secret (`password:Secret`,
  sent by scripts; browsers would encode the `:`) is a name, and names are
  stored; a stricter form check would withhold too many real bodies.

### Evidence

Spec 6.7: a field that triggered a finding keeps the 256 bytes around the
triggering range. A finding carries `evidence_base64` and `evidence_offset`
(C3 `Finding`) when its field's decoded value is not readable in full in
the stored record: the field was redacted, sits in a withheld body or a
query overflow, or lies beyond the body prefix. Never stored:

- for findings of class `budget` (the field was not inspected);
- for `cookie` and `cookie_name` fields, and for headers whose name contains
  `authorization`: a window there is most of a live credential;
- for a header whose value redaction changed in part (a URL header with a
  replaced query value or userinfo): the decoded value would show the
  replaced bytes again;
- for the `path` field when the target's userinfo was replaced, for the
  same reason;
- for a window of the overflow field that touches data the record hides: a
  pair of the query rest whose name is sensitive, or the line of a header
  that is not stored as received (a sensitive name, `Cookie`, a URL header
  with replaced parts);
- for any field of a withheld body, whatever the reason it was withheld: it
  was withheld because where its secrets are cannot be told, so any window
  into it, even the range alone, could hold one. The finding's class,
  score and range still say what happened. Amended in the W7a second
  review, approved by the team 1 lead.

The evidence is a window of the field's **decoded** value (the bytes the
engine scored, which is what `range` points into):

- if the range is 256 bytes or longer, the window is its first 256 bytes;
- otherwise the range is widened by the same number of bytes on each side
  to 256 bytes, shifted to stay inside the value, and cut to the value when
  the value is shorter;
- a window never widens into another redacted field. For a field whose
  value holds other fields' data (the overflow field, a `body_raw` field
  of a stored body), there is no widening: the window is the range alone,
  cut to 256 bytes.

`evidence_offset` is the window's start in the decoded value, so
`range.start - evidence_offset` locates the range inside the evidence.

## The store

| Property | Rule |
| --- | --- |
| Location | SQLite database `state_dir/events/events.db` (with its WAL), owned by `shrike`, mode 0600, directory 0700. |
| Writer | One dedicated thread; inserts in batches of at most 512 events or 100 ms, whichever comes first. |
| Queue | Bounded: 4096 events in the channel (plus the batch of at most 512 the writer holds) and 64 MiB of records in both, whichever is reached first (C4 fixed limits). A record's bytes count against the 64 MiB from `try_send` until its batch is committed or dropped, so records the writer holds are inside the budget. When full, `ReportSink::record` drops the event and counts it (`shrike_events_dropped_total{reason="queue_full"}`, C8). The request path never waits. |
| Size bound | `events.max_bytes` (C4): the bytes of the database file in use (pages in use times page size, so space freed by deletes counts as free). `PRAGMA max_page_count` caps the file at the same size. The WAL is outside `max_bytes`; `PRAGMA journal_size_limit` truncates it to 64 MiB after each checkpoint, and exports never hold a read transaction long (below), so a reader cannot pin it. |
| Large events | An event that alone does not fit in the store is dropped as `store_error`. C4 requires `max_bytes` to be at least 64 times `capture_body_bytes`, so this happens only for events with very many findings. |
| Age bound | `events.max_age_days` (C4) for events with label `none`; twice that for labelled events (`legit`, `attack`), from `time`. |
| Retention | Every 60 s, and whenever an insert fails because the cap is reached: delete events past their age, then, while in use is above 90% of `max_bytes`, the oldest unlabelled events, then the oldest labelled ones. Deletes run in transactions of at most 1000 events, so the writer never stalls long enough to fill the queue. A batch that hit the cap is retried once after retention; only then is it dropped as `store_error`. The 10% margin keeps retention from running on every batch. |
| Schema version | `PRAGMA user_version`. A newer daemon migrates forward at start. A database with a version newer than the daemon knows (a downgrade) is left untouched and the store stays off: events are dropped and counted, verdicts continue. |
| Opening | At start, an existing database is first opened read-only: its schema version is read before anything can write to it, then `PRAGMA quick_check` runs for at most 500 ms (past that it is skipped, so a large store never delays readiness by much; a corrupt page found later fails its batch as `store_error`). An error that is not SQLite's corruption error (a permission, a lock) leaves the file alone and the store off. |
| Corrupt database | A database that fails the check (or that SQLite reports as corrupt or not a database) is renamed to `events.db.corrupt-<time>` and a new one is created; the daemon logs an error. At most one corrupt file is kept (earlier ones are deleted), and its size counts against `max_bytes`; it is deleted instead when it is larger than half of `max_bytes`, and by retention once it is older than the labelled events' age bound. Events are diagnostic data, so they never stop the daemon (principle 4). |
| Writer failure | If the writer thread panics, the batch it held and every event queued after are counted as `store_error`, their bytes leave the queue budget, the error is logged once, and the store stays off until the daemon restarts (events are counted, not queued). |
| Stop | On stop, after the listeners close, the daemon tells the writer to write what is queued and end, and waits at most 5 s for it on a blocking thread (never on a runtime worker). Events not written by then, and events recorded after it, are counted as `store_error`, so a stalled disk never holds up the stop. |
| Write errors | A failed batch (disk full, I/O error) is dropped and counted (`reason="store_error"`), the error is logged at most once a minute, and the next batch tries again. Verdicts continue. This is spec 11.2 case 8; the W7a integration test fills the store's disk under load and checks that verdicts keep their latency and that every lost event is counted. |

The store offers W7b (team 3) list with the C3 filters and cursor, get,
summary, and set-label with the event's `ETag` (which changes only when the
label changes). Its Rust interface is reviewed by team 3 in the W7a pull
request; W7b never reads the database directly.

## Export: `shriked events export`

```text
shriked events export --out DIR [--since TIME] [--until TIME] [--config FILE]
```

Run on the instance, as user `shrike` (the store is not world-readable). It
opens the database read-only and works while the daemon runs or is
stopped. Nothing is uploaded anywhere (spec 10.5 rule 1); the operator
moves the directory.

- **Ranges are commit times.** `--since` (inclusive) and `--until`
  (exclusive) select events by `stored_at`, not by `time`. An event is
  committed long after `time` when its client uploaded slowly (spec 3.6
  bounds only the gap between body frames), and selecting by `time` would
  lose it between two exports. Both take the same formats as the API
  filters (RFC 3339, or a duration back from now such as `24h`).
- `--since` defaults to the oldest event. `--until` defaults to now minus
  one minute, which covers the queue and a batch in progress; a later
  `--until` is clamped to now minus one minute. Together with `stored_at`
  being taken inside the inserting transaction, no batch can commit below
  `until` after the export has read past it. `until` is also clamped to the
  newest `stored_at` in the store plus one: the writer commits every later
  batch at that value or above, so a wall clock that steps back after the
  export (a VM that boots before NTP syncs) cannot open a gap. The one case
  this does not cover is retention deleting the newest events and the
  daemon restarting before the next batch; retention deletes the oldest
  events first, so that needs a store emptied by retention. The next
  export with `--since` equal to this `until` picks up from there, so
  exports chained this way never overlap and never leave a gap.
- **Short reads.** The export reads in chunks of at most 1000 events, each
  in its own read transaction, keyed on `(stored_at, id)` after the last
  one read. Events change only by their label, and the writer's commit
  times are above `until` by then, so no event is missed or read twice. An
  event deleted by retention during the export is simply absent. The WAL
  stays bounded because no read transaction is held for long.
- **Re-exports.** Exporting a range that overlaps an earlier export is
  allowed, for example to pick up labels set since. `id` identifies an
  event across exports, and the newest export's `label` wins.
- `DIR` must not exist; it is created with mode 0700 and its files with
  0600. A failed export removes `DIR`.
- Exit codes and messages follow the conventions; `--output json` prints the
  manifest.

### Layout

```text
DIR/
  events.jsonl.gz   the events
  manifest.json     written last; its presence means the export is complete
```

**`events.jsonl.gz`** is gzip-compressed JSON Lines: one C3 `Event` per
line, compact, UTF-8, each line ending in `\n`, in commit order (`stored_at`,
then `id`), which is close to but not exactly `time` order. The label is
the one at export time. Each event is what `GET /v1/events/{id}` returns,
with two changes (product owner decisions 1 and 4, below), so the C3 schema
still validates it:

- **Addresses truncated.** `client.address` and `peer.address` are cut to
  their network: IPv4 /24 and IPv6 /48, host bits zeroed; an IPv4-mapped
  IPv6 address is cut as IPv4, and a 6to4 address (`2002::/16`, which
  carries an IPv4 address in bits 16 to 47) is cut after that embedded
  address's /24 (`2002:AABB:CC00::`). Ports are kept: they name no host. In the
  values of `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`,
  `CF-Connecting-IP`, `X-Client-IP`, `X-Cluster-Client-IP`,
  `Fastly-Client-IP`, `X-Envoy-External-Address`,
  `X-Original-Forwarded-For` and `Client-IP` (names without case; the
  last six added on 2026-12-09, decision 1), each comma-separated node is
  cut the same way, keeping its form (`a.b.c.d`, `a.b.c.d:port`, IPv6,
  `[IPv6]` and `[IPv6]:port`) and the spacing around it. In `Forwarded`,
  the value of each `for` parameter (quoted or not) is cut; other
  parameters stay. `Forwarded` is parsed strictly as `token "=" value`
  pairs separated by `,` or `;` (empty elements allowed, spaces around
  `=` accepted); a value is either a quoted string (RFC 7230, with `\`
  escapes), which opens only as the first byte of the value, or a run of
  visible bytes other than `"`, `,`, `;` and `=`. A quoted `for` value is
  cut with its escapes resolved and quoted again. If the value does not
  parse, the whole header value is replaced by the placeholder for its
  length. A node that is `unknown` or an RFC 7239 obfuscated name (`_` then
  letters, digits, `.`, `_`, `-`) is kept, unless the name holds four or
  more runs of digits or parses as an IPv6 address once each `-`, `_` and
  `.` is read as `:`; any other node that does not parse as an address
  could still hide one, so it is replaced by the placeholder for its
  length. Hex or other encodings of an address inside an obfuscated name
  (`_c6336407`) are not recognised. Other headers are not touched
  (issue #79).
- **No evidence.** No finding carries `evidence_base64` or
  `evidence_offset`. Evidence is stored only where the field is not
  readable in the record, which is almost always a redacted or withheld
  field; the few other cases (a field beyond the body prefix, the query
  overflow) are dropped too, so that an export never needs a per-field
  judgement.

**`manifest.json`**:

```json
{
  "format": "shrike-events",
  "format_version": 1,
  "created_at": "2026-12-09T10:00:00.000Z",
  "shriked_version": "0.1.0",
  "instance": "web-01",
  "since": "2026-12-02T10:00:00.000Z",
  "until": "2026-12-09T09:59:00.000Z",
  "event_count": 184220,
  "normaliser_versions": [2],
  "data": {
    "file": "events.jsonl.gz",
    "size_bytes": 52841177,
    "sha256": "<64 lowercase hex of the compressed file>"
  },
  "redaction": {
    "placeholder": "__redacted_<n>__",
    "unredacted_count": 0
  }
}
```

- `since` and `until` are commit times (`stored_at`). `since` is the given
  value, else the commit time of the oldest exported event, else equal to
  `until` when nothing was exported; it always has a value.
- `normaliser_versions` lists, in increasing order, the distinct normaliser
  versions (C5) of the exported events. When it holds more than one value,
  the pipeline must not use the findings of events from a version other
  than its own `shrike_core.NORMALISER_VERSION` against fields it
  re-normalises.
- The manifest does not list the sensitive names: the configuration is read
  at start only (C4), so events in one export may have been redacted under
  different lists. Readers need only the placeholder pattern.
- `redaction.unredacted_count` is the number of exported events with the
  flag `unredacted`. When it is not 0, the export holds live data that was
  never redacted; `ingest` may refuse such events from a source not marked
  lab or honeypot in `training/data/manifest.yaml`.
- The training `ingest` stage checks `sha256` and `event_count` before it
  reads anything (spec 10.2) and refuses a `format_version` it does not
  know.

### Reading a record back into fields

The intended way for the training pipeline (W10 `extract`) to rebuild the
fields of an exported event: call `shrike_core.normalise` (C5 "Python
bindings") with the method, the target, the headers (a redacted header's
value replaced by the placeholder for its `redacted_bytes`) and the bytes
of `prefix_base64` as the body. Pass body state `truncated` when the prefix
is shorter than `size_bytes`, `complete` when it is not, and no body when
`body.state` is `none` or the flag `body_withheld` is set. Findings whose
field is then missing or unreadable carry no evidence in an export (above):
the pipeline uses their class, score and range only.

### Versioning

`format_version` is raised when the layout, the compression, the manifest's
meaning or the record shape changes in a way an existing reader would
misread. Additive changes to the C3 `Event` within `/v1` (new optional
fields, new flags, new enum values) do not raise it; readers ignore unknown
fields and flags, as C3 requires. A breaking change to `Event` (a C3 `/v2`)
raises it.

### What an export does not decide

An export is not marked live, lab or honeypot: the operator files it under a
source of the data manifest (`training/data/manifest.yaml`, X6), and the
manifest's flags decide its use. For a live source the rules are spec 10.5
and the product owner's decision of 2026-12-07: live traffic may calibrate
the public model's thresholds but never train it.

## Decisions taken in this draft

For the lead to confirm. Each fills a gap in spec 6.7, 7.2, 7.3 or 10.5.

1. Clean sampling is an independent random draw per clean transaction;
   flagged transactions are always written and never marked `sampled`.
2. One list of sensitive names for headers and parameters, compared
   without case, `-` and `_`, as substrings of the decoded name; for JSON
   the key itself is matched, and its whole value is replaced. The added
   strings (`apikey`, `signature`, `session`, `jwt`, `credential`) are
   confirmed by the product owner on 2026-12-09.
3. Placeholder `__redacted_<n>__`, `<n>` the raw byte count (closes the C3
   README open point "Redaction placeholder").
4. Redaction replaces the raw spans the normaliser reports (C5 G13, an
   additive C5 change, pending the team 2 lead's approval) and never parses
   the request itself.
5. Data that redaction cannot attribute to a named field is withheld (query
   overflow; form, JSON or multipart bodies that are unsplit, content-coded
   or in a flagged charset), flag `body_withheld`. Multipart file contents
   are always replaced. The `Referer` query and target userinfo are
   redacted.
6. Evidence is stored on the finding (`evidence_base64`, `evidence_offset`,
   a C3 addition) only when the field is not readable in the record, never
   for cookies or `Authorization`, and never widened into other redacted
   data.
7. `method`, `target` and header names get `_base64` twins (C3 change),
   because the protocol carries them as opaque bytes (C2 rule 4) and the
   training pipeline needs the exact bytes.
8. Under size pressure unlabelled events go first, then labelled ones.
9. A corrupt or too-new database never stops the daemon.
10. Queue bound 4096 events and 64 MiB, counted until commit or drop;
    batches of 512 or 100 ms; retention every 60 s down to 90% of
    `max_bytes`, in deletes of at most 1000 events; one retry of a batch
    that hit the cap; WAL outside `max_bytes`, capped by
    `journal_size_limit`.
11. Export ranges use the internal commit time `stored_at`, taken inside
    the inserting transaction, read in short chunks; `--until` defaults to
    and is clamped to one minute ago. Overlapping re-exports are allowed;
    the newest label wins.
12. Export is a directory with a gzip JSON Lines file and a manifest with
    its SHA-256; gzip rather than zstd so that the pipeline needs only the
    Python standard library. **Spec 10.5 rule 1 says "to a file"**: this
    deviation was accepted by the product owner on 2026-12-09.
13. One new key, `events.redact_names`, because spec 6.7 lets operators
    extend the rule set and application-specific secret names cannot be
    listed in advance.
14. The normaliser version is an internal column per event, listed in the
    manifest as `normaliser_versions`, not an `Event` field (team 3's
    preference: it keeps the API smaller).

## Product owner decisions (2026-12-09)

These change what personal data is kept or leaves the instance (AGENTS.md,
"data handling"); the product owner decided them on 2026-12-09.

1. **Client addresses: truncated in exports.** The store keeps `client`
   and `peer` as received. `shriked events export` truncates them to the
   network (IPv4 /24, IPv6 /48, host bits zeroed) and does the same to every
   address in the values of `X-Forwarded-For`, `X-Real-IP`, `True-Client-IP`,
   `CF-Connecting-IP` and the `for=` parameters of `Forwarded`. The network
   keeps requests from one source together for training without naming a
   host. Extended by the product owner on 2026-12-09 (issue #79 item 4):
   the same applies to `X-Client-IP`, `X-Cluster-Client-IP`,
   `Fastly-Client-IP`, `X-Envoy-External-Address`,
   `X-Original-Forwarded-For` (ingress-nginx) and `Client-IP`.
2. **Unparsed bodies: kept.** XML, plain text and other bodies without names
   are stored as received (spec 6.7 as written); withholding them would lose
   XXE and similar evidence.
3. **Secrets in the path: accepted for now.** Paths are not redacted; this
   is revisited once lab recordings show what real paths carry.
4. **Evidence of redacted fields: kept in the store, never exported.** The
   API shows it to the operator; `shriked events export` drops
   `evidence_base64` and `evidence_offset` from every finding whose field
   was redacted or withheld. Evidence of fields readable in the stored record
   is not stored at all (above), so exports carry no evidence windows.
5. **Lab and honeypot: `events.redaction: none`.** C4's `events.redaction`
   gains the value `none`: no redaction and no withholding, every byte up to
   `capture_body_bytes` stored, evidence rules unchanged. Safeguard: the
   daemon logs an error-level message at every start and every reload while
   it is set, and the gauge `shrike_events_redaction_disabled` (C8) reads 1,
   so a dashboard or alert sees it. It is meant only for instances where no
   real user's data flows (attack lab, benign lab, honeypot).
6. **Extended sensitive-name list and the directory export** (decisions 2
   and 12 above): confirmed.

Known limitation, for the same decisions: name-based redaction does not see
inside nested encodings: JSON inside a JSON string, GraphQL inline
arguments (`{"query":"mutation{login(password:\"x\")}"}`), base64 values.
Such secrets are stored as received.
