# C7: event record and export format

Status: **draft** for P3 (work packages W7a #23, W7b #25). Owner: team 1.
Consumers: team 2 (training pipeline reads exports), team 3 (event
endpoints, labelling), team 4 (docs, UI later). It needs approval from
those leads before it counts as a contract.

Spec 6.7 is the source. This page fixes what an event holds, when one is
written, how it is redacted, how the store is bounded, and the file that
`shriked events export` writes for the training pipeline (spec 10.5). The
JSON shape of an event is the C3 `Event` schema
([`admin-api/openapi.yaml`](admin-api/openapi.yaml)); this page does not
repeat it field by field but says where each value comes from. Core types
(decision, finding, field reference) are C1 ([core.md](core.md)); fields and
their names are C5 ([normaliser.md](normaliser.md)); configuration keys and
fixed limits are C4 ([daemon-config.md](daemon-config.md)).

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

## The record

One event is one C3 `Event` object. Where each value comes from:

| Field | Source |
| --- | --- |
| `id` | The transaction ULID (spec 3.1). Unique; the store's key. |
| `time` | When the daemon received `REQ_HEADERS`, RFC 3339 UTC with milliseconds. Retention and export ranges use it. |
| `site` | The resolved Site (C1 "Site", C3 README point 15). |
| `client`, `peer` | `Client::address`, `Client::peer` (C1 point 15); `null` for address family 0. Not redacted (see open questions). |
| `method` / `method_base64` | The method as received. Text when valid UTF-8, else base64 (conventions "Binary data"); exactly one is present. |
| `target` / `target_base64` | The request target as received, with query values redacted (below). Text when valid UTF-8, else base64; exactly one is present. |
| `headers` | Every request header in received order and original case, redacted (below). Name as `name` or `name_base64`, value as `value` or `value_base64`. |
| `body` | `state` and `size_bytes` from the transaction; `prefix_base64` is the redacted body cut to `events.capture_body_bytes`. |
| `decisions` | One `EngineDecision` per engine entry and phase that ran, in run order (C3 README point 12), with findings. A finding may carry evidence (below). |
| `action`, `status`, `enforced_by`, `failure_reason` | The pipeline's `Outcome` (C1 point 19). |
| `duration_ms` | Receipt of the headers to the verdict, the same span as `shrike_transaction_duration_seconds` (C8). |
| `revision` | The revision whose Sites ran the transaction (spec 11.2 case 4). |
| `flags` | `partial_parse` (normaliser), `would_block` (a `detect`-mode `block`), `sampled` (clean sampling), `body_withheld` (below). Readers ignore unknown flags. |
| `label` | `none` when written; set later through `POST /v1/events/{id}/label`. |

The store keeps two things beside the `Event` that the API does not return
and the export does not contain:

- **The decoded path**: the bytes of the normalised `path` field (C5). The
  label endpoint derives `match.path` from it (C3 README point 11). The path
  is never redacted.
- **Label bookkeeping**: for each exception a label created, its name and
  its `ETag` at creation, so that a later label replaces only unmodified
  exceptions (C3 `labelEvent`). Deleted with the event.

## Redaction

Redaction runs once, in `ReportSink::record`, before the event is queued
(spec 6.7). Nothing unredacted is queued, stored, returned by the API or
exported. It is never undone.

### Names that are redacted

A **sensitive name** contains one of these strings, compared without regard
to ASCII case:

```text
authorization  cookie  x-api-key  pass  pwd  secret  token  card  cvv  ssn
```

plus the operator's own strings from `events.redact_names` (C4). This is the
union of the spec's header list and parameter list, applied to both, so
`Proxy-Authorization`, `Set-Cookie` and `X-Auth-Token` are covered by one
rule. Matching is on the decoded name (C5), so `pass%77ord` is a sensitive
name.

### What is replaced

| Where | Rule |
| --- | --- |
| Header | A header with a sensitive name keeps its name; its value becomes `value: null` and `redacted_bytes` (the original length). The whole `Cookie` header is redacted this way, cookie names included. |
| Query value | The raw value of a pair with a sensitive name, in `target`, is replaced by the placeholder. The name stays. |
| Form value | The same, in the body. |
| JSON | The value of a key with a sensitive name (the key itself, not the path to it, is matched) is replaced by the placeholder as a JSON string. A string keeps its quotes and loses its content; a number, literal, object or array becomes `"<placeholder>"` whole. |
| Multipart | The content of a part with a sensitive `name` is replaced by the placeholder; its part headers stay. |
| Path, names, separators | Never replaced. |

The **placeholder** is `__redacted_<n>__`, where `<n>` is the decimal number
of raw bytes it replaced (for example `__redacted_12__`). It uses only
unreserved characters, so it reads the same in a query, a form, a cookie, a
header and a JSON string, and every decoding round of C5 leaves it as it is.
The training pipeline recognises a field whose decoded value matches
`^__redacted_[0-9]+__$` and treats it as redacted.

Redaction comes first, then the body is cut to `capture_body_bytes`; a cut
may split a placeholder.

### What cannot be checked is withheld

Redaction works on the fields the normaliser produced (C5), the same fields
the engines saw, so it cannot read a request differently from them (spec
12.1). Data that did not become a named field cannot be checked by name, so:

- **Query overflow.** When the field limit cut the query (C5 "Limits"), the
  rest of the query from the first pair that did not fit is replaced by one
  placeholder.
- **Body that should have been split but was not.** When the body's media
  type is form, JSON or multipart but the body (or part of it) ended up in a
  `body_raw` field (parse error, ambiguity, a limit, a content coding,
  truncation that breaks the syntax), the body prefix is withheld:
  `prefix_base64` is empty, `state` and `size_bytes` stay, and the event
  gets the flag `body_withheld`.
- **Any other media type** (XML, plain text, binary, no `Content-Type`) is
  one `body_raw` field by design (C5). It has no names, so it is stored as
  spec 6.7 says, unredacted (see open questions).

### Evidence

Spec 6.7: a field that triggered a finding keeps the 256 bytes around the
triggering range. A finding carries `evidence_base64` and `evidence_offset`
(C3 `Finding`) when its field's decoded value is not readable in full in
the stored record: the field was redacted, sits in a withheld body or a
query overflow, or lies beyond the body prefix. Findings of class `budget`
never carry evidence (the field was not inspected).

The evidence is a window of the field's **decoded** value (the bytes the
engine scored, which is what `range` points into):

- if the range is 256 bytes or longer, the window is its first 256 bytes;
- otherwise the range is widened by the same number of bytes on each side
  to 256 bytes, shifted to stay inside the value, and cut to the value when
  the value is shorter.

`evidence_offset` is the window's start in the decoded value, so
`range.start - evidence_offset` locates the range inside the evidence.

## The store

| Property | Rule |
| --- | --- |
| Location | SQLite database `state_dir/events/events.db` (with its WAL), owned by `shrike`, mode 0600, directory 0700. |
| Writer | One dedicated thread; inserts in batches of at most 512 events or 100 ms, whichever comes first. |
| Queue | Bounded: 4096 events and 64 MiB of queued records, whichever is reached first (C4 fixed limits). `ReportSink::record` uses `try_send`; when full, the event is dropped and counted (`shrike_events_dropped_total{reason="queue_full"}`, C8). The request path never waits. |
| Size bound | `events.max_bytes` (C4): the bytes of the database in use (pages in use times page size, so space freed by deletes counts as free). `PRAGMA max_page_count` caps the file at the same size, so the file never grows past it. |
| Age bound | `events.max_age_days` (C4) for events with label `none`; twice that for labelled events (`legit`, `attack`), from `time`. |
| Retention | Every 60 s, and whenever an insert fails because the cap is reached: delete events past their age, then, while in use is above 90% of `max_bytes`, the oldest unlabelled events, then the oldest labelled ones. The 10% margin keeps retention from running on every batch. |
| Schema version | `PRAGMA user_version`. A newer daemon migrates forward at start. A database with a version newer than the daemon knows (a downgrade) is left untouched and the store stays off: events are dropped and counted, verdicts continue. |
| Corrupt database | At start, a database that fails `PRAGMA quick_check` is renamed to `events.db.corrupt-<time>` and a new one is created; the daemon logs an error. Events are diagnostic data, so they never stop the daemon (principle 4). |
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
opens the database read-only in one read transaction, so it sees one
consistent snapshot, works while the daemon runs or is stopped, and never
blocks the writer. Nothing is uploaded anywhere (spec 10.5 rule 1); the
operator moves the directory.

- `--since` (inclusive) and `--until` (exclusive) take the same formats as
  the API filters (RFC 3339, or a duration back from now such as `24h`).
  `--since` defaults to the oldest event. `--until` defaults to one minute
  before now, so that events still in the queue or the current batch are
  not skipped: the next export with `--since` equal to this `until` picks
  them up. Ranges that meet this way never overlap and never leave a gap.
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
line, compact, UTF-8, each line ending in `\n`, ordered by `time` then
`id`, oldest first. The label is the one at export time. Each event is
exactly what `GET /v1/events/{id}` returns, so the C3 schema validates it.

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
  "data": {
    "file": "events.jsonl.gz",
    "size_bytes": 52841177,
    "sha256": "<64 lowercase hex of the compressed file>"
  },
  "redaction": {
    "names": ["authorization", "cookie", "x-api-key", "pass", "pwd",
              "secret", "token", "card", "cvv", "ssn"],
    "placeholder": "__redacted_<n>__",
    "evidence_bytes": 256
  }
}
```

- `since` and `until` are the resolved range, not the times of the first and
  last event; `since` is `null` when it defaulted to the oldest event.
- `redaction.names` are the names in force when the export ran, including
  `events.redact_names`. Events written under an earlier configuration were
  redacted with the names in force then (the configuration is read at start
  only, C4).
- The training `ingest` stage checks `sha256` and `event_count` before it
  reads anything (spec 10.2) and refuses a `format_version` it does not
  know.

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
2. One list of sensitive names for headers and parameters (the union of the
   spec's two lists), matched as case-insensitive substrings of the decoded
   name; for JSON the key itself is matched, and its whole value is
   replaced.
3. Placeholder `__redacted_<n>__`, `<n>` the raw byte count (closes the C3
   README open point "Redaction placeholder").
4. Data that redaction cannot attribute to a named field is withheld (query
   overflow, unsplit form/JSON/multipart bodies), flag `body_withheld`.
5. Evidence is stored on the finding (`evidence_base64`, `evidence_offset`,
   a C3 addition) only when the field is not readable in the record; the
   window is defined on the decoded value.
6. `method`, `target` and header names get `_base64` twins (C3 change),
   because the protocol carries them as opaque bytes (C2 rule 4) and the
   training pipeline needs the exact bytes.
7. Under size pressure unlabelled events go first, then labelled ones.
8. A corrupt or too-new database never stops the daemon.
9. Queue bound 4096 events and 64 MiB; batches of 512 or 100 ms; retention
   every 60 s down to 90% of `max_bytes` (C4 fixed limits).
10. Export is a directory with a gzip JSON Lines file and a manifest with
    its SHA-256, not a single file; gzip rather than zstd so that the
    pipeline needs only the Python standard library.
11. `--until` defaults to one minute ago so that consecutive exports neither
    overlap nor miss events.
12. One new key, `events.redact_names`, because spec 6.7 lets operators
    extend the rule set and application-specific secret names (`pin`,
    `iban`) cannot be listed in advance.

## Open questions for the product owner

These change what personal data is kept or leaves the instance, so they are
not decided here (AGENTS.md, "data handling").

1. **Client addresses.** Events keep `client` and `peer`, and headers such
   as `X-Forwarded-For` keep addresses. Should the export drop or truncate
   addresses (the training pipeline does not need them), or keep them as
   stored?
2. **Unparsed bodies.** XML, plain text and other bodies have no names to
   redact, so the prefix is stored as is (spec 6.7 as written). Keep, or
   withhold them like unsplit form bodies? Withholding loses XXE and similar
   evidence for training.
3. **Secrets in the path.** Paths are never redacted (`/reset/<token>`,
   `/api/keys/<key>`). Accept, or add a path rule?
4. **Evidence of redacted fields in exports.** A redacted field that
   triggered a finding keeps up to 256 bytes (spec 6.7). Exports carry the
   events as stored, so that evidence reaches the Spark. Keep, or strip
   evidence of redacted fields from exports?
5. **Lab and honeypot instances.** Redaction also removes attack payloads
   sent in fields named `password` or `token` (login-form injection is
   common). For the attack lab and the honeypot, where no real user's data
   flows, should the daemon offer `events.redaction: none`, and with what
   safeguard against it being set on a live site?
