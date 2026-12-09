# shrike-events

The event store of `shriked` (work package W7a, contract
[C7](../../dev-docs/contracts/events.md)): redaction, a bounded queue that
never blocks the request path, a batch writer to SQLite, retention, and
`shriked events export`. The HTTP event endpoints (W7b) build on the
read interface below.

## Design

```
request path (after the verdict)           writer thread
--------------------------------           -------------
Recorder::record(tx, report)
  flagged? or clean sample?  --no-->  done
  Redactor::event: redacted Event
  try_send on a bounded channel  ---->  batches of 512 or 100 ms
  (full: drop, count queue_full)        one SQLite transaction per batch
                                        store full: retention, retry once
                                        retention every 60 s
```

- `redact.rs`: C7 redaction. The target, headers and body prefix are cut
  from the raw request bytes with the normaliser's raw spans (C5), so a
  value is replaced exactly where the request carried it, whatever its
  encoding. Sensitive names match by folded substring (ASCII case, `-` and
  `_` ignored, no allocation) against the C7 list plus
  `events.redact_names`; a name over 1024 bytes is unchecked, so matching
  costs a constant per field. Headers whose value is a URL (`/...?...` or
  `scheme://...`) are redacted like the target. Cookie and Authorization
  values are never stored, and no evidence is stored where a window could
  show a replaced byte again (those headers, a URL header or path with
  replaced parts, overflow lines the record hides, any field of a withheld
  body). A structured body that could not be split (content-coded, a
  flagged charset, a parse that stopped early, a form body with raw `"{}<`,
  space, CR or LF, a name too long to check) is withheld.
  `Redactor::off` is `events.redaction: none` (lab and honeypot only):
  nothing is replaced or withheld, the evidence rules stay, and every
  event gets the flag `unredacted` (`UNREDACTED`).
- `queue.rs`: `Recorder`, the queue (4096 events in the channel plus the
  writer's batch, 64 MiB), the writer thread, `Counters` (C8:
  `shrike_events_written_total`, `shrike_events_dropped_total{reason}`).
  Redaction happens on the request path, so the queue only ever holds
  redacted bytes. Every event is counted exactly once, also when the writer
  panics (drop mode) or does not finish within 5 s of `shutdown` (which
  the daemon calls from a blocking thread; dropping a `Recorder` never
  waits).
- `store.rs`: schema, `Writer` (insert, retention, size cap through
  `max_page_count`) and `EventStore` (the read side).
- `export.rs`: the export directory (`manifest.json`, `events.jsonl.gz`).
  `for_export` truncates `client`, `peer` and the forwarding headers'
  addresses (IPv4 /24, IPv6 /48) and drops every finding's evidence (C7
  product owner decisions 1 and 4).
  Truncation details (issue #79): 6to4 addresses are cut after the
  embedded IPv4 /24; `Forwarded` is parsed strictly (a quote opens only a
  value; anything unparsable replaces the whole value), accepts spaces
  around `=`, and re-quotes a cut quoted value; an obfuscated name with
  four or more digit runs, or that parses as IPv6 with `-`, `_`, `.` read
  as `:`, is replaced. The manifest's `redaction.unredacted_count` counts events with
  the flag `unredacted`.
- `record.rs`: the C3 `Event` and its JSON (text or `_base64` twins).

The database is `<state_dir>/events/events.db` (directory 0700, file 0600),
WAL mode. An existing file is opened read-only first: a schema newer than
this build is left untouched and the store stays off (events dropped and
counted, verdicts continue); `PRAGMA quick_check` runs for at most 500 ms.
A corrupt file is moved aside to `events.db.corrupt-<time>` (at most one is
kept, counted against `max_bytes`) and a new store is created.

## Store interface for W7b

`shriked::events::Events::store()` returns an `Arc<EventStore>` (or `None`
when the store is off). `EventStore` opens its own read connection; calls
are synchronous, so call them from `spawn_blocking`.

| C3 operation | Call |
| --- | --- |
| `GET /v1/events` | `list_page(&Filter, sent, cursor, limit, budget) -> EventPage` (newest first, `next_cursor`; `StoreError::BadCursor` for a cursor from other filters; `list` is the same with no `sent` and `PAGE_BUDGET`) |
| `GET /v1/events/{id}` | `get(id) -> Option<StoredEvent>` (event, `etag`, `label_exceptions`, `decoded_path`, `normaliser_version`) |
| `GET /v1/events/summary` | `summary(GroupBy, &Filter, limit) -> Summary` |
| `POST /v1/events/{id}/label` | `labelling()` (a lock held for the whole label call), `set_label(id, Label, if_match, &[LabelException]) -> etag` (`LabelError::NotFound`, `PreconditionFailed`) |
| label bookkeeping | `label_exceptions(id)` |

`Filter` holds the C3 filters (`since_ms`, `until_ms`, `site`, `action`,
`engine`, `reason`, `label`, `min_score`, `client` as a `ClientFilter`
prefix, `path` as decoded bytes); `time::parse_filter` reads C3 times.

Paging: a cursor carries the position, the resolved `since` and `until`
of the first page, and a digest of the filters as the client sent them
(`sent`) and of the other filters. On later pages the store takes the
times from the cursor, so `since=1h` keeps the window of its first page.
A page ends at `limit` or once its items add up to `budget` bytes
(`PAGE_BUDGET`, 8 MiB, for the API), whichever comes first; rows are
pulled one at a time and reading stops there, so a page never holds more
than the budget plus two items. List rows are read without headers and
body (`json_remove` in SQL). List and summary run on a second, read-only
connection, so a long read never holds up `get` or `set_label` (WAL lets
it read beside the writer). The summary is one `GROUP BY` in one read
transaction, with keys cut to `SUMMARY_KEY_BYTES` (512) and at most
`limit` (1000) groups returned: SQLite groups in its bounded cache and
temporary files (`temp_store = FILE`), not in the daemon's memory.
`restore_label` puts a label back with its version, for a label call
whose exception change failed.
`Event::to_json()` and `to_list_item_json()` give the C3 `Event` and
`EventListItem` bodies.

## Tests

- `src/redact/tests.rs`: every C7 rule and the review's leak cases
  (content-coded bodies, multipart file content, the Referer query,
  userinfo in the target, decoded path and evidence, Cookie and
  Authorization evidence, Referer evidence, JSON sent as a form, hidden
  overflow lines), and a randomised test: 4000 generated requests put a
  secret beside attack data that engines flag, and no stored byte (target,
  headers, prefix, decoded path, finding names, evidence) holds it.
- `src/store/tests.rs`: filters, cursor, summary, labels and ETags,
  retention by age and size, permissions, corrupt (one kept) and too-new
  (untouched) databases, open errors that are not corruption.
- `src/queue.rs` (unit tests): a writer panic and a stalled shutdown, both
  with exact accounting.
- `tests/recorder.rs`: written versus dropped under a burst (every event
  is written or counted), sampling, store off, write errors.
- `tests/full_disk.rs`: a real full filesystem under load (spec 11.2
  case 8); `scripts/check events-full-disk` mounts a small tmpfs (Linux),
  and CI runs it.
- `tests/export.rs`: the manifest, chained exports, failures.

## Benchmark

`cargo bench -p shrike-events --bench redaction` times `Redactor::event`
with the request's view already built (the engines build it first).

Apple M2, release build, 2026-12-09, on a loaded machine: the normaliser
benchmark's `get_typical` ran at 1.83 µs in the same session against
1.06 µs idle, so expect these to be about 1.7 times the idle figures.

| case | median | p99 | prefix bytes |
| --- | --- | --- | --- |
| form_login | 3.9 µs | 4.0 µs | 77 |
| json_4k | 17.5 µs | 18.0 µs | 2192 |
| form_16m_capture_1m | 271 µs | 283 µs | 1048576 |
| text_16m_capture_1m | 26.3 µs | 27.1 µs | 1048576 |
| json_16m_capture_1m | 43.0 µs | 44.2 µs | 1048576 |
| long_name_form_16m (one 16 MiB name) | 3.2 µs | 3.3 µs | 0 (withheld) |
| long_name_json_16m | 3.1 µs | 3.2 µs | 0 (withheld) |
| long_name_multipart_16m | 3.3 µs | 3.3 µs | 0 (withheld) |

The form case is dominated by the check for raw non-form bytes over the
part of the body the prefix shows (C7 "withheld"), so it grows with
`capture_body_bytes`, not with the body: at the default 8 KiB it is a few
microseconds; at the largest capture, 1 MiB, it stays near a third of a
millisecond under load.
