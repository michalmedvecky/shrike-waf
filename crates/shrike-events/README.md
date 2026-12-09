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
  `_` ignored) against the C7 list plus `events.redact_names`. Cookie and
  Authorization values are never stored and their findings carry no
  evidence. A structured body that could not be split (content-coded, a
  flagged charset, a parse that stopped early) is withheld.
- `queue.rs`: `Recorder`, the queue (4096 events or 64 MiB), the writer
  thread, `Counters` (C8: `shrike_events_written_total`,
  `shrike_events_dropped_total{reason}`). Redaction happens on the request
  path, so the queue only ever holds redacted bytes.
- `store.rs`: schema, `Writer` (insert, retention, size cap through
  `max_page_count`) and `EventStore` (the read side).
- `export.rs`: the export directory (`manifest.json`, `events.jsonl.gz`).
- `record.rs`: the C3 `Event` and its JSON (text or `_base64` twins).

The database is `<state_dir>/events/events.db` (directory 0700, file 0600),
WAL mode. A corrupt file is moved aside to `events.db.corrupt-<time>` and a
new store is created; a schema newer than this build is left untouched and
the store stays off (events dropped and counted, verdicts continue).

## Store interface for W7b

`shriked::events::Events::store()` returns an `Arc<EventStore>` (or `None`
when the store is off). `EventStore` opens its own read connection; calls
are synchronous, so call them from `spawn_blocking`.

| C3 operation | Call |
| --- | --- |
| `GET /v1/events` | `list(&Filter, cursor, limit) -> EventPage` (newest first, `next_cursor`; `StoreError::BadCursor` for a cursor from other filters) |
| `GET /v1/events/{id}` | `get(id) -> Option<StoredEvent>` (event, `etag`, `label_exceptions`, `decoded_path`, `normaliser_version`) |
| `GET /v1/events/summary` | `summary(GroupBy, &Filter, limit) -> Summary` |
| `POST /v1/events/{id}/label` | `set_label(id, Label, if_match, &[LabelException]) -> etag` (`LabelError::NotFound`, `PreconditionFailed`) |
| label bookkeeping | `label_exceptions(id)` |

`Filter` holds the C3 filters (`since_ms`, `until_ms`, `site`, `action`,
`engine`, `reason`, `label`, `min_score`, `client` as a `ClientFilter`
prefix, `path` as decoded bytes); `time::parse_filter` reads C3 times.
`Event::to_json()` and `to_list_item_json()` give the C3 `Event` and
`EventListItem` bodies.

## Tests

- `src/redact/tests.rs`: every C7 rule and the review's leak cases
  (content-coded bodies, multipart file content, the Referer query,
  userinfo, Cookie and Authorization evidence), and a randomised test that
  no secret of 3000 generated requests reaches any stored byte.
- `src/store/tests.rs`: filters, cursor, summary, labels and ETags,
  retention by age and size, permissions, corrupt and too-new databases.
- `tests/recorder.rs`: written versus dropped under a burst (every event
  is written or counted), sampling, store off, write errors.
- `tests/export.rs`: the manifest, chained exports, failures.

## Benchmark

`cargo bench -p shrike-events --bench redaction` times `Redactor::event`
with the request's view already built (the engines build it first).

Apple M2, release build:

| case | median | p99 | prefix bytes |
| --- | --- | --- | --- |
| form_login | 2.9 µs | 3.1 µs | 77 |
| json_4k | 12.6 µs | 14.2 µs | 2192 |
| form_16m_capture_1m | 60.1 µs | 66.6 µs | 1048576 |
| text_16m_capture_1m | 18.1 µs | 20.0 µs | 1048576 |
| json_16m_capture_1m | 28.5 µs | 32.0 µs | 1048576 |

The worst case, a 16 MiB body with the largest capture (1 MiB), stays well
under a tenth of a millisecond.
