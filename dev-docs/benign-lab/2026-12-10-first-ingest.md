# First W10 ingest of the benign lab captures, 2026-12-10

The training pipeline (`training/shrike_training`, stages `ingest`,
`extract`, `split`) ran once over the two benign lab captures of
2026-12-09, on the DGX Spark, CPU only. Issue #85, items 1 to 3. Counts
only; the data stays in object storage
(`recordings/benign/20261209T164419Z/` and
`recordings/benign/20261209T175600Z/`) and in the Spark's work directory.

## Setup

- Code: `origin/main` at 8a08df3 plus this pull request's fix (the export
  lies in `<run>/export/`, see [Problems found](#problems-found)).
- Manifest hash recorded by every stage:
  `88afc1fc5a52c67305dc03d70a59a2d4ab4a1e4130eebe96c49d4de58c4f16e5`.
- Inputs, as `ingest` recorded them:

  | run | events | data sha256 |
  | --- | ---: | --- |
  | 20261209T164419Z (45 min, 40 personas) | 192,436 | `f8733ff9…6deefde4` |
  | 20261209T175600Z (short second run) | 46,978 | `123ae366…bc5c5cab1` |

  `payloadsallthethings` at its manifest pin `08ea40e7` was read too, so
  `split` ran with attack classes as it will in training.
- Python 3.14.10 with `training/requirements.lock`, `shrike_core` built
  from `bindings/python` (normaliser version 2), Rust 1.100.1.

## Run times

| stage | wall time | peak memory |
| --- | ---: | ---: |
| `ingest` | 10.2 s | 29 MB |
| `extract` | 13.6 s | 45 MB |
| `split` (with its check) | 9.5 s | 63 MB |
| `run` (all three) | 33.2 s | 64 MB |
| `check-split` | 1.1 s | |

One core does all the work; the stages stream. Two runs from scratch gave
byte-identical files in every stage.

## Counts per source

| source | ingested | after dedup (`extract`) | dropped as duplicates | train | validation | test |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `benign-lab` | 212,740 | 95,615 | 55.1% | 83,715 | 11,900 | |
| `benign-lab-test` (Nextcloud) | 26,674 | 16,818 | 36.9% | | | 16,817 |
| `payloadsallthethings` | 14,116 | 6,901 | 51.1% | 5,683 | 1,218 | |

No event lacked a Host, none had two, and none had a host that no source
lists (`no_host` 0, `unlisted_hosts` empty in both runs).

`benign-lab` validation is 12.4% of its records: 10% of the groups by hash,
and the groups differ in size.

## Counts per host

After deduplication within the source (`extract`), then the split. Groups
are one persona in one run (`<run>/p<n>`), 349 in all.

| host | ingested | after dedup | dropped | train | validation | test | groups (train / val) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| wp | 56,762 | 20,383 | 64.1% | 17,849 | 2,534 | | 302 / 36 |
| wiki | 48,333 | 34,056 | 29.5% | 29,744 | 4,312 | | 296 / 36 |
| todo (Vikunja) | 33,385 | 12,696 | 62.0% | 11,277 | 1,419 | | 173 / 21 |
| www (static) | 28,137 | 2,932 | 89.6% | 2,536 | 396 | | 228 / 29 |
| git (Gitea) | 27,516 | 17,682 | 35.7% | 15,509 | 2,173 | | 259 / 32 |
| rest (PostgREST) | 11,046 | 4,746 | 57.0% | 4,064 | 682 | | 186 / 27 |
| graphql (Hasura) | 7,561 | 3,120 | 58.7% | 2,736 | 384 | | 173 / 17 |
| cloud (Nextcloud) | 26,674 | 16,818 | 36.9% | | | 16,817 | 211 test |

Per run, after deduplication: the first run gave 76,949 `benign-lab` and
13,193 Nextcloud records, the second 18,666 and 3,625. The second run
deduplicates against the first and still keeps 45% of its events (the
first kept 45% too), so a run adds about as many new records per event as
the one before: most of what is new is typed text and identifiers, not new
request shapes.

## Nextcloud test set after cross-split deduplication

16,817 of 16,818: one record was also in train and was dropped
(`dropped_overlap` 1). The pipeline fixtures dropped half of their
Nextcloud records, but that was their design (the same request sent to two
hosts); on the real captures Nextcloud's requests (WebDAV, OCS, its own
paths and headers) hardly overlap with the training applications. The held
out set is therefore a held-out application, as intended, but it shares
the typed text generator with training (manifest note on
`benign-lab-test`).

## Label conflicts and classes without validation

- `benign-lab` and `benign-lab-test`: no label conflicts (one class).
- `payloadsallthethings`: 12 values within the source carry two labels
  (`extract`, `label_conflicts` 12; the first label is kept). None across
  sources of a split (`split`, `label_conflicts` 0 in train, validation and
  test).
- `classes_without_validation`: `ssti`. PayloadsAllTheThings has one SSTI
  file, so one group; the class stays in train only until another SSTI
  source is ingested. Moved to validation to give a class one:
  `Command Injection/Intruder/command-execution-unix.txt` and
  `XXE Injection/Intruders/XXE_Fuzzing.txt`.
- No benign record was dropped as a duplicate of an attack record or the
  reverse (`dropped_duplicate` 0 everywhere).

## Variety measured

Distinct shapes are method, path with numbers and long tokens folded, and
the set of query parameter names. Distinct values count decoded field
values after deduplication (headers, cookies and paths not counted).

| host | shapes | user agents | field names | distinct values (largest kinds) | bodies |
| --- | ---: | ---: | ---: | --- | --- |
| wp | 66 | 28 | 89 | form 6,370; json 4,246; query 3,816 | form, JSON, multipart |
| wiki | 78 | 28 | 94 | multipart 5,528; query 3,479; form 901 | multipart, form |
| todo | 15 | 24 | 75 | json 18,670; query 1,255; filenames 964 | JSON, multipart |
| www | 23 | 17 | 6 | query 976 (3 parameter names) | none (GET, HEAD only) |
| git | 708 | 24 | 54 | json 5,317; form 2,219; query 1,594 | JSON, form, git protocol |
| rest | 17 | 20 | 49 | json 1,336; query 944 | JSON |
| graphql | 3 | 24 | 19 | json 773 (8 distinct queries) | JSON |
| cloud | 3,487 | 24 | 56 | query 2,420; form 2,406; raw bodies 1,960 | XML, form, files |

Across all hosts: 28 user agents, 14 `Accept-Language` values, 29 header
names in total. No request carries `Origin`, `Sec-Fetch-Dest`,
`Sec-Fetch-User` or any `Sec-CH-UA` header; `Referer` appears on 1,685 of
239,414 requests. Hasura gets 8 distinct GraphQL documents, PostgREST 11
method and path pairs. The fail-open probe (`lab-failopen-probe/1.0`, 824
requests) is recorded with the personas and is part of `benign-lab`.

Feedback on what the next capture should add is in the team 5 issue linked
from the pull request.

## Problems found

- **Export location.** `scripts/infra run benign` uploads the export to
  `recordings/benign/<run>/export/` (beside `summary.md`, metrics and
  persona stats), but `ingest` looked for `manifest.json` directly in
  `<run>/`, so it could not read a real capture. Fixed in the same pull
  request: `ingest` reads `<run>/export/`, the fixtures use that layout,
  and a test checks that an export outside it is refused.
- **The lock file pins CPython 3.14 wheels only.** The Spark's system
  Python is 3.12, so the venv used a home-directory CPython 3.14 (uv).
  Not a bug: CI pins 3.14 on purpose.
- Running all sources needs a clone of PayloadsAllTheThings in
  `RAW/sources/`; `ingest --source benign-lab --source benign-lab-test`
  runs without it.

## Expected volume

`expected_requests` in `training/data/manifest.yaml` now holds the measured
values: `benign-lab` 95,615 (was an estimate of 20,000) and
`benign-lab-test` 16,817 (was 8,000). Even with more runs of the same lab,
`benign-lab-test` stays far from the one million benign test requests of
spec 10.3; variety, not duration, is what the next capture needs.
