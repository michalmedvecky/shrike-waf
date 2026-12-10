# training

The training pipeline and its data (spec section 10). Owned by team 2 (ML).

## What is here now

| Path | Contents |
| --- | --- |
| `data/manifest.yaml` | Every training and evaluation data source, with licence review, split and model flags (X6). |
| `data/manifest.schema.json` | JSON Schema of the manifest. |
| `data/README.md` | What each manifest field means, the rules, how to add a source. |
| `scripts/check_manifest.py` | Checks the manifest's shape and rules. CI runs it. |
| `tests/` | Tests of the checker, with one broken manifest per rule, and `make_fixtures.py`, which regenerates them. |
| `shrike_training/` | The pipeline (W10): stages `ingest`, `extract` and `split` of spec 10.2. |
| `tests-pipeline/` | Tests of the pipeline, end to end on a synthetic dataset that `fixtures.py` builds in a temporary directory. |
| `requirements.lock` | The pipeline's Python dependencies, pinned by version and hash (spec 10.1). |

No data lives in this repository, and none ever will: the manifest only
says where data comes from and how it may be used, and the tests build
their synthetic data at run time.

Run the checks:

```sh
scripts/check manifest    # the manifest and its checker
scripts/check pipeline    # every stage end to end on fixtures, CPU only, seconds
```

Both need Python 3 and the packages of the lock file:
`python3 -m pip install --require-hashes --only-binary :all: -r training/requirements.lock`.
`pipeline` also builds the `shrike_core` module from `bindings/python`,
which needs the Rust toolchain.

## The pipeline

Each stage is a command with declared inputs and outputs (spec 10.2):

| Stage | Reads | Writes | Does |
| --- | --- | --- | --- |
| `ingest` | the manifest, `RAW/` | `WORK/ingest/<source>.jsonl.gz` | Reads every source the manifest lists that has an adapter, verifies it against its pin or hash, converts it to [common records](#record-formats). |
| `extract` | `WORK/ingest/` | `WORK/extract/<source>.jsonl.gz` | Normalises each record with the Rust normaliser (`shrike_core`), deduplicates within each source. |
| `split` | `WORK/extract/` | `WORK/split/{train,validation,test}.jsonl.gz` | Assigns train, validation and test by source name, never by row, and checks the result. |

Every stage also writes `WORK/<stage>/stage.json`: the manifest's hash, the
hashes of its inputs and of every file it wrote, and a report (counts per
source, what was dropped and why). For `ingest` the inputs are what was
read, by content: each export's data `sha256`, `event_count`, `instance`,
`since` and `until`, and each Git source's commit. Local sources have no
hash in the manifest, so this is what ties a model back to the exact
captures. A stage refuses to start when the stage before it is missing,
when one of its files no longer matches its hash, when a stage it was built
from ran again since (its recorded `stage.json` hash differs), or when the
manifest changed since `ingest`, so the chain is checked end to end and
flags never change under a run.

```sh
cd training
export PYTHONPATH=<dir holding the shrike_core module>   # see scripts/check build_shrike_core
python3 -m shrike_training run --raw RAW --work WORK      # ingest, extract, split
python3 -m shrike_training ingest --raw RAW --work WORK [--source NAME ...]
python3 -m shrike_training extract --work WORK
python3 -m shrike_training split --work WORK [--line public|private]
python3 -m shrike_training check-split --work WORK        # re-check a finished split, e.g. after copying WORK
```

`RAW` is a local copy of the data, laid out like object storage:

| Path | Contents | Read by |
| --- | --- | --- |
| `RAW/recordings/benign/<run>/export/` | One `shriked events export` (contract C7) per benign lab run: `manifest.json` and `events.jsonl.gz`, as `scripts/infra run benign` uploads them (the run's other files beside `export/` are not read). | `benign-lab`, `benign-lab-test` |
| `RAW/sources/<name>/` | A clone of a public Git source that contains its pinned commit. | `payloadsallthethings` |

### What each stage enforces

- **`ingest`** reads only sources the manifest lists, through the adapter
  registered for the source's name (`shrike_training/adapters.py`), and
  never a source in split `none`. Live traffic sources are refused: their
  import (spec 10.5) runs only on the Spark and is not built yet. Sources
  without an adapter are listed in the report as not read.
  - C7 exports: `format_version` must be one the pipeline knows, the data
    file must match the export manifest's `sha256`, and the number of
    events must equal `event_count`. Only benign lab captures are read: the
    lab records with redaction off, so every event must carry the flag
    `unredacted` (`redaction.unredacted_count` equals `event_count`); a
    redacted export, from any other instance, is refused. Each event goes
    to the source whose `hosts` list its host (`adapters.host_of`: the
    host of an absolute-form target, else the one `Host` header,
    lowercased, port and trailing dot removed). Events with no host or
    more than one `Host` header, and events of hosts no source lists, are
    counted and dropped; an event that does not parse fails ingest with
    its run and line.
  - Git sources: the pinned commit must exist in the clone; files are read
    from that commit's tree, never from the working tree, and filtered by
    the manifest's `paths`. Each file's class comes from its directory
    (a directory without a class fails ingest).
  - Downloads: no adapter yet. The first one checks the manifest's
    `sha256` and reports the hash to record while it is still `null`.
- **`extract`** calls `shrike_core.normalise` for requests and
  `shrike_core.decode` for single values, so training sees exactly the
  fields the daemon inspects. A value without a location is decoded as a
  query parameter value (`query`). Within a source, a record whose
  [deduplication key](#deduplication) was seen before is dropped.
  **Gap:** prefilter and windowing (spec 9.1 steps 2 and 4) do not exist in
  `shrike-core` yet, so `extract` stops at normalised fields. They are not
  written in Python, because a second implementation is the drift spec 10.1
  forbids; issue #88 asks team 1 for them with bindings.
- **`split`** (spec 10.4):
  - a source in split `test` goes to test, whole, and nothing else does;
  - a source in split `auto` goes to train or validation by the record's
    group, chosen by a hash of the group name (10% of the hash range goes
    to validation, `VALIDATION_PERCENT`, fixed until calibration shows it
    should change), so a group is never divided;
  - every class found in two or more groups gets at least one validation
    group: if the hash gave it none, its group with the lowest hash moves
    to validation (`moved_to_validation` in the report); a class with one
    group stays in train and is listed as `classes_without_validation`;
  - the public model line (default `--line public`) takes train and
    validation only from sources with `public_model: true` (spec 10.5.6);
  - a record whose deduplication key occurs in train is dropped from
    validation, and one whose key occurs in train or validation is dropped
    from test; a key repeated across sources of one split is kept once,
    and counted under `label_conflicts` when its labels differ.

  `split` checks all of the above on the written files before it writes
  `stage.json`. When the check fails, `stage.json` is not written, so no
  later stage accepts the split. `check-split` runs the same check again on
  a finished split.

### The benign lab captures

The lab captures (`labs/benign/`, issue #85) are read as follows:

- One capture holds every lab application. The manifest divides it by
  `Host`: `benign-lab` (split `auto`) takes the training applications,
  `benign-lab-test` (split `test`) takes Nextcloud (`cloud.lab.test`), so
  Nextcloud never reaches training.
- Client and peer addresses are loopback, one /24 per persona almost
  always (two personas sharing a /24 just form one bigger group), truncated
  by the export. They are never copied into a record, so no feature can be
  built from them. Personas are numbered per run in order of their
  address's first appearance.
- The group is `<run>/p<number>`: one persona's requests in one run stay
  on one side of the train and validation split, because they repeat each
  other.
- Deduplication happens in `extract`, before the split. The normaliser
  skips `Host`, so the same request sent to two applications is one
  record; when one of them is Nextcloud, the copy is dropped from test.

### Deduplication

Two records are duplicates when their normalised fields are equal after
case folding and after the parts that sessions and tools fill in at random
are replaced by placeholders: tokens of 12 or more letters, digits, `_` and
`-` that contain a digit become `<t>`, and every run of digits becomes `0`
(`shrike_training/dedup.py`). The key is never a model input. Tool-specific
random values (sqlmap's 4-letter table aliases, sleep values) are not
folded yet; they need the attack lab recordings.

### Record formats

All stage files are gzip-compressed JSON Lines, one record per line, keys
sorted and no timestamp in the gzip header, so the same input gives
byte-identical files. Bytes follow the convention of contracts C3 and C7:
a value is stored under `<key>` when it is valid UTF-8 and under
`<key>_base64` otherwise; exactly one is present.

**Common record** (written by `ingest`), either a full request or a single
field value:

```json
{"id": "benign-lab/20261209T164419Z/01JF...", "source": "benign-lab", "licence": "own",
 "label": "benign", "group": "20261209T164419Z/p17",
 "request": {"method": "POST", "target": "/api/items/3",
             "headers": [{"name": "Host", "value": "wp.lab.test"}, {"name": "Content-Type", "value": "application/json"}],
             "body": "{\"title\": \"note\"}", "body_state": "complete"}}
{"id": "payloadsallthethings/SQL Injection/Intruder/x.txt:4", "source": "payloadsallthethings", "licence": "MIT",
 "label": "sqli", "group": "payloadsallthethings/SQL Injection/Intruder/x.txt",
 "value": {"bytes": "' or 1=1-- ", "location": null}}
```

| Field | Meaning |
| --- | --- |
| `id` | Unique within the run: source, then where the record came from (run and event id, file and line). |
| `source` | The manifest source name. Every flag is looked up by it (spec 10.4). |
| `licence` | The source's `licence`, carried for the model card and audits (spec 10.2). |
| `label` | A class of spec 9.2: `benign`, `sqli`, `xss`, `cmdi`, `traversal`, `ssti`, `xxe`, `other_attack`. |
| `group` | Records that must land on the same side of the split: a run and persona of a capture, one file of a payload list. Never a model input. |
| `request` | `method`, `target`, `headers` (list of `name`/`value` in received order), `body` (absent when `body_state` is `none`), `body_state` (`none`, `complete`, `truncated`, as C5's `normalise` takes it). A redacted header value is the C7 placeholder for its length. |
| `value` | `bytes` and `location`: a C5 location kind name, or `null` when the source does not say where the value goes. |

**Extracted record** (written by `extract`, read and written by `split`):
`id`, `source`, `licence`, `label` and `group` as above, plus
`partial_parse` (the normaliser's flag), `dedup_key` (32 hex digits) and
`fields`, a list of `{"kind", "name", "decoded"}` in the normaliser's
order (`kind` is a C5 location kind name). The normaliser version is in
`WORK/extract/stage.json`.

## What comes next

- **W10, rest of the data pipeline:** the `augment` stage of spec 10.2
  (next pull request); adapters for the remaining manifest sources
  (SecLists, FuzzDB, CRS regression tests, the research datasets, the
  text corpora, hard negatives); prefilter and windowing in `extract` once
  issue #88 lands; the isolated attack lab that records attack traffic
  through `shriked` (#22); and the benign test set of at least one million
  requests, or a written statement of what is missing to reach it.
- **W11, model training:** stages `train`, `calibrate`, `export`,
  `evaluate` and `bundle`, and `make model`. The model card takes its
  attributions from the manifest, and the bundle records the manifest's
  hash (spec 9.3).
- **X12, private model line:** the same pipeline with `live-capture`
  included in training, on the DGX Spark only. Both models are evaluated on
  `live-capture-eval`.
