# training

The training pipeline and its data (spec section 10). Owned by team 2 (ML).

## What is here now

| Path | Contents |
| --- | --- |
| `data/manifest.yaml` | Every training and evaluation data source, with licence review, split and model flags (X6). |
| `data/manifest.schema.json` | JSON Schema of the manifest. |
| `data/README.md` | What each manifest field means, the rules, how to add a source. |
| `scripts/check_manifest.py` | Checks the manifest's shape and rules. CI runs it. |
| `scripts/diagnose.py` | Read-only diagnostics of finished runs for model reports: like-for-like comparison of models on one test split, threshold ties, false positives per field. Not a stage; its output must not choose anything. `tests-pipeline/test_model.py` checks it against evaluate and calibrate. |
| `tests/` | Tests of the checker, with one broken manifest per rule, and `make_fixtures.py`, which regenerates them. |
| `shrike_training/` | The pipeline: stages `ingest`, `extract`, `split` and `augment` (W10), `train`, `export`, `calibrate`, `evaluate` and `bundle` (W11) of spec 10.2. |
| `tests-pipeline/` | Tests of the pipeline, end to end on a synthetic dataset that `fixtures.py` builds in a temporary directory. |
| `requirements.lock` | The pipeline's Python dependencies, pinned by version and hash (spec 10.1): PyTorch's CPU build on Linux, ONNX, ONNX Runtime 1.31.0 (the engine's), NumPy, PyYAML. |
| `requirements-gpu.lock` | The same with PyTorch's CUDA build, for training on the DGX Spark (Linux aarch64). |

No data lives in this repository, and none ever will: the manifest only
says where data comes from and how it may be used, and the tests build
their synthetic data at run time.

Run the checks:

```sh
scripts/check manifest    # the manifest and its checker
scripts/check pipeline    # every stage end to end on fixtures, the tiny model included; CPU only, under a minute
```

Both need Python 3 and the packages of the lock file:
`python3 -m pip install --require-hashes --only-binary :all: -r training/requirements.lock`.
`pipeline` also builds the `shrike_core` module from `bindings/python` and
the `ml-replay` binary (`crates/ml-replay`), which needs the Rust
toolchain, and fetches ONNX Runtime (`scripts/fetch-onnxruntime`).

## The pipeline

Each stage is a command with declared inputs and outputs (spec 10.2):

| Stage | Reads | Writes | Does |
| --- | --- | --- | --- |
| `ingest` | the manifest, `RAW/` | `WORK/ingest/<source>.jsonl.gz` | Reads every source the manifest lists that has an adapter, verifies it against its pin or hash, converts it to [common records](#record-formats). |
| `extract` | `WORK/ingest/` | `WORK/extract/<source>.jsonl.gz` and `.tokens.gz` | Normalises each record with the Rust normaliser, runs every field through the Rust prefilter and windowing (`shrike_core`), deduplicates within each source. |
| `split` | `WORK/extract/` | `WORK/split/{train,validation,test}.jsonl.gz` and `.tokens.gz` | Assigns train, validation and test by source name, never by row, and checks the result. |
| `augment` | `WORK/split/`, `WORK/ingest/` | `WORK/augment/{train,test-evasion}.jsonl.gz` and `.tokens.gz` | Places training attack payloads into every location kind and applies the training obfuscations to them; builds the test evasion subset with held-out obfuscations; checks that nothing leaks. |
| `train` | `WORK/augment/train`, `WORK/split/validation` | `WORK/train/` (`model.pt`, `weights.npz`, `log.jsonl`) | Trains the spec 9.2 model with fixed seeds; logs each epoch to `log.jsonl`. |
| `export` | `WORK/train/`, `WORK/split/validation` | `WORK/export/` (`model.onnx`, `model-float.onnx`, `vectors.jsonl`) | Writes the ONNX graph, quantises the weights to int8, checks the quantisation cost, generates and checks the golden vectors. |
| `calibrate` | `WORK/export/`, `WORK/split/validation`, `WORK/ingest/` | `WORK/calibrate/` (`thresholds` in the report, `candidate.swm`, `scores.jsonl`) | Replays the benign validation requests through the ML engine and fits the six thresholds of spec 9.4. |
| `evaluate` | `WORK/calibrate/`, `WORK/split/test`, `WORK/augment/test-evasion`, `WORK/ingest/` | `WORK/evaluate/` (`report.json`, `report.md`) | Replays the test set through the ML engine at `medium` and reports the gates of spec 11.3; cmdi must pass its gate with and without commix (decision 0017). |
| `bundle` | every stage above | `WORK/bundle/<name>-<version>.swm` | Builds the `.swm` bundle and its model card exactly as contract C6 says, and checks it as the engine does. |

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
python3 -m shrike_training run --raw RAW --work WORK      # ingest, extract, split, augment
python3 -m shrike_training ingest --raw RAW --work WORK [--source NAME ...]
python3 -m shrike_training extract --work WORK
python3 -m shrike_training split --work WORK [--line public|private]
python3 -m shrike_training check-split --work WORK        # re-check a finished split, e.g. after copying WORK
python3 -m shrike_training augment --work WORK
python3 -m shrike_training check-augment --work WORK
python3 -m shrike_training train --work WORK [--epochs N] [--device auto|cpu|cuda]
python3 -m shrike_training export --work WORK
python3 -m shrike_training verify-vectors --work WORK   # on the other architecture (C6)
python3 -m shrike_training calibrate --work WORK         # needs ml-replay (SHRIKE_ML_REPLAY)
python3 -m shrike_training evaluate --work WORK
python3 -m shrike_training bundle --work WORK [--name general] [--version 0.1.0]
```

`make model RAW=... WORK=... PYTHON=...` (the `Makefile` at the root; RAW and
WORK are required and must be outside the repository) builds
the tools and runs every stage in order: `run`, then train, export,
calibrate, evaluate and bundle. Note the order: `calibrate` comes after
`export`, because it replays the exported, quantised model through the
engine. Every stage must run from one commit of a clean checkout:
`bundle` refuses a chain whose stages ran from different commits or from
a tree with changes, so rerun the whole chain after changing the code
(each stage records its commit in `stage.json`). Run
`make verify-vectors WORK=...` on a machine of the other architecture
before `bundle` (see [The model stages](#the-model-stages)).

On the DGX Spark the pipeline runs in a virtual environment of the CPython
3.14 that `uv` installs (`uv python install 3.14`, then `uv venv` and the
same `pip install` of the lock file), with `shrike_core` built there from
`bindings/python` (`scripts/check build_shrike_core` shows the steps).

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
  [deduplication key](#deduplication) was seen before is dropped. Every
  field of a kept record then goes through `shrike_core.tokens(kind,
  decoded, prefilter_version)`: the prefilter and the windowing of spec 9.1 steps 2 and 4 and
  the token layout of contract C6, the engine's own code. A cleared field
  gets no windows, any other field one to eight token sequences, stored in
  the [token table](#token-tables). Neither step exists in Python, because
  a second implementation is the drift spec 10.1 forbids. The report
  records, per source, the fields, the fields the prefilter cleared, the
  windows, the table rows, the largest number of windows in one record and
  the records above the default request budget of 32 windows (spec 9.1
  `max_windows`, which the engine applies, not the pipeline), and under
  `shrike_core` the module's `NORMALISER_VERSION`, the run's prefilter
  version, window parameters, token layout and the SHA-256 of the module file
  (`module_sha256`, so a rebuilt module that changed behaviour without
  raising a version is caught too).
  **Prefilter version** (contract C6, issue #114): `--prefilter-version`
  (`make model PREFILTER_VERSION=...`), default the newest the module
  supports (2: plain paths are cleared; 1: every path is scored). `split`,
  `augment` and `export` take the version from the stage report before
  them, never from the module's default, and the bundle records it, so
  runs of both versions can be built from the same data and compared.
- **`split`** (spec 10.4):
  - a source in split `test` goes to test, whole, and nothing else does;
  - a source in split `auto` goes to train or validation by the record's
    group, chosen by a hash of the group name (10% of the hash range goes
    to validation, `VALIDATION_PERCENT`, fixed until calibration shows it
    should change), so a group is never divided;
  - an attack-lab attack record is grouped for the split not by its own group
    (`<run>/<target>`, which gave one recording four training groups and
    put whole tools and classes on one side, issue #117) but by
    `<source>/<tool>/<class>/b<bucket>`, the bucket being the SHA-256 of its
    deduplication key modulo `GROUP_BUCKETS` (20). Equal requests share a
    bucket, so a tool that repeats its probes every round keeps validation
    records the overlap rule would otherwise drop. The target hold-out is
    by source and unchanged. Validation within a training tool is
    optimistic: its requests resemble each other beyond what deduplication
    folds (the same payload on another parameter, short random values get
    other keys). `calibrate` fits thresholds on benign validation only, so
    attack near duplicates do not move them, but validation loss on
    attacks is optimistic and must not drive early stopping or model
    selection (`train`) until near duplicates are grouped; unseen tools
    and applications are measured on test. Benign attack-lab records (the
    baseline, `attack-lab-benign`) keep their `<run>/<target>` group, so
    the benign calibration set does not get near duplicates of training
    pages. The record's own group is kept for later stages; `groups` in
    the report names the key and the bucket count;
  - every class, and every (tool, class) of attack-lab attack records,
    found in two or more groups gets at least one validation group and
    keeps a train group: if the hash gave it no validation group, its
    group with the lowest hash moves to validation, and if none is left in
    train, its validation group with the highest hash moves back
    (`moved_to_validation` and `moved_to_train` in the report). Unflagged
    attack requests count for no class or pair. `classes_without_validation`,
    `tool_classes_without_validation` and `tool_classes_without_train` list
    what the written files leave without a side: a class or pair with one
    group, or whose records were all dropped as overlap, duplicates or by a
    cap;
  - the public model line (default `--line public`) takes train and
    validation only from sources with `public_model: true` (spec 10.5.6);
  - a record whose deduplication key occurs in train is dropped from
    validation, and one whose key occurs in train or validation is dropped
    from test; a key repeated across sources of one split is kept once,
    and counted under `label_conflicts` when its labels differ;
  - a lab run that only the training sources list (a later run) never
    changes the test file: where its record's key would remove a test
    record that the other training records leave in, the training record is
    left out instead (`left_out_for_test`, per source and tool). Models
    trained with and without the run are then compared on the same test set
    (decision 0011);
  - an attack request in which the prefilter flags no field (`payload_fields`
    null, no windows: a crawl, a plain first request or a neutral probe
    inside a tool's window) is neither benign nor attack: it is left out of
    train and validation and counted per source and tool
    (`unflagged_attack_requests`); test keeps it, and `evaluate` reports it
    on its own (issue #110). In train and validation it claims no dedup
    key, so a benign copy of the same request (the baseline's `GET /`
    beside a scanner's neutral probe) is still written in either split;
    its key still blocks test. On real data this rule drops nothing: prefilter
    version 1 flags every path (it holds `/`), so every recorded request has
    a flagged field (0 of 48,942 attack-lab records in run
    `20261211T115127Z`). It is not the defence against label noise inside a
    tool's window; see `train`'s bags (#113) and the path question for team
    1 (#114);
  - train keeps at most `TOOL_CLASS_CAP` (1,000) records per (tool, class),
    the ones with the lowest SHA-256 of their id, so one tool's volume
    cannot dominate a class (issue #110). The tool comes from the id of the
    attack-lab records (`<source>/<run>/<tool>/<event>`); other sources have
    no tool and are not capped. `tool_class_cap` in the report holds the cap
    and, per pair, the records kept and dropped. Validation keeps at most
    the train cap times the validation share per pair (`validation_cap`,
    1,000 x 10 / 90 = 111 by default; `validation_pairs` in the report), in
    the same hash order, so a high-volume tool cannot dominate the classes
    the thresholds are calibrated on; test is never capped;
  - the dedup keys of train and validation records that a cap drops still
    count as train or validation keys, and those of unflagged records
    block test: their duplicates are dropped from validation and test
    (unflagged: test only), although the records themselves are not used.
    This is the safe direction for leakage, and it means `dropped_overlap`
    of validation and test also counts records that only overlap with
    records capped or dropped;
  - train-only sources and groups (`TRAIN_ONLY_SOURCES`, `TRAIN_ONLY_GROUPS`:
    the CRS regression tests and the extension lists of script file names,
    issue #226) go to train whole, never to validation; a record of theirs
    whose key occurs in a validation or test record of another source, or
    one of whose payload fields equals a payload field of a validation or
    test attack, is left out (`left_out_train_only`), so validation and
    test are the same with and without them;

  - every split gets its own token table, written again with
    `shrike_core.tokens`; `split` refuses to start when the module's
    versions differ from those `extract` recorded, so one data set never
    mixes two normalisers or prefilters.

  `split` checks all of the above on the written files, and that every
  field's window rows lie in its table and start with the class token of
  its kind, before it writes
  `stage.json`. When the check fails, `stage.json` is not written, so no
  later stage accepts the split. `check-split` runs the same check again on
  a finished split.
- **`augment`** (spec 10.2, 10.4; `augment.py`, `transforms.py`,
  `placement.py`):
  - only attack value records of train (payload-list lines) get variants.
    Benign records are copied, never varied; attack requests are copied
    and counted as `not_varied_requests` (their variants come with the
    attack lab). Validation and test are not copied; later stages read
    them from `split/`;
  - **placement:** each payload is placed into a full request at every
    location of `placement.PLACEMENTS`: query parameter, form body
    (`application/x-www-form-urlencoded`), JSON string value, header
    (`User-Agent`, `Referer`, `X-Forwarded-For`, `Accept-Language` or
    `X-Requested-With`), cookie and path segment, with the path, parameter,
    header or cookie name drawn from short fixed lists. Every `+` of a
    payload first becomes `%20`: extract decodes a payload as a query
    value, where `+` is a space (C5 G2), and the other locations have no
    plus rule. The payload is then sent as written: only bytes that would
    break the location (`&`, `#`, `+`, `=` in parameters, `;`, `,`, `"`,
    `\` in cookies, `?` and `#` in paths, controls, spaces where they end a
    value, spaces and tabs around a header value, which nginx strips, and
    JSON string escapes) are escaped, and never `%`. So the payload's
    field decodes to exactly what extract makes of the payload, in every
    placement (a test asserts it). The request goes through
    `shrike_core.normalise` and `tokens` like a captured one;
    `payload_fields` names the field that holds the payload and
    `augment.payload_offset` where the payload starts in it (after the
    path prefix for `path`, else 0). A payload with a `location` is placed
    only there (counted as `not_placeable` when that kind is not a
    placement; the extension lists of location `multipart_filename` become
    script-name uploads instead, see "Command injection data");
  - **training transforms** (`transforms.TRAINING`): `over_encoded`
    (ASCII punctuation percent-encoded four times), `case` (each letter's
    case flipped with probability 1/2), `sql_comments` (runs of spaces
    become `/**/`, `sqli` only), `whitespace` (each space a tab, LF, CRLF
    or two spaces), `unicode_escape` (ASCII punctuation as `\u00XX`),
    `context_prefix` (an ordinary value before a cmdi payload that starts
    with a separator, `cmdi` only; issue #226). Each
    one that changes the payload gives one variant at a drawn placement,
    after the plain payload at every placement;
  - **URL and double URL encoding** (spec 10.2) are met by the normaliser,
    not by variants: it percent-decodes up to three rounds in every
    location (C5, "Decoding"), so one to three rounds of URL encoding reach
    the model as the plain payload, and variants of them would only repeat
    it. A test asserts this on the probe payloads
    (`transforms.normaliser_undoes_url_encoding`) and fails if C5 ever
    stops undoing them. What does reach the model is a fourth round: the
    normaliser leaves one `%XX` visible and sets `partial_parse` (C5 G4),
    which is `over_encoded`;
  - **evasion subset** (spec 10.4): each attack value record of test gets
    one variant per transform of `transforms.EVASION`, at a drawn
    placement, into `test-evasion.jsonl.gz`: `sql_versioned_comments`
    (SQL keywords wrapped in MySQL `/*!50000...*/`, `sqli` only),
    `html_entities` (ASCII punctuation as decimal `&#NN;`),
    `overlong_utf8` (two-byte overlong UTF-8 of ASCII punctuation, which
    C5 keeps as bytes), `fullwidth` (printable ASCII as U+FF01 to U+FF5E).
    A recorded attack request gives variants too when its attack field is
    known (`attackfield.py`, issue #218): the driver gives each injection
    tool one start request, and the field is the one value that differs
    from it and carries a payload. Its value is transformed and placed
    alone in the same location of a new request, at most 500 different
    values per tool and class (`augment.RECORDED_CAP`), drawn by hash. The
    test requests themselves do not change; the report says per tool how
    many have a known field and why the others have none (`recorded_fields`).
    **A variant is not a verified working attack:** none was run against a
    target. `fullwidth` works only if the application folds it to ASCII
    (NFKC or a best-fit conversion), `overlong_utf8` only if a decoder
    accepts invalid UTF-8, `html_entities` only if the application decodes
    entities before it uses the value, and `sql_versioned_comments` only on
    MySQL or MariaDB (elsewhere the keyword becomes a comment). A miss is
    real only for such an application, and a hit can be on a variant that
    could not work. `evaluate` therefore prints the rate per transform, and
    the rate without `fullwidth`, next to the gate value. The `xss` rate of
    the subset is not to be quoted: many of its few values are markers.
    The prefilter gate counts the same fields, and 99.5% of them are from
    sqlmap, ghauri and commix, so a pass says little about other classes.
    They are chosen to share no structure with a training transform (no
    hexadecimal escape, no inline comment, no whitespace). Only test
    attacks are transformed with them; training data never is. The report
    counts the records per transform, and the `evaluate` stage (W11)
    is to report recall per transform from `augment.transform`, so one
    family cannot hide behind the others;
  - **the two lists stay disjoint:** `transforms.check_lists` refuses a
    name or a family in both lists, and, on fixed probe payloads under
    several seeds, any evasion output that decodes (as the normaliser
    decodes a query value) to the payload itself or to a training output.
    That last test catches exact equality only, not a semantic overlap;
    the families and their review are what keep the lists apart in
    meaning. `augment` runs the check before writing anything, and its
    check runs it again;
  - **no leak:** payloads are compared case and token folded as by
    deduplication, without the path prefix. A train attack value record
    whose payload equals any field of a validation or test attack is not
    copied (`dropped_originals_payload_overlap`: split compares whole
    records, so the same payload in another location passes it), and
    neither is a variant with such a payload or with a dedup key of
    validation or test; an evasion record is dropped when its key or
    payload occurs in train (variants and attack requests included) or
    validation; duplicates within each output are dropped;
  - **deterministic:** one fixed seed (`augment.SEED`, in the report);
    every random choice of a variant comes from a generator seeded with the
    seed, the record id and the transform, so the output is byte-identical
    on every run and one variant never depends on the others. A test pins
    one generated value, so a change of CPython's `random` shows up.

  Before `stage.json` is written, `augment` checks the written files:
  train holds only auto sources allowed for the model line, only the
  split's train records and variants of training transforms, no key of
  validation or test and no payload of their attacks; `test-evasion` holds
  only test sources and evasion transforms, no key of train or
  validation and no train payload; every variant names the attack value
  record of its split it was made from, with the same source, label and
  group, and an id that matches; every window reference is valid.
  `check-augment` runs it
  again.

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

### The hard negatives

`hard-negatives` (split `auto`) is generated, not read from RAW
(`shrike_training/hardneg.py`, generator version 9, one fixed seed): 16,500
benign requests in ten families, `webdav` (WebDAV, CalDAV and CardDAV
methods with their XML bodies), `xml` (SOAP, XML-RPC, Atom and data
documents), `tokens` (opaque values in cookies, bearer and CSRF
headers, query and form fields; `text/plain` and octet-stream bodies) and
`identifiers` (slash-separated identifiers as values: zone-style
`Area/Place_Name` names with invented places, media types,
`owner/repository` names, relative file paths and settings keys, and from
version 3 `Etc/` zones with invented names; issue #125), `folders`
(leading-slash folder names as values, `/Invoices/2026`, version 3;
capitalised segments only from version 5, issue #142) and
`referers` (`Referer` and `Origin` headers ending in script and index
pages, `…/index.php`, on invented hosts under `.test` and `.invalid`,
version 3),
`uploads` (files of common binary formats, built by
`shrike_training/binfiles.py`, as raw PUT and POST bodies and as multipart
parts, version 6; issue #217),
`base64_tokens` (random base64 with `/` or `+` in cookies, headers and
fields, version 7; issue #217) and
`upload_text` (the same files with harmless text in their comments, tags
and stored members or between two bytes, version 8; the benign side of
"Attacks in binary bodies") and `upload_names` (multipart uploads with
ordinary document, picture, media and text file names, `.txt`, `.json`,
`.csv` and the like, never a server-side script, version 9; the benign
side of "Command injection data"). No family puts a URL in a parameter, form or JSON value
(from version 4, issue #139): parameter names are not model input, so a
benign URL there teaches every URL there, open-redirect and SSRF
targets included; a test checks it. The header values keep a shape a
test enforces (no IP address, `localhost`, port or userinfo). The benign test set's folder names (`HELD_OUT_NAMES`), and their
stems and singulars (`HELD_OUT_STEMS`), never occur in any request of
any family, from version 3 in `webdav`, `xml` and `tokens` too; a test
checks the lists against the Nextcloud persona and seed and scans every
whole request.
Groups are 25 consecutive requests of one family. No document has a
DOCTYPE, an entity or an external reference. The families came from the
false positives of model 0.1.0 on Nextcloud, so Nextcloud is a development
set from then on; `uploads`, `base64_tokens` and `upload_text` came from a second look at the same
test set. A test checks that they share no name, path or file data with the
code that makes the Nextcloud traffic. The held-out `hard-negatives-test` is not built yet
(#118).

**Known cost of `uploads`:** with benign files alone in binary bodies, the
model learns to clear such bodies. Of the 12 test attacks in one, models
blocked 55% without the family and 12 to 15% with it (mean of 5 seeds, at
their own thresholds; issue #217). With the attacks of the next section, 32%.
These 12 hold 7 distinct bodies: serialised Java objects, a `.jar` and an
SVG in a ZIP are not text payloads, and most of them stay lost.

### Attacks in binary bodies

`augment` also places training payloads inside generated files
(`shrike_training/bodies.py`, issue #217): up to 400 records per class, a
payload at most four times, byte for byte as its list has it, in a raw body
or in a text part beside a file part. The benign family `upload_text` puts
harmless text of similar length into the same kinds of files through the
same function, so neither the file nor the place tells an attack. Payloads
that are ordinary in a file are left out: under 8 bytes, plain web addresses
and file names, and a word with one quote. Only the windows that hold the payload get its class; the rest of the
body is benign.

**What the engine reads of a body.** Up to 1,600 bytes, all of it. Of a
longer body, the first 832 bytes and the last 577 to 832: about 9% of
16 KB, 2.5% of 64 KB. A body is cut at 131,072 bytes before that. The
content of a well-formed file part is never scored (spec 3.2). Where parsers
could disagree (`filename*`, two dispositions, a missing name) the
normaliser inspects a part's content, and a bare boundary line inside the
body makes the whole body one `body_raw` field (C5). An attack elsewhere is
missed whatever the model does, so none is trained there.

**The probe set** (`augment/body-probes.jsonl.gz`) is reported by
`evaluate` and read by no gate. Its payloads are not in training: from the
recorded test attacks (per-template basis, without commix, one per
payload), for `xxe` half of the validation list, and, as a set of its own,
the rest of the validation lists (no `cmdi` and no `ssti`: validation has
none). Each attack has a clean file beside it, built the same way. The
report gives both per class, size, place and payload offset, the places the
engine does not read included. "Not in training" holds by payload hash:
37 of the 787 distinct probe payloads of 16 bytes or more occur inside a
longer training attack value.

**Result (issue #217, PR #222), against the plan.** Five seeds per arm:
N without the attack files, U and T with the `uploads` and token families,
A with the attack files as well. The two pre-registered criteria failed as
written:

1. Probe attacks blocked at each run's own threshold: A 65.4%, N 77.0%.
2. The 12 test attacks in binary bodies: A blocked 3, 4, 4, 4 and 4, N
   5, 4, 10, 4 and 10.

N's 77% is mostly blocking binary bodies, not detecting attacks. It
blocks 52% of the clean twins, and 74% of the attacks placed where no
window reads. The comparison at 0.02% FPR was a secondary measure in the
plan, promoted to the deciding one after the results were in. At 0.02%
FPR, A blocks 54.1% of the probe attacks and 0.0% of the clean files, N
24.0% and 5.6%, and T 27.0% and 1.4%. A against T isolates the attack data:
54.1% against 27.0% at 0.02%, and 65.4% against 29.2% at the own threshold,
better in every seed.

**Rule for future plans:** probe attacks are compared against their clean
twins at a matched FPR, never at each run's own threshold alone.

**Known regression:** A raises the tail of the scores on the Referer
probes. It is caused by this data, not seed noise: A's highest probe score
is 0.95 to 0.98 in three seeds, against at most 0.79 in the other 15 runs,
and seed 1 blocks 18 of 96. A likely cause is that 287 of the 2,539
attack file records hold a URL (145 of the 399 `other_attack` ones), while
benign files have URLs only inside markup. Issue #227 tracks it; it must be
fixed before any release built on this data.

### Command injection data

Issue #226 found where cmdi without commix (decision 0017) is missed:
script-file-name uploads, payloads after an ordinary value, and shapes
that only one list source had. Three additions, from sources already
cleared (PayloadsAllTheThings, MIT; the CRS regression tests, Apache-2.0):

- **Script-name uploads** (`shrike_training/scriptnames.py`). Decision 0016
  scores an upload of a server-side script as cmdi, by its file name: the
  file's content is never read. The two `extensions.lst` files of
  PayloadsAllTheThings' Upload Insecure Files give the extensions (PHP and
  ASP; no JSP). `augment` builds 50 multipart uploads per extension, with a
  base from `hardneg.upload_base` and the request from
  `hardneg.named_upload`; the benign `upload_names` family uses both with
  ordinary extensions, so only the extension tells them apart. Deduplication
  folds digits, so `.php3` to `.php8` are one extension (24 of 30 remain).
  **The false-positive cost of script names cannot be measured on our
  benign data:** no benign request of train, validation or test uploads
  one. A file host or code-review site would show it first.
- **The CRS regression tests** of REQUEST-932, 933 and 934
  (`adapters.CrsRegressionTests`): one request record per go-ftw stage,
  attacks where the stage expects a rule match, benign where it only
  expects none. 932 and 933, and the Node.js, Perl, Ruby and PHP-data rules
  of 934, are cmdi; SSTI rules ssti; SSRF, prototype-pollution and ORM
  rules other_attack; the Node.js denial-of-service rule is not read. The
  adapter checks a digest of the selected files (`CRS_DIGEST`). Train only
  (see `split`). Spec 11.3's CRS comparison runs the CRS rules, not these
  tests; a later benchmark built from CRS's tests would flatter a model
  trained on them, and must say so.
- **A value before the payload**: the training transform `context_prefix`
  puts an ordinary value (a word, a number, a documentation address, a
  `.test` host) before a cmdi payload that starts with a separator, a
  substitution, a quote or a line break, as requests carry them
  (`alice;id`). It is not in the evasion list (`check_lists`).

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

| Field | Meaning |
| --- | --- |
| `partial_parse` | The normaliser's flag. |
| `dedup_key` | 32 hex digits, [deduplication](#deduplication). |
| `fields` | A list of `{"kind", "name", "decoded", "windows"}` in the normaliser's order (`kind` a C5 location kind name). `windows` is `[start, count]`: the field's rows in the token table; `count` 0 means the prefilter cleared the field (`start` is then 0). |
| `windows` | The record's windows, the sum of its fields' counts. The engine scores at most `max_windows` (32 by default) per request, in field order (spec 9.1). |
| `payload_fields` | Indices into `fields` of the fields that carry the label: `[0]` for a value record; `null` for a request, whose label is the request's as a whole (every field of a benign request is benign; which field of an attack request holds the attack is not known). |

**Variant record** (written by `augment`): an extracted record, with
`source`, `licence`, `label` and `group` of the record it was made from,
`id` `<that id>#<transform>@<placement>`, `payload_fields` naming the one
field that holds the payload, and `augment`: `{"of": <that id>,
"transform": <name, or plain>, "placement": <kind>}`. Records without
`augment` are the split's own.

The request, its fields and their windows stay together in one record,
so a later stage can score windows, take the highest per field and per
request, and calibrate at request level (spec 9.4). The versions the
windows were built with are under `shrike_core` in the stage report.

### Token tables

Beside every records file `X.jsonl.gz` of `extract`, `split` and `augment` lies its
token table `X.tokens.gz`: the model inputs of the file's fields, exactly
as `shrike_core.tokens` returned them.

- **Layout:** gzip (no timestamp, level 6) of a flat array of
  little-endian unsigned 16-bit token ids, one row of 257 ids
  (`SEQUENCE_LENGTH`) per window: the class token, the window's bytes,
  padding (C6, "Tokens"). Row `r` is ids `257 * r` to `257 * r + 256`.
  The table has no header: the `shrike_core` entry of the stage's
  `stage.json` is its format descriptor, so take the row width from
  `tokens.sequence_length` there rather than hard-coding 257.
- **Sharing:** rows are written once per distinct (kind, decoded value)
  within the file, in order of first use, and every field with that kind
  and value points at them. Benign traffic repeats most of its header
  values (user agents, `Accept`, cookies of one session), so a table holds
  far fewer rows than the file's fields have windows; this is the engine's
  score cache (spec 9.1 step 3) applied to storage.
- **Reading:** `windows.read_table(path)` and `windows.rows(table,
  field["windows"])` with the standard library; with NumPy,
  `numpy.frombuffer(gzip.decompress(data), "<u2").reshape(-1, 257)` gives
  the rows as one matrix, ready for a training batch.
- **Memory:** while a table is written, its index of distinct values costs
  about 120 bytes each (cleared values included), so a file with 7
  million distinct (kind, value) pairs needs about 0.9 GB. The checks
  stream the table and keep 2 bytes per row (each row's class token).

Why this format: the pipeline needs no package beyond PyYAML (nothing new
in `requirements.lock`), the tables load straight into a tensor, and the
size stays small. A window costs 514 bytes before compression and padding
compresses well; JSON Lines of token lists would be several times larger
and slow to parse, and Parquet or NPZ would add a dependency for no gain
at this size. The records keep their decoded values in JSON Lines, because
deduplication, the checks and people reading the data need them.

## The model stages

W11 (issue #29). Spec 9.2 to 9.4, 10.2, 11.3 and contract C6
([model-bundle.md](../dev-docs/contracts/model-bundle.md)) are the source.

- **`train`** (`train.py`, `model.py`, `data.py`). The spec 9.2 baseline: a
  byte embedding of 64, a 1x1 convolution to 128 channels, four residual
  depthwise-separable blocks (kernel 7, dilations 1, 2, 4, 8, batch
  normalisation), max and mean pooling over the positions that are not
  padding, a hidden layer of 128 and 8 outputs; 131,912 parameters.
  - **Window labels** (issue #102 point 1): every window of a benign record
    is benign; a record with `payload_fields` (a payload value, or a variant
    augment placed into a request) labels the windows of those fields with
    its class and every other field benign; an attack request without
    `payload_fields` (the attack lab) is skipped by the window labels
    (`attack_requests_skipped`), because which field holds the attack is
    not known, and trained as a bag (next item). The request-level stages
    still score attack requests whole.
  - **Attack requests** train through a multiple-instance loss
    (`train.bag_loss`, issue #102 point 1). A request's candidates are the
    windows the engine would score (the first 32 in field order, a shared
    field once) minus every row a benign field of a curated benign source
    also uses. Only a byte-identical (kind, value) is removed, such as a
    header value the benign lab sends too. The training targets get little
    curated benign traffic (the attack-lab baseline only), so the tool's
    own session cookie, its header shape (#111) and the application's
    paths (#114) mostly stay candidates. Each step draws `bag_batch` (64)
    requests from a generator of their own (classes shared by the square
    root of their counts), takes in each the candidate the model finds
    most attack-like and trains that one window towards the request's
    class (weight `bag_weight`, 1.0), in the same forward pass as the
    window batch. The other candidates get no label.
    - **What this does not do:** it does not detect requests without an
      attack in them. A crawl or a neutral probe inside a tool's window
      still trains one window as attack, and that label noise is not
      measured. The split's rule for unflagged requests does not catch
      such requests either under prefilter version 1, which flags every
      path; version 2 clears plain paths, so it catches more of them.
      A request with no candidate left is not trained
      (`attack_requests_no_candidates`; 2 of 1,068 in the 0.2.0 run).
    - **Browser-standard headers are never candidates** (issue #140): an
      `Accept`, `Accept-Language`, `Accept-Encoding` or `Accept-Charset`
      value that follows its header's standard list grammar
      (`data.browser_standard`) is left out of every bag and counted
      (`bag_candidates_browser_headers`). 0.5.0's bags picked XSStrike's
      browser `Accept` as attack evidence; the model then scored that
      browser string at 1.0 and `*/*` at 0.2053. The grammar allows only
      names that start with a letter (or `*`) made of letters, digits and
      `.+_-`, language tags, `q` and a few token-valued parameters (`v`,
      `charset`, `level`, `version`, `type`), no quoted strings, up to 512
      bytes; a payload in one of these headers does not fit it and stays a
      candidate.
    - **Watching the picks:** after the last epoch, `bag_picks` in the train
      report counts, for train and validation bags, the field each pick
      comes from: its kind, and for headers and cookies the lowercased
      name. If most picks are paths, cookies or a tool's headers, the
      attack-lab contribution is learning a fingerprint, not the payload.
    - **Why 64 and 1.0:** first values, not tuned. 64 bags of at most 32
      candidates keep the extra forward pass within a few times the
      512-window batch, and weight 1 gives the bag loss the same scale as
      the window loss. Tuning them needs a validation set independent of
      the training targets (#117).

    The train report counts the bags per class; the log has `bag_loss`
    and, for validation attack requests, `val_attack_requests_at_0.5`.
  - **Shared rows:** a row is one window of one (kind, byte-identical
    value), so a payload field and a benign field share rows only when
    their values are identical (never for a substring). Such a row is
    benign when the value occurs in benign records of curated benign
    sources (manifest `kind: benign`) in at least two groups (as
    `Accept: */*` does); otherwise it is not trained on. Benign occurrences
    from other sources (live `presumed_benign` traffic, honeypots) never
    turn a curated attack label into benign, which closes a poisoning path.
    Every such row is listed in the train report (`conflicts`: kind, class,
    the value or, for a source that is not public, its SHA-256), and `train`
    fails when they exceed 1% of the attack rows (a mislabelled source).
  - **Leakage guard** (spec 10.4): `data.load`, which every stage uses to
    read records, refuses a record whose source has `split: test` unless
    the caller is `evaluate`.
  - **Sampling:** each epoch draws as many windows as there are labelled
    rows: half benign, half attacks, the attack half shared between the
    classes by the square root of their sizes.
  - **Reproducibility:** one seed (`train.SEED`), recorded as `seed` in
    the train report. `train --seed N` (or `make model TRAIN_ARGS="--seed
    N"`) trains with another seed, for experiments only, such as measuring
    how much two runs differ by seed alone; releases use the default. On CPU
    `torch.use_deterministic_algorithms(True)` makes two runs give the same
    weights (a test checks it). On a GPU some kernels are not
    bit-reproducible, which is why C6 promises identical bytes only from
    the `bundle` stage on.
  - **Experiment tracker:** `WORK/train/log.jsonl`, one line per epoch
    (loss, validation loss, window-level rates at 0.5). A local file, so
    nothing about the data leaves the machine. Validation is logged, not
    used to pick an epoch: the last epoch's model is the one exported,
    which keeps a first model free of selection bias. Early stopping on
    validation loss is allowed by spec 10.4 and planned, best with a
    validation split more independent of training; never on test.
  - `WORK/train/check.npz`: PyTorch's probabilities for 32 validation
    windows, for `export` to check.
- **`export`** (`export.py`, `model.py`). The ONNX graph is written node by
  node (`onnx.helper`), not by `torch.onnx.export`: opset 17, IR version 8,
  default domain only, no control flow. Batch normalisation is folded into
  the convolutions. **The graph against PyTorch:** a test compares it with
  the PyTorch model on random weights and batch statistics (float within
  1e-5, int8 within 5e-3), and `export` checks that the float graph
  reproduces the probabilities `train` saved for the trained weights
  (`check.npz`, within 1e-4).
  **Quantisation:** the weights of every `Conv` and `MatMul` and the
  embedding table are int8, symmetric, per output channel, dequantised in
  the graph by `DequantizeLinear` (the QDQ form, C6); activations stay
  float, which C6 allows, so the outputs agree closely between x86-64 and
  ARM64. **Quantisation check** (spec 10.2): float and quantised models
  score the validation split at request level; the medium block threshold
  is fitted on the float model (0.01% of benign validation requests), both
  models are measured at it, and the stage fails if quantisation costs
  more than 0.5 percentage points of detection there. (Thresholds fitted
  on each model's own scores are reported too, not gated: on about 12,000
  benign requests they sit just above the top one or two.) A request over
  the window budget counts as a detection, never as a block, as in the
  engine. **Golden vectors:** synthetic values
  from a fixed seed that cover every C6 requirement, plus up to 20 real
  decoded values per class from the train and validation splits (only
  sources allowed for the line, never live traffic, C6 B9); expected
  probabilities from ONNX Runtime 1.31.0, one window per call. The stage
  runs the golden check (`bundlecheck.golden`) on its own machine and
  records the architecture.
- **`verify-vectors`**: the golden check of the exported files on another
  machine; writes `WORK/verify/<arch>.json` with the CPU flags. A pass is
  needed on x86-64 and on aarch64 (C6, "Both architectures": any x86-64
  CPU, since ONNX Runtime cannot switch its VNNI kernels off and a
  weight-only quantised model runs no integer kernel).
- **Lock files:** `tests-pipeline/test_locks.py` checks that both lock
  files pin the same versions and that ONNX Runtime 1.31.0 is the same
  everywhere it is pinned (the locks, `export.ORT_VERSION`,
  `crates/engine-ml/build.rs`, `scripts/fetch-onnxruntime`, the bundle
  fixtures' lock).
- **`calibrate`** (`calibrate.py`, `replay.py`). Builds a candidate bundle
  (C6-valid, placeholder thresholds, never shipped), replays every benign
  validation request through the ML engine with it (`ml-replay`,
  [crates/ml-replay](../crates/ml-replay/README.md)) and fits each
  threshold to its spec 9.4 rate: the lowest threshold that at most
  floor(rate x n) of the n benign requests reach. With fewer requests than
  1 / rate, that count is 0 and the threshold sits just above the highest
  benign score. Each threshold is then placed more than `data.TIE_MARGIN`
  (0.02) above the benign score it was fitted above (issue #124): benign
  requests often share one score exactly (0.3.0 had 622 at the path `/`,
  one rounding step below two thresholds), and another machine or ONNX
  Runtime build may score them a little differently, which must not carry
  them across. The raise is at most the margin, so the sensitivities stay
  apart, and only lowers the false positive count; after it a drift of up
  to 0.02 (the engine blocks at `score >= threshold`) adds no false
  positive to the calibration set. 0.02 is a policy choice tied to the
  bundle check, not a measured bound: it is C6's golden-vector tolerance,
  which bounds the drift only on the golden vectors (the measured
  difference between x86-64 and aarch64 on 0.3.0's vectors is 6.7e-6). A
  threshold that the margin would take above 1 is capped at 1.0 with a
  smaller margin (`margin_reduced`); evaluate lists it under warnings, not
  as a gate, and the stage does not fail for it. Which precision engine
  and pipeline compare in is #132 (C6). `how.<sensitivity>.<kind>.ties`
  records the fitted value, the top benign score below it and how many
  requests have it, those within the margin, the nearest benign score
  below the final threshold and the margin to it; `evaluate` repeats them
  (`calibration_ties`, with `warnings`, and a table in report.md). The report gives the resolution (1 / n) and, for each
  threshold, the 95% upper bound of its rate (Clopper-Pearson): on 11,900
  requests a threshold that admits none is only known to be below about
  0.03%. The engine's `max_windows` budget applies, as in production
  (issue #102 point 4): a request over it is a false positive at every
  detect threshold and none at a block threshold, and the stage fails when
  a threshold cannot reach its rate. It also checks that the engine's
  request scores equal the pipeline's own (ONNX Runtime on the token
  tables, within 1e-4) and that the engine scored exactly as many windows
  per request as the pipeline counts, so the training data and the engine
  see the same inputs. The replay runs the engine without its score cache
  (`MlEngine::without_cache`), so results do not depend on request order.
- **`evaluate`** (`evaluate.py`). Replays the test set through the engine
  with the `medium` thresholds: a request is blocked when the engine's
  verdict is `block`, detected when its score reaches detect or it is over
  the window budget. False positive rate on the benign test requests; detection
  on the attack test requests and on test payload values placed into a
  request (in all, per class and per placement); the evasion subset,
  rebuilt byte for byte from augment and checked against its records, in
  all and per transform (issue #102 point 3); attack values the prefilter
  clears are counted on their own and left out of detection (#102 point
  2; only fields known to hold the attack count: of a recorded attack
  request, the one `attackfield.py` names; `attack_fields` in the report
  says per tool how many requests have one, issue #218); recorded attack requests in which the
  prefilter flags no field are neither benign nor attack, so they are left
  out of detection and reported as a count per source and per tool
  (`unflagged_requests`, issue #110). Recorded attack requests are scored
  on the per-template basis (`labels.py`, issue #157): a nuclei tag-run
  request takes the class of the templates that could have sent it
  (`labels.nuclei_label`, matched on the path against
  `data/nuclei-template-paths.tsv`, which `scripts/nuclei_template_paths.py`
  writes from the pinned nuclei-templates), not the run's tag; a recorded
  request of any class that carries nothing a payload needs is left out of
  detection and scored on its own, per reason, class and tool
  (`set_aside`: `payload_free`, or `uninspected` when the request uploads
  a file, names an `.svg`, or sends a SAML message whose base64 is not
  text; xss keeps the rule of issue #153, `labels.xss_payload`:
  metacharacters, entities, escapes, leftover encoding, script schemes,
  calls, separators, traversals and URLs in parameter values, base64 of
  any of these; the other classes add files an attack reads or writes,
  SQL keywords, conditions and comment terminators, shell commands, PHP
  and Java callables, expression and arithmetic probes, accounts an
  exploit creates, template and NoSQL operators, environment-variable
  and argument parameter names, server-side script file names,
  open-redirect paths and outside hosts, also inside base64 or a
  tilde-hex encoding, in every field, a non-standard header's too,
  `labels.payload`). A request of sqlmap, ghauri or commix is never set
  aside: almost all of their requests carry a payload, and keeping their
  few crawl and baseline requests as attacks errs against the model. A payload-free request of
  a scanner (nikto's and ZAP's probes for files and pages, with no
  payload in them) is class `recon`, whose detection is reported (`recon`)
  and never gated. split leaves recon requests out of train and
  validation too. Decision 0016 records the basis and the measured
  residual. The gates use this basis; the current one (recorded
  labels, only xss set aside) is reported beside it from the same scores
  (`both_bases`). The rules err wide and read the request, never a
  score. The false positive rate is also
  given per benign test source, and detection of recorded attack-lab
  requests per (tool, class) (`per_tool_and_class`), so a class's rate
  shows which tools it rests on. A shortcut report, never a gate,
  replays the recorded attack requests whose flagged header holds a value
  that no train or validation request holds again without those headers
  (never `Content-Type` or `Content-Encoding`, which parse the body), and
  reports how much detection rests on them, gross and net, per header,
  per tool and per value, or per value shape for a source that is not
  public (`unseen_headers`). Model 0.3.0 blocked 244 commix requests
  through the attack lab's `Referer` alone. Two score-only probe sets
  (`probes.py`) are replayed beside the canaries: ordinary referers on
  invented `.com`, `.org` and `.net` hosts, and absolute-path traversal
  targets. Issue #140 adds two more reports: the score of common `Accept`
  values in an otherwise plain request (`accept_values`), and, for every
  threshold, the benign calibration and test requests scoring within the
  tie margin below it, with the largest exact tie (`near_thresholds`; a
  known weakness when either set has 1% or more there). Each spec 11.3
  gate is `pass`,
  `fail`, `not measured` or `not applicable`: a gate without test data does
  not pass; the false positive gate on fewer than 1,000,000 benign requests
  (spec 10.3) is `not measured`, or `fail` once its false blocks exceed
  the 200 that 0.02% of a million allows; the regression gate is `not
  applicable` without a previous release. `gates_passed` is true only on
  test data of the size the spec requires. For information, never
  a gate: the same numbers on validation attacks and on validation attacks
  under the evasion transforms (the "validation proxy"; optimistic, because
  validation shares payload families with training). Also never a gate:
  the benign canaries (`canaries.py`, issue #125), every time zone name of
  the tz database (`canary-timezones.txt`) in a form field, a query
  parameter and a JSON body, with the blocked values listed and a known
  weakness when any is blocked, so a false positive on that class of
  values shows in every report whatever the test set holds. Each place
  has a baseline request with the value `UTC` (cleared by the prefilter);
  when the baseline is already detected or blocked, that place is reported
  as not measured. The hard negatives never contain a canary (a test
  checks it). The report states
  every gap in plain words; the model card repeats them.
- **`bundle`** (`bundle.py`, `bundlecheck.py`). Writes `manifest.json`
  (C6 JSON form), `model.onnx`, `vectors.jsonl` and `MODEL_CARD.md` into a
  canonical ustar archive, then runs every C6 load check on the bytes
  (`bundlecheck.check_bundle`, golden vectors included). Every stage
  records the commit it ran from and whether the tree had changes
  (`stage.json` `code`); `source_commit` is that commit, and the stage
  refuses a working tree with changes (untracked files included), a chain
  whose stages ran from different commits, from a tree with changes or
  from another commit than HEAD. It also refuses a public-line model with
  a training source that is not `public_model: true`, a model card without
  the required headings or with a timestamp, host name or local path, and
  an export whose golden check has not passed on both architectures (the
  tests alone may skip that and the commit rule; the CLI cannot). The same
  inputs give the same bytes (a test builds the bundle twice).
- **`bundlecheck.py`** is the Python twin of the engine's loader
  (`crates/engine-ml/src/bundle/`): the same checks in the same order with
  the same error codes. `tests-pipeline/test_bundlecheck.py` runs it on
  every fixture of `testdata/model-bundle` and on the example manifest
  (C6 CI checks a and b).

### Divergences from the spec

Recorded here and on the pending spec update list (issue #102):

- **Stage order.** Spec 10.2 lists `calibrate` before `export`, but
  calibrate replays the exported, quantised model through the engine, so
  it must come after. Consequence: the quantisation check of `export` uses
  a threshold fitted on the pipeline's ONNX Runtime scores, not the
  engine-calibrated one (they agree within 1e-4, `calibrate` checks it).
- **Two batches per request.** Spec 9.1 step 5 says all windows of a
  request go through the model in one batch; the engine (W12) scores the
  headers phase, then the body phase, in one batch each. `ml-replay`
  replays both phases, so calibrate and evaluate measure what the engine
  does. Scores are the same; only batching differs.
- **Prefilter-cleared attack values.** They have no windows and are left
  out of the detection rates, counted by their own gate (at most 0.1% of
  attack fields, issue #102 point 2); spec 11.3 reads as if they counted as
  misses. The model card says so.
- **The window budget and the cache.** In the daemon a cached field does
  not use the request's window budget; the replay runs without the cache,
  so it is the stricter case.

### Training on the DGX Spark

The real run uses the Spark's GPU (NVIDIA GB10, Ubuntu 24.04 aarch64),
as user `shrike` in its home directory:

```sh
uv venv -p 3.14 ~/venv-w11
uv pip install -p ~/venv-w11/bin/python --require-hashes --only-binary :all: -r training/requirements-gpu.lock
make model RAW=~/data/raw WORK=~/data/work-w11 PYTHON=~/venv-w11/bin/python
```

`requirements-gpu.lock` holds PyTorch 2.15.0 from PyPI (CUDA 13.2, kernels
up to sm_120), which runs on the GB10 with the Spark's driver (CUDA 13.0);
no container is needed. Only `train` uses the GPU; every other stage runs
on the CPU. Before `bundle`, run the golden check on x86-64 (C6, both
architectures). From the product owner's laptop, at the commit the
pipeline ran at, with the Hetzner credentials of
[infra/hetzner](../infra/hetzner/README.md):

```sh
spark=shrike@<training host>; r=data/work-w11    # WORK on the training host
w=/tmp/work-w11 && mkdir -p $w/split $w/train
scp -r $spark:$r/export $w/
scp $spark:$r/split/stage.json $w/split/ && scp $spark:$r/train/stage.json $w/train/
scripts/infra run verify $w          # what it would do
scripts/infra run verify $w --yes    # one x86-64 server, make verify-vectors, deleted after
ssh $spark "mkdir -p $r/verify" && scp $w/verify/x86_64.json $spark:$r/verify/
```

`verify-vectors` reads only `export/` and those two stage records: the
model and its golden vectors (synthetic values and a few values from
public sources, which the bundle publishes anyway) leave the training
host, no training set does. `run verify` refuses an export of the private
line and an export from another commit. About 15 minutes and
a few cents.

## What comes next

- **W10, rest of the data pipeline:** adapters for the remaining manifest
  sources (SecLists, FuzzDB, CRS regression tests, the research datasets,
  the text corpora, the remaining hard-negative families and the held-out
  `hard-negatives-test` generator, #118); the isolated attack lab that records
  attack traffic through `shriked` (#22); training variants of attack
  requests (not only payload-list values; the evasion subset has them,
  issue #218); more evasion transforms; and
  the benign test set of at least one million requests, or a written
  statement of what is missing to reach it.
- **W11, after the first model:** a test attack source (the attack lab,
  #22, or a payload collection moved to split `test`), without which
  detection on the test set cannot be measured; hard negatives; a
  multiple-instance loss for attack requests once the attack lab records
  them; the Core Rule Set comparison (M3).
- **X12, private model line:** the same pipeline with `live-capture`
  included in training, on the DGX Spark only. Both models are evaluated on
  `live-capture-eval`.
