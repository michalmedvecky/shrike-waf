# Training data manifest

`manifest.yaml` lists every source of training and evaluation data (spec
10.3). The pipeline reads only what is listed here, and the flags here decide
what each source may be used for. `manifest.schema.json` describes its shape;
`../scripts/check_manifest.py` checks the shape and the rules below, in CI and
with `scripts/check manifest`.

The licence reviews are an engineering reading of each licence, not legal
advice. Licensing and data handling are the product owner's decisions
(AGENTS.md). The policy behind the reviews is
[decision 0006](../../dev-docs/decisions/0006-training-data-licence-policy.md).

## Format

```yaml
version: 1
sources:
  - name: payloadsallthethings
    description: ...
    kind: attack
    ...
```

`version` is the manifest format version, currently `1`. A change that
breaks readers (a removed or renamed field, a changed meaning) bumps it;
adding an optional field does not. The pipeline refuses a version it does
not know.

Unknown keys are errors, as everywhere in Shrike. YAML anchors and aliases
may be used to avoid repetition (the lab sources share their `targets`
lists, the live sources their `storage`). Duplicate keys are errors.

## Fields of a source

Every field without "optional" is required, even when its value is `null`.
The flags that decide what data may be used for (`split`, `live_traffic`,
`public_model`) have no default on purpose: whoever adds a source must state
them.

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | RFC 1123 label | Stable id of the source. The pipeline assigns splits and enforces flags by this name (spec 10.4), so it never changes; a different source gets a new name. |
| `description` | text | What the source is and which part of it is used. |
| `kind` | `attack`, `benign`, `mixed` | What the requests are. `mixed` sources carry both, labelled per record (CRS tests, research datasets) or not at all (live traffic, labelled as in spec 10.5.5). |
| `origin` | URL or `local` | Where the data comes from. `local` means generated or recorded by us: lab recordings, scripted benign traffic, generated hard negatives, live capture. A source with a URL origin is a *public source*. |
| `pin` | text or `null` | The exact version of a public source: a full 40-digit commit SHA for Git sources (always for GitHub, where the origin must also be `https`), or a release label for downloads without version control. `null` for local sources. |
| `paths` | list, optional | Which files of a commit-pinned source are read, as glob patterns relative to its root; a pattern starting with `!` excludes. Patterns apply in order and the last match wins, as in `.gitignore`. Absent means the whole source. |
| `sha256` | hex or `null`, optional | Only for downloads without a commit pin, where it is required: the hash of the downloaded file, `null` until `ingest` first fetches it, after which `ingest` fails on a mismatch. A full commit SHA already fixes a Git source's content, `paths` included, so Git and local sources have no `sha256`. |
| `licence` | text | Licence of the data itself: an SPDX expression (`MIT`, `BSD-3-Clause AND CC-BY-3.0`), or one of the labels `unknown` (no licence found), `own` (data the project generates or records itself) or `private` (live traffic, which no licence covers; only with `live_traffic: true`). |
| `licence_url` | URL or `null` | The licence text at the pinned version; for GitHub sources a URL containing the pinned commit. For `licence: unknown`, the page that was checked. `null` for local sources. |
| `attribution` | text or `null` | The notice the model card must carry (copyright line and licence). Required for public sources in split `auto`. Fill it in for test sources too where the source asks to be cited, so the evaluation report can cite it. |
| `generators` | list, optional | The third-party tools that produced a local source (attack lab): `name`, `origin`, `pin`, `licence`, `licence_url` each. |
| `targets` | list, optional | The applications a local source was recorded against: `name`, `origin`, `pin`, `licence` each. Target licences are informational: only requests are recorded, responses are discarded. |
| `inputs` | list, optional | For local sources built from other sources (hard negatives, typed text in scripted traffic): the names of the sources whose content they contain. Restrictions flow from inputs to the derived source (rules 15 to 19). |
| `hosts` | list, optional | For local sources recorded from several applications at once (the benign lab): the `Host` values whose requests belong to this source, lowercase, without port. One recording can feed several sources this way, for example a held-out application in split `test` beside the training applications. In the attack lab the adapter also refuses a ground-truth window whose host is not in the hosts of the source its split belongs to, so the target hold-out does not rest on the driver alone. A request's host is the host of an absolute-form target when there is one (as nginx does), else the value of its one `Host` header, lowercased, with the port and a trailing dot removed. Requests with no host, with more than one `Host` header, or whose host is in no source are not read. The pipeline implements this in one place (`adapters.host_of`, training/README.md). |
| `runs` | list, optional | For local sources recorded in runs (the attack lab): `{run, lab_commit}` per run the adapter reads, the run stamp (`20261211T115127Z`) and the full commit of the lab that made it. A run that is not listed is never read, so a debugging run or one made with another driver cannot reach a dataset by being in the raw directory, and the run's own `lab-commit.txt` must equal `lab_commit`, so a re-uploaded run cannot change the code behind it unnoticed. |
| `licence_review.outcome` | `cleared`, `eval_only`, `excluded`, `proposed` | The licence verdict. `cleared`: may be used for training. `eval_only`: may only be evaluated on. `excluded`: not used at all. `proposed`: not decided yet (waiting for team 2 or the product owner); treated at most like `eval_only`. |
| `licence_review.notes` | text | Why: what the licence says, what was checked, what is uncertain. |
| `licence_review.reviewed_at` | date | Day of the review, `YYYY-MM-DD`, quoted in YAML. |
| `split` | `auto`, `transfer`, `test`, `none` | Where the pipeline may put the source. `auto`: training or validation, as `split` decides. `transfer`: an unlabelled benign transfer set for distillation experiments (issue #296): `ingest` and `extract` read it, `split` never puts it in train, validation or test, and only `scripts/transfer_split.py` takes it, so it reaches training as a teacher's probabilities alone, never with labels. `test`: held out for the test set only; never used for training, calibration or model selection (spec 10.4). `none`: never read. |
| `live_traffic` | bool | The source is traffic captured from real sites (spec 10.5). |
| `public_model` | bool | The source may train the public model shipped in packages. Requires split `auto`; always `false` for live traffic (spec 10.5.6). Evaluating the public model may use any `test` source, live ones included (10.5.6). |
| `expected_requests` | integer, optional | Planning estimate of distinct benign requests the source yields after deduplication (for field-value sources, distinct values, each embedded in one request). Required for `benign` and `mixed` sources that are read; see [Volume](#volume). |
| `storage` | text, live only | Where live data is kept: an encrypted volume on infrastructure the product owner controls (spec 10.5.4). |
| `max_age_days` | integer, live only | How long live data is kept, in days, counted from each record's capture `time` (spec 10.5.4); see [Retention](#retention). |

### Names, and where they differ from the brief

- `split` replaces the earlier `use` and `split_hint`, which could
  contradict each other (a source "used for training" but held out for
  test). One field, one value for W10 to read.
- `max_age_days` instead of `retention_days`: the naming conventions make
  `max_age_days` the one name for retention
  ([conventions](../../dev-docs/conventions.md#units-and-time)).
- `reviewed_at` holds a date, not an RFC 3339 timestamp: a licence review
  happens on a day, and a time of day would be false precision.
- `licence` keeps the spec's spelling (spec 2.3, 10.3).
- Added `attribution` (the model card needs the text), `paths` (one
  repository can be partly used), `generators` and `targets` (the lab's
  tools and applications are pinned, so a recording can be reproduced and
  its licence reasoning checked), `inputs` (derivation is checkable) and
  `expected_requests` (whether the gates of spec 11.3 are measurable),
  and `hosts` (one benign lab capture holds training and held-out
  applications, issue #85).

## Rules the checker enforces

Besides the schema (types, enums, required and unknown keys):

1. Names are unique.
2. `live_traffic: true` requires `public_model: false`, `storage`,
   `max_age_days`, `origin: local` and `licence: private`.
3. `storage`, `max_age_days` and `licence: private` appear only on live
   sources.
4. `licence: unknown` requires split `test` or `none` (spec 10.3), so neither
   `auto` nor `transfer`.
5. Review outcome `eval_only` requires split `test`.
6. Review outcome `excluded` requires split `none`.
7. `public_model: true` requires split `auto`. With rules 4 to 6, this means
   only cleared sources with a known licence can train the public model.
8. Public sources have a `pin` and a `licence_url`.
9. GitHub origins (of sources, generators and targets) use `https`, matched
   case-insensitively on the host, and are pinned by a full commit SHA, not
   a branch or tag.
10. The `licence_url` of a GitHub source, and of a GitHub generator,
    contains its pin.
11. Public sources in split `auto` or `transfer` have an `attribution`.
12. Local sources have no `pin`; pin their generators or targets instead.
13. `paths` only on commit-pinned sources.
14. `sha256` only on, and required on, downloads without a commit pin.
15. `inputs` only on local sources; no source lists itself.
16. Every input is a source in the manifest.
17. A derived source's split is at least as restrictive as each input's
    (`auto` < `transfer` < `test` < `none`): text from a test source cannot
    reach training through a derived source.
18. A source with `public_model: true` has only inputs with
    `public_model: true`, so no live or eval-only content reaches the
    public model through a derived source.
19. A source with a `live_traffic` input is itself `live_traffic: true`, so
    rules 2 and 3 (storage, retention, private licence, never the public
    model) carry over to anything derived from live traffic.
20. `benign` and `mixed` sources that are read have `expected_requests`;
    `attack` sources do not.
21. `hosts` and `runs` only on local sources.
22. A host belongs to at most one source, so a request of a held-out
    application cannot also be filed under a training source. The one
    exception is an attack and a benign source recorded together (the
    attack lab's attacks and baseline), both in split `test` or both not.
23. Review outcome `proposed` requires split `test` or `none`: an
    undecided source is never trained on.
24. Split `transfer` requires `kind: benign` and `live_traffic: false`: a
    transfer set gets a teacher's probabilities and no labels, so it must
    not be meant to carry attacks.

`training/tests/` holds one broken manifest per rule, each failing only
that rule. `training/tests/make_fixtures.py` regenerates them.

## What the pipeline must enforce (W10)

The checker sees only the manifest. The pipeline must also enforce, from the
manifest:

- Read no source that is not in the manifest, and never read a source in
  split `none`.
- Put `test` sources in the test split only, and never use the test split
  for training, calibration or model selection (spec 10.4).
- Train and select the public model only on sources with
  `public_model: true`, and refuse to start such a run if any training
  input is a `live_traffic` source or is derived from one (spec 10.5.6).
- The public model's thresholds MAY be calibrated on live traffic
  (product owner, 2026-12-07): the `calibrate` stage may use the
  validation part of `live-capture`. Only the calibrated threshold values
  enter the public bundle; no live record, and nothing derived from one,
  is written into it. `live-capture-eval` stays test only, so calibration
  and evaluation never see the same records.
- Remove from the test split every record that also occurs in training.
  Normalise first: lowercase, decode, and replace random tokens that tools
  fill in (numbers, short random aliases such as sqlmap's 4-letter table
  names, sleep values, random identifiers) with placeholders, so that two
  runs of similar templates count as the same record. Public lists copy
  from each other heavily (about a quarter of the selected lines of
  SecLists and PayloadsAllTheThings also occur in FuzzDB), and ghauri's
  templates resemble sqlmap's.
  One exception, with the same result: a record of a lab run that no test
  source lists is left out of training instead, so that a new run does not
  change the test set.
- Carry each record's source name and licence (spec 10.2, `ingest`), and
  write the `attribution` of every training source into the model card.
- Fail `ingest` when a download's `sha256` does not match.

And from spec 10.5 for every `live_traffic` source:

- Never send live data, or anything derived from it, to a cloud API,
  including for labelling or analysis (10.5.2). Labelling and review run on
  the Spark only.
- Import only exports that were redacted at capture by `shriked` (10.5.3,
  6.7); refuse an export without redaction.
- Keep live data and everything derived from it on the encrypted volume
  named in `storage`, on infrastructure the product owner controls (10.5.2,
  10.5.4). Nothing is uploaded automatically; the operator moves exports
  (10.5.1).
- Hold requests the current model flags out of the benign set and put them
  in a review queue, labelled only by a person, optionally helped by a
  language model running locally on the Spark; unflagged requests enter the
  benign set as `presumed_benign` (10.5.5).
- Delete each record `max_age_days` after its capture `time`, together with
  everything derived from it: extracted and normalised records, review
  queue entries and labels, and evaluation dumps that contain request
  content.
- Split by capture time for each build: `live-capture-eval` is the 80 days
  before the build's cut-off, `live-capture` everything older.

## Held-out tools and families

Spec 10.4 requires the test set to contain attack tools, payload families
and applications absent from training. Today only `sqli` and `xss` have a
per-class held-out tool:

| Class | Training tools | Held-out tools (split `test`) |
| --- | --- | --- |
| `sqli` | ghauri, nuclei | sqlmap |
| `xss` | XSStrike, nuclei | dalfox |
| `cmdi` | commix, nuclei | none yet |
| `traversal` | nuclei, ffuf lists | none yet |
| `ssti` | nuclei | none yet (tplmap or SSTImap if added) |
| `xxe` | nuclei, scripted XXE posts | none yet |
| `other_attack` | payload lists (LDAP, SSI, NoSQL, format string, open redirect); nikto | ZAP |

ZAP's active scan runs in one window and is labelled `other_attack` as a
whole, so it measures attack-versus-benign detection by an unseen tool,
not per-class detection: its SQL injection, command injection, traversal,
SSTI and XXE requests are all scored as `other_attack`. Its payload-free
probes (static assets, pages, directory sort links, local file names) and
nikto's requests for file names (random ones, backups, keys) carry no
payload: they are class `recon` (issue #157, `labels.recon`),
left out of train and validation, reported in evaluate and never gated.
Per-class ZAP runs
(one scan policy per class, one window each) would give `cmdi`,
`traversal`, `ssti` and `xxe` their held-out tool; that is part of #108.

In the attack lab ([Attack lab sources](#attack-lab-sources-22)) the
held-out tools run only against the held-out target (Mutillidae II), and
the adapter drops any window of a held-out tool from the train sources
whatever its target (`adapters.HELD_OUT_TOOLS`), so the rule does not depend
on the driver. nuclei's tag runs over `http/` use templates nobody has
reviewed, so they count as a held-out tool (`nuclei-tags`) until they are.
W10 should report detection on Mutillidae separately: the gap between that
number and the number on the training targets measures how much the model
leans on target context.

Two caveats on the table. ghauri's templates follow sqlmap's (see the
`attack-lab` notes), so the sqlmap hold-out measures a different tool with
similar templates; per-class ZAP runs (#108) would give a cleaner held-out
sqli tool. The nuclei
templates derived from ZAP (SSTI) and sqlmap (time-based SQL injection) are
excluded from the lab's nuclei runs (`-et`) for the same reason.

Held-out evaluation rests on four things: the held-out tools and their own
payload generators, the held-out target (Mutillidae II), the evasion subset
of spec 10.4 (obfuscations absent from the training augmentation), and
W10's deduplication of test records against training after normalisation.
No payload collection is held out: FuzzDB, the candidate, is a collection
that other lists copy rather than a payload family, so it is used for
training. Family-level hold-outs inside a class (for example one database
dialect or one encoding style) are defined by W10 inside the sources; they
do not need manifest entries.

`benign-lab-test` holds out an application (Nextcloud), not text: the
personas type text from the same generator (`labs/benign/personas/labdata.py`)
into every lab application, so it measures generalisation to an unseen
application only. Unseen benign text is measured by `stackexchange` and
`hard-negatives-test`.

## Attack lab sources (#22)

The attack lab ([labs/attack/](../../labs/attack/README.md)) records the
pinned tools attacking the deliberately vulnerable apps through the capture
build, in a network with no egress. Each request is labelled by a
ground-truth sidecar (tool, class, target) recorded outside the request, and
the `AttackLabExport` adapter routes each event into one of four aggregate
sources, **held out by target application** so a test application is never
trained on:

| Source | kind | split | targets |
| --- | --- | --- | --- |
| `attack-lab` | attack | auto | DVWA, Juice Shop, WebGoat, sink |
| `attack-lab-test` | attack | test | Mutillidae II, sink-test |
| `attack-lab-benign` | benign | auto | the training targets (baseline) |
| `attack-lab-benign-test` | benign | test | the held-out targets (baseline) |

The hold-out by application is the lead decision on #107; it replaced the
per-tool `lab-*` placeholders, and the held-out tools stay held out inside
it (see above). The ground truth keeps the tool, so detection can be
reported per tool and per target. The product owner allowed training on
the recordings of commix, XSStrike, SSTImap and ghauri on 2026-12-11
(decision 0006 rule 4; sqlmap evaluation only), and of nikto on 2026-12-12
(its own data files are not copied).

The adapter reads only the runs a source lists in `runs`. Each run must
carry its `lab-commit.txt`, equal to the `lab_commit` the manifest lists for
it, and its `excluded-windows.jsonl`, which must hold the fail-open check's
window when the run has a `failopen.txt`. The commit is compared with the
manifest rather than looked up in git: the reviewed manifest is the
authority, the Spark's copy of the pipeline is not a git checkout, and a
squash merge would remove a branch commit from the repository's history. It labels an event by the window that covers its
capture time and has its Host; events in an excluded window (the fail-open
check), in no window, or for another host (a scanner probing virtual hosts)
are counted and dropped; more than 1 % of events in no window, or more than
1 % for another host, fails the run. A window whose host is not in the
`hosts` of its side's source fails the run too, so the target hold-out does
not rest on the driver alone. The adapter replaces every `User-Agent` value
with one of the benign lab's browser strings
(`labs/benign/personas/labdata.py`), chosen by a hash of the request's
method, target and body, so identical requests stay identical for dedup: in
the lab the header names the tool or the baseline's one browser, a proxy
for the label (the remaining header fingerprints are #111). Record ids carry the tool
(`<source>/<run>/<tool>/<event>`) so `split` can cap rows per tool and class
(lead decision on #107). Attack-labelled requests in which the prefilter
flags no field are not trained, and the per-(tool, class) cap is recorded
in `split/stage.json` (lead decisions on #107; #110, team 2).

## Volume

`expected_requests` is an estimate until W10 measures it. Measured so far:
`benign-lab` and `benign-lab-test`, on 2026-12-10
([first ingest](../../dev-docs/benign-lab/2026-12-10-first-ingest.md)). Spec 10.3 needs at
least one million benign test requests; calibration (spec 9.4) fits the
`low` block threshold to 0.001%, which needs a benign validation set of a
similar size.

Benign test set (split `test`):

| Source | Expected | Note |
| --- | ---: | --- |
| `live-capture-eval` | 1,000,000 | Under the retention assumptions below |
| `stackexchange` | 500,000 | Field values in request templates |
| `hard-negatives-test` | 100,000 | Field values |
| `csic-2010` | 72,000 | Normal requests; one synthetic 2010 application |
| `ecml-pkdd-2007` | 35,000 | Valid requests |
| `benign-apps-test` | 20,000 | Scripted use collapses under deduplication |
| `benign-lab-test` | 16,817 | Nextcloud in the benign lab captures; measured |
| `attack-lab-benign-test` | 720 | One 2 h attack-lab run (20261211T115127Z); measured, 130 distinct after extract |
| **Total** | **1,744,537** | |
| **Without live traffic** | **744,537** | Gap of about 0.26M, and most of it is field values, not whole requests |

The one-million target is reached only with live traffic. Without it, the
model card states the measured confidence interval of the false positive
rate (spec 16.4).

Benign validation set (split `auto`), from which `split` takes the
validation part:

| Source | Expected | Models |
| --- | ---: | --- |
| `live-capture` | 1,250,000 | Private only |
| `hard-negatives` | 500,000 | Both |
| `postgres-docs` | 100,000 | Both (field values) |
| `benign-apps-train` | 50,000 | Both |
| `benign-lab` | 95,615 | Both; measured |
| `tldr-pages` | 50,000 | Both (field values) |
| `crs-regression-tests` | 1,086 | Both; counted at the pin, not read yet |

For the public model, all of these together come to about 0.80M, and only
part of that can go to validation; calibrating `low` at 0.001% is not
measurable on public data alone. The product owner decided on 2026-12-07
that the public model's thresholds may be calibrated on live traffic, so
the validation part of `live-capture` closes that gap. Live traffic still
never trains the public model (spec 10.5.6).

## Retention

`max_age_days: 180` on both live sources is a PROPOSAL for the product
owner. It is a ceiling, not a target.

- **Why keep live traffic at all.** Three uses need a store of real benign
  requests, and each needs volume: the benign test set (`live-capture-eval`,
  1M distinct requests, because a 0.01% false positive rate cannot be
  measured on less, spec 10.3); calibrating thresholds for both models
  (the `low` threshold at 0.001% needs about as many again); and training
  the private model. Re-running a build after a normaliser or model change
  needs the raw requests, not only aggregates, so the records must exist
  until the next build.

- **Arithmetic.** Distinct presumed-benign requests a day = site requests a
  day × `clean_sample_ratio` × the share left after deduplication and
  removal of flagged requests. Assumed: 100,000 × 0.25 × 0.5 = 12,500 a day.
  Then the 80-day `live-capture-eval` window holds 1.0M requests (the test
  set target) and the 100 days before it hold 1.25M for training and
  calibrating the private model: 180 days in all.
- **A shorter period works** when the sites yield more. The period only
  has to cover the time to collect about 2.25M distinct requests: days =
  2,250,000 / distinct requests a day. At 25,000 a day that is 90 days; at
  50,000 a day, 45 days. So the real period is set once capture runs and
  the daily rate is measured (X9), and 180 days stays the upper bound.
- **If the sites yield less.** At 2,700 distinct requests a day, 180 days
  hold only 0.49M. Raising `clean_sample_ratio` is the first choice, since it
  keeps the period short; 365 days is the fallback (about 1M for the test
  window alone). The assumptions are to be replaced by measured rates once
  capture runs (X9).
- **Clock.** Each record's capture `time` (spec 6.7), not the time of
  export or import.
- **Derived data.** Everything derived from a record expires with it (see
  the W10 list above). The private model itself is not a record; how long a
  model trained on live traffic is kept is a separate product owner
  decision.
- **Instance side.** Event retention on the instance (spec 6.7, 12.2.1)
  applies before export and is configured there; `max_age_days` applies on
  the Spark.

## Adding a source

1. Find the licence at the source itself: the repository's licence file
   and README at the commit you pin, or the dataset's own page. Mirrors do
   not count.
2. For collections, list the files you read in `paths` and check each one
   for copies of other sources (file names often say where they came
   from). Prefer an include list; exclude copies of held-out tools' data and of
   anything rule 3 or 4 of the procedure below excludes.
3. Add an entry with every required field. Pin a public source by full
   commit SHA (Git) or by release label plus `sha256: null` (downloads).
   Give derived local sources their `inputs`.
4. Decide the outcome with the procedure below and write the reasoning in
   `licence_review.notes`, including what you could not verify.
5. Run `scripts/check manifest`.
6. Open a pull request. A reviewer from team 2 checks the licence reading
   at the pinned version (plan risk "Live data leaks": every data pull
   request is reviewed). A new live source, or an outcome that depends on
   a judgement call, goes to the product owner first.

## Licence review procedure

Apply the first rule that matches:

1. **Live traffic** (`live_traffic: true`): `licence: private`, outcome
   `cleared` for the private model only, `public_model: false`. Data
   handling follows spec 10.5 and 12.2.
2. **No licence found, or terms unclear**: `licence: unknown`, outcome
   `eval_only`, split `test`, until cleared (spec 10.3). Clearing needs the
   licence in writing from the source.
3. **Terms that forbid our use** (no AI training, no commercial use, no
   derivatives), or a licence whose authors read using their data files as
   making a derived work: `excluded` (split `none`) if we have no use for it
   even in evaluation, otherwise `eval_only`.
4. **Copyleft or share-alike** (GPL, AGPL, MPL, CC BY-SA, ODbL) for the
   data itself: `eval_only`. Whether a model trained on such data is a
   derived work is unsettled, and the public model is published under
   Apache-2.0; we stay on the safe side. A copy of a program's data file
   counts as data (decision 0006 rule 4).
5. **Permissive** (MIT, BSD, Apache-2.0, PostgreSQL, ISC, CC BY, CC0,
   public domain): `cleared`, with `attribution` filled in. CC BY requires
   noting that the material was modified.
6. **Our own recordings and generated data** (`licence: own`): `cleared`.
   Third-party content in them comes only from the sources listed in
   `inputs`, and rules 17 and 18 carry those sources' restrictions over: a
   source that may train the public model draws only on sources with
   `public_model: true`. Recording the requests a third-party tool sends at
   runtime is our own data (decision 0006 rule 4), unless the tool's authors
   claim their output is covered (sqlmap).
