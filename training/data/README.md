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
may be used to avoid repetition (the lab sources share one `targets` list).
Duplicate keys are errors.

## Fields of a source

Every field without "optional" is required, even when its value is `null`.
The flags that decide what data may be used for (`use`, `live_traffic`,
`public_model`) have no default on purpose: whoever adds a source must state
them.

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | RFC 1123 label | Stable id of the source. The pipeline assigns splits and enforces flags by this name (spec 10.4), so it never changes; a different source gets a new name. |
| `description` | text | What the source is and which part of it is used. |
| `kind` | `attack`, `benign`, `mixed` | What the requests are. `mixed` sources carry both, labelled per record (CRS tests) or not at all (live traffic, labelled as in spec 10.5.5). |
| `origin` | URL or `local` | Where the data comes from. `local` means generated or recorded by us: lab recordings, scripted benign traffic, generated hard negatives, live capture. A source with a URL origin is a *public source*. |
| `pin` | text or `null` | The exact version of a public source: a full 40-digit commit SHA for Git sources (tags can move), or a release label for downloads that have no version control, whose content `sha256` then fixes. `null` for local sources. |
| `paths` | list, optional | Which files of a public source are read, as glob patterns relative to its root; a pattern starting with `!` excludes. Patterns apply in order, the last match wins, as in `.gitignore`. Absent means the whole source. |
| `sha256` | hex or `null` | Hash of exactly what `ingest` read (the archive, or a canonical listing of the files under `paths`). `null` until W10 ingests the source; after that, `ingest` fails when the hash differs. |
| `licence` | text | Licence of the data itself: an SPDX expression (`MIT`, `BSD-3-Clause AND CC-BY-3.0`), or one of the labels `unknown` (no licence found), `own` (data the project generates or records itself) or `private` (live traffic, which no licence covers; only allowed with `live_traffic: true`). |
| `licence_url` | URL or `null` | The licence text at the pinned version. For `licence: unknown`, the page that was checked. `null` for local sources. |
| `attribution` | text or `null` | The notice the model card must carry (copyright line and licence). Required for public sources used for training. Fill it in for eval-only sources too where the source asks to be cited, so the evaluation report can cite it. |
| `generator` | mapping, optional | The third-party tool that produced a local source (attack lab): `name`, `origin`, `pin`, `licence`, `licence_url`. |
| `targets` | list, optional | The applications a local source was recorded against: `name`, `origin`, `pin`, `licence` each. Target licences are informational: only requests are recorded, responses are discarded. |
| `licence_review.outcome` | `cleared`, `eval_only`, `excluded` | Result of the licence review. `cleared`: may be used for training. `eval_only`: may only be evaluated on. `excluded`: not used at all. |
| `licence_review.notes` | text | Why: what the licence says, what was checked, what is uncertain. |
| `licence_review.reviewed_at` | date | Day of the review, `YYYY-MM-DD`, quoted in YAML. |
| `use` | `train`, `eval_only` | What the pipeline may do with the source. `train` sources may go to any split; `eval_only` sources go only to the test split, so they shape neither the weights nor the calibrated thresholds. |
| `split_hint` | `test` or `null`, optional | `test` reserves the whole source for the test set, so the test set holds tools, payload families and applications absent from training (spec 10.4). Absent or `null` lets `split` decide. |
| `live_traffic` | bool | The source is traffic captured from real sites (spec 10.5). |
| `public_model` | bool | The source may train the public model shipped in packages. `false` for live traffic (spec 10.5.6) and for every eval-only source. |
| `storage` | text, live only | Where live data is kept: an encrypted volume on infrastructure the product owner controls (spec 10.5.4). |
| `max_age_days` | integer, live only | How long live data is kept, in days (spec 10.5.4). |

### Names, and where they differ from the brief

- `max_age_days` instead of `retention_days`: the naming conventions make
  `max_age_days` the one name for retention
  ([conventions](../../dev-docs/conventions.md#units-and-time)).
- `reviewed_at` holds a date, not an RFC 3339 timestamp: a licence review
  happens on a day, and a time of day would be false precision.
- `licence` keeps the spec's spelling (spec 2.3, 10.3).
- `attribution`, `paths`, `generator` and `targets` were added. The model
  card needs the attribution text; `paths` lets one repository be partly
  used (CRS tests, SecLists without its commix-derived lists); `generator`
  and `targets` pin the lab's tools and applications, so a recording can be
  reproduced and its licence reasoning checked.

## Rules the checker enforces

Besides the schema (types, enums, required and unknown keys):

1. Names are unique.
2. `live_traffic: true` requires `public_model: false`, `storage`,
   `max_age_days`, `origin: local` and `licence: private`.
3. `storage` and `max_age_days` appear only on live sources, and
   `licence: private` only on live sources.
4. `licence: unknown` requires `use: eval_only` (spec 10.3).
5. `use: train` requires review outcome `cleared`, so `eval_only` and
   `excluded` sources are never trained on.
6. `public_model: true` requires `use: train`.
7. Public sources have a `pin` and a `licence_url`; a GitHub source, and
   every GitHub `generator` or `target`, is pinned by a full commit SHA.
8. Public sources used for training have an `attribution`.
9. Local sources have no `pin` and no `paths` (pin their generator or
   targets instead).

## What the pipeline must enforce (W10)

The checker sees only the manifest. The pipeline must also:

- Read no source that is not in the manifest, and skip `excluded` sources
  entirely.
- Put `eval_only` sources in the test split only, and never use the test
  split for training, calibration or model selection (spec 10.4).
- Put `split_hint: test` sources in the test split only.
- Train the public model only on sources with `public_model: true`, and
  refuse to start such a run if a `live_traffic` source is among its inputs.
- Remove from the test split every record that also occurs in training
  (after normalisation): public lists copy from each other, and FuzzDB is
  held out while SecLists contains FuzzDB files (excluded through `paths`,
  but other copies may remain).
- Carry each record's source name and licence (spec 10.2, `ingest`), and
  write the `attribution` of every training source into the model card.
- Keep live data on its `storage` and delete it after `max_age_days`.

## Adding a source

1. Find the licence at the source itself: the repository's licence file
   and README at the commit you pin, or the dataset's own page. Mirrors do
   not count.
2. Add an entry with every required field. Pin a public source by full
   commit SHA (Git) or by release label plus, at ingest, `sha256`. Set
   `sha256: null`; `ingest` fills it in.
3. Decide the outcome with the procedure below and write the reasoning in
   `licence_review.notes`, including what you could not verify.
4. Run `scripts/check manifest`.
5. Open a pull request. A reviewer from team 2 checks the licence reading
   at the pinned version (plan risk "Live data leaks": every data pull
   request is reviewed). A new live source, or an outcome that depends on
   a judgement call, goes to the product owner first.

## Licence review procedure

Apply the first rule that matches:

1. **Live traffic** (`live_traffic: true`): `licence: private`, outcome
   `cleared` for the private model only, `public_model: false`. Data
   handling follows spec 10.5 and 12.2.
2. **No licence found, or terms unclear**: `licence: unknown`, outcome
   `eval_only` until cleared (spec 10.3). Clearing needs the licence in
   writing from the source.
3. **Terms that forbid our use** (no AI training, no commercial use, no
   derivatives), or a licence whose authors read training as making a
   derived work: `excluded` if we have no use for it even in evaluation,
   otherwise `eval_only`.
4. **Copyleft or share-alike** (GPL, AGPL, CC BY-SA, ODbL) for the data
   itself: `eval_only`. Whether a model trained on such data is a derived
   work is unsettled, and the public model is published under Apache-2.0;
   we stay on the safe side.
5. **Permissive** (MIT, BSD, Apache-2.0, PostgreSQL, ISC, CC BY, CC0,
   public domain): `cleared`, with `attribution` filled in. CC BY requires
   noting that the material was modified.
6. **Our own recordings and generated data** (`licence: own`): `cleared`,
   provided that any third-party text mixed in comes only from sources whose
   `use` is `train`. A recording made by running a third-party tool is our
   data: a program's licence governs the program, not the requests it sends,
   unless the output reproduces the program itself. Where the tool's authors
   claim a stricter reading (sqlmap), we follow it. The tool and the
   target applications go in `generator` and `targets`.

Aggregated collections (SecLists, PayloadsAllTheThings) are judged by their
own licence, but files named after a copyleft source are excluded through
`paths`.
