# Design note: field-aware model input

Status: **draft, revision 2.** It addresses the review on PR #250
(issuecomment-8155739646) and the lead's direction. For review by team 1
(`shrike-core`, the ML engine) and team 2. Owner: team 2. Source: step 2 of
the lead's proposal on #226 (issuecomment-8144792333). Base model: the seed
ensemble E (#249).

No training run is made for this note. The first run waits until team 1's
lead has agreed to the contract change below and the lead decides.

## Problem

The model sees one field at a time: a location token and up to 256 bytes of
the decoded value (spec 9.1, 9.2; C6 B3, B4). It never sees the parameter
name, so the same bytes score the same whether they arrive as `exec=...` or
as `title=...`.

Measured on the decision 0017 set, cmdi without commix, with the uploads of
decision 0018 out (1,209 requests, arm A's test split). Detection is at the
0.02% FPR point on benign test, averaged over 5 runs and scored as in #202.
Each request is put in the first group that fits, by what carries its
payload (`labels.payload`, decision 0016). Sources are `miss226.py` and
`miss226.json` on the training host, and the review's pass over the same
split.

| Group | Requests | A detected | E detected | What is in it |
| --- | ---: | ---: | ---: | --- |
| Syntax in a value the engine scores | 1,008 | 56.2% | 73.1% | command syntax in a scored value |
| The payload needs its parameter name; every field of the pair is cleared by the prefilter | 79 | 0.0% | 0.0% | 66 `LD_DEBUG=help` or `LD_DEBUG=files`; 13 `cmd=id`-style: `entrypoint=id` (6), `cmd=id` (6), `0=id` (1) |
| Value cleared by the prefilter (other) | 79 | 0.8% | 1.5% | short values with no name dependence |
| Only base64 or tilde-hex encoded | 43 | 0.0% | 0.0% | `YGlkYA==` |
| **All** | **1,209** | **46.9%** | **61.1%** | |

## What this arm targets

**Only the scored group: 1,008 requests, and of those the ones with a named
value.** The name gives context to values the engine already scores. An
example is `actionOutcome=...` or `bsh.script=...` beside the same bytes
in an anonymous field.

From `names250.py` on the training host (E, 0.02% FPR point, 5-run mean):

| Scored group | Requests | E misses (mean) | E detected | Name slot in N1 |
| --- | ---: | ---: | ---: | --- |
| a payload value with a name (query, form, JSON, multipart, cookie, header) | 766 | 196.2 | 74.4% | filled |
| payload only in `path` or `body_raw` | 242 | 74.8 | 69.1% | empty (C5 gives no name) |

**Out of N1's reach, stated openly:**
- **The 79 requests whose payload needs its name.** Every field of the
  pair is cleared by the prefilter, and N1 leaves the prefilter unchanged.
  - The 66 `LD_DEBUG` requests are already flagged by the structural rule
    R3 in detect mode (decision 0019, PR #233). Counting them toward N1
    would count them twice.
  - The 13 `cmd=id`-style requests need a prefilter that looks at the name.
    That is a **possible later arm (N3)**. It needs its own criteria and a
    measurement first of how many benign fields it would newly score
    (latency and FPR), and it is not part of N1.
- **The 79 other prefilter-cleared requests and the 43 encoded ones.** N2
  (a decoded copy of base64 values, the #224 pattern) and N3 are separate
  arms, each with criteria registered on its own issue before it runs.

**Ceilings from E's 61.06% on the 1,209,** if every request of the group
were caught (the review's corrected arithmetic):

| If caught | cmdi without commix |
| --- | ---: |
| E today | 61.06% |
| + the 79 name-dependent requests (not N1; R3 already flags 66) | 67.59% |
| + the 79 other prefilter-cleared requests (not N1) | 74.03% |
| + the 43 encoded requests (not N1) | 77.59% |
| 80% then also needs the scored group at | 76.0% |

N1 works only on the last line: the scored group, today at 73.1%. **The
80% gate is not promised.** It needs all three structural steps plus a gain
on the scored group.

## Proposal

One change in one arm: the model sees the field's name next to the value.

**Window, format 2** (290 tokens):
```text
index 0        class token (256 + location class), as today
index 1..32    name slot: padding (272) on the left, then the name bytes, right-aligned
index 33       separator token (273)
index 34..289  value window bytes (1 to 256), then padding (272) on the right, as today
```

**Why the name is right-aligned.** The last name byte sits next to the
separator, so the end of the name is 2 positions from the first value byte.
The model's receptive field is 91 tokens (kernel 7, dilations 1, 2, 4 and
8). With the name right-aligned, a name and value interaction reaches about
the first 85 value bytes. With right padding of the name it would reach only
the first 50 to 57.

**Pooling.** Global mean pooling now also averages over the 33 name and
separator positions, as it already averages over padding.

**The name bytes, exactly.** The engine (`shrike-core`) and `extract`
compute the same 32 bytes by calling one function:

| Field kind | Name slot content |
| --- | --- |
| `query`, `form`, `cookie`, `multipart` | The field's C5 name, the decoded parameter, cookie or part name, byte for byte. |
| `multipart_filename` | The C5 name, which is the part's `name` parameter (C5 "Names"). |
| `header` | The C5 name (the header name in its original case), **ASCII-lowercased** by `shrike-core` (`A`–`Z` to `a`–`z`, nothing else). |
| `json` | The C5 name, which is the full path such as `user.tags[0]`, byte for byte. No segment parsing: keys with `.` or `[` and array indexes need no rule. Right alignment keeps the last segment next to the separator. |
| `path`, `body_raw` | Empty (C5 gives no name). The slot is all padding. |
| `query_name`, `form_name`, `cookie_name`, `json_name`, `multipart_name` | **Empty.** The name is already the value these fields score, and repeating it would double it. |

- Names over 32 bytes keep their **last 32 bytes**, after lowercasing
  where it applies.
- Name bytes are used as they are, and non-UTF-8 bytes are allowed. C5
  already cuts names at 1,024 bytes.

**Unchanged:**
- value windows: bytes, stride 192, at most 8 per field, first 4 and
  last 4 (B5);
- the prefilter, which still decides on the value alone, so
  `prefilter_version` is unchanged;
- the set of fields scored. No field is added and no field is removed.

## Contract changes

C6 (`model-bundle.md`) and C5 (`normaliser.md`). The C5 normaliser
*output* does not change, because value fields already carry their names.
C5's windowing API and its Python binding do change.

**One axis: `format`.** C6 "Versioning and compatibility" already makes the
token layout and the model's inputs a `format` change, and lets an engine
support a set of formats. The engine therefore supports formats 1 and 2:
- format 1 bundles (every released bundle) load and score exactly as
  today;
- format 2 bundles use the layout above;
- there is no separate layout version and no configuration knob.

### C6, format-2 text

| Item | Format 1 (today) | Format 2 |
| --- | --- | --- |
| B4 sequence | 257 tokens: class token, value bytes, right padding | 290 tokens: class token, name slot (32, left-padded), separator 273, value bytes, right padding |
| B7 model input | `tokens` int64 `[batch, 257]`, ids 0 to 272 | `tokens` int64 `[batch, 290]`, ids 0 to 273. Output, opset and domain rules are unchanged. |
| Tokens section | vocabulary 273; padding 272 | vocabulary 274; padding 272; separator 273; the name slot uses byte tokens 0 to 255 and padding |
| B8 golden vector | `id`, `kind`, `label`, `value_base64`, `windows` | adds `name_base64`, the field's C5 name before truncation and lowercasing, at most 1,024 bytes decoded. It is required for every record; an empty string means an empty name. |
| Manifest `format` | `1` | `2` |
| Manifest `tokens` | `{"vocabulary": 273, "sequence": 257, "location_class_base": 256, "location_class_count": 16, "padding": 272, "location_classes": {...}}` | `{"vocabulary": 274, "sequence": 290, "location_class_base": 256, "location_class_count": 16, "padding": 272, "separator": 273, "name_slot": 32, "location_classes": {...}}` |
| `manifest.schema.json` | `format` const 1; `tokens` without `separator` and `name_slot` | `format` enum [1, 2]; `if format = 2 then tokens requires separator (const 273) and name_slot (const 32)`; format 1 forbids both |
| Load check 6 (`bundle.format`) | format is one the engine supports (1) | format is one the engine supports (1, 2) |
| Load check 10 (`bundle.tokens`) | `tokens` equals the token layout | `tokens` equals **the token layout of the bundle's format** |
| Load check 15 (`bundle.vectors`) | record schema | per format; format 2 records need `name_base64` |
| Load check 16 (`bundle.golden`) | windows and probabilities per record | the same, with each record's name |

**Golden vector records required in format 2,** beyond C6's 200 with
windows, so that check 16 covers the name code:
- a name longer than 32 bytes;
- a name kind (empty slot);
- `path` and `body_raw` (empty slot);
- a header name with upper-case letters;
- a JSON path with an array index and a key containing `.`;
- a name with bytes that are not UTF-8;
- the same value under two names whose scores differ.

**Score cache (spec 9.1 step 3).** The key becomes:
- the location class;
- the 32-byte name slot **after** truncation and lowercasing;
- the hash of the decoded value.

That is exactly the model input, as C6 requires today, so two names that
share their last 32 bytes share one entry, correctly.

### C5, format-2 text (windowing API and binding)

| Item | Today | Change |
| --- | --- | --- |
| `Window::tokens(LocationKind) -> [u16; 257]` | format 1 | kept for format 1. Adds `Window::tokens_v2(LocationKind, &NameSlot) -> [u16; 290]`. |
| `NameSlot` | none | new: `NameSlot::new(LocationKind, &[u8]) -> NameSlot`, the 32 bytes and length of the table above; one implementation, used by the engine and the binding |
| Constants | `SEQUENCE_LENGTH` 257, `VOCABULARY_SIZE` 273, `PADDING_TOKEN` 272 | kept as the format-1 values. Adds `SEQUENCE_LENGTH_V2` 290, `VOCABULARY_SIZE_V2` 274, `SEPARATOR_TOKEN` 273, `NAME_SLOT` 32, and `BUNDLE_FORMATS` (1, 2). |
| Python `tokens(kind, value, prefilter_version=...)` | lists of 257 ids | adds keyword arguments `name=b""` and `format=1`. With `format=2` it returns lists of 290 ids. The default is unchanged. |
| Python constants | as Rust | as Rust, plus `name_slot(kind, name) -> bytes` for tests |
| `testdata/windowing` | format 1 vectors | adds format-2 vectors covering every row of the name table |

The names above are proposals. Team 1 owns `shrike-core` and may prefer
others; the behaviour is what this note fixes.

**Spec 9.1 and 9.2** need a wording update (the input and the cache key).
That is a public contract change, so it goes to the product owner, and only
if N1 passes.

## Training side, and what stays byte-identical

- **Recorded requests** keep their recorded names.
- **Placed payload-list values** in augment's variants, in the evasion set
  and in evaluate's test placements already carry names from
  `placement.PARAM_NAMES` (`q`, `id`, `search`, `name`, `comment`, `page`,
  `file`, `redirect`). That code is **not changed**, so the evasion set
  and evaluate's placements stay byte-identical.
- **Bare payload-list records** (`payload_fields` set, one field with an
  empty name) are given a name **only in `extract`'s token tables**:
  - the name is drawn from the record id, by sha256, out of the 200 most
    frequent benign value names of the same kind in train;
  - it is deterministic;
  - it applies to train and validation token tables only. The records
    themselves are not changed.
- **Byte-identical, checked before any training:**
  - `split/test.jsonl.gz`;
  - `split/validation.jsonl.gz`;
  - `split/train.jsonl.gz`;
  - `augment/test-evasion.*`;
  - `augment/body-probes.jsonl.gz`.
- **What changes:** the token tables (`*.tokens.gz` and extract's tables),
  which hold 290-token rows. The test set therefore stays the same
  requests, byte for byte.

## Cost

| Item | Today | Format 2 |
| --- | --- | --- |
| Tokens per window | 257 | 290 (+12.8%) |
| Inference work per window | 1 | about 1.13. The convolutions are linear in length; pooling and the head are unchanged. |
| Parameters, one model | 131,912 | 131,976 (+64: one embedding row of width 64) |
| Parameters, E (three models) | 3 × 131,912 | 3 × 131,976 (+192) |
| Windows per request, `max_windows` | unchanged | unchanged |
| Bundle size | about the same | about the same |

- The release figure for latency is the bench (#249, criterion 8), run
  on E and on N1.
- Offline, the ratio to E is reported as information. Above ×1.2 the arm
  is flagged before the bench.
- No change for connectors, the daemon link, events or metrics.

## Measurement plan: arm N1

**Setup.** N1 is E's recipe on arm A's data:
- 15 models, giving 5 ensembles E_k with the fixed member rule of #249;
- format 2 is the only change;
- data stages are run once, and the byte-identical list above is checked
  before any training;
- about 3.5 GPU hours on the training host, one job at a time.

**How each run is compared.** Each N1 run is compared with the matching E
run: N1_k with E_k.
- Detection is at the 0.02% FPR point on the benign test set of that run
  (`int(0.0002 × 16,852)` = 3 false blocks allowed).
- Values are per-template with the uploads out (the gate basis, as in
  #249), unless a row says otherwise.

**The primary bar, derived from the mechanism:**
- E misses about 271 of the scored group. Of those, 196 have a named
  value where N1 can add context. The other 75 are in `path` or
  `body_raw`, where the slot is empty.
- The names on those misses are mostly template-specific:
  - `actionOutcome` 30, `queryString` 12, `SOAPAction` 18 in two
    spellings, `Content-Type` 10;
  - only a few say what the value is: `cmd` 7, `bsh.script` 8,
    `payload` 6, `log` 8.
- A gain counts only if it survives criterion 9 (renaming), so memorised
  template names do not count.
- One in ten named misses is 20 requests, which is **+2.0 pp** on the
  scored group. The first draft's +4.0 pp on the 1,209 would need about 40
  more requests from this group alone: one in five named misses, mostly
  under names that carry no meaning. **The mechanism does not support
  +4.0, so the bar is +2.0 on the scored group.**

### Pre-registered criteria

These are registered here, before any run. N1 passes only if every line
holds.

| # | Criterion | E today | Source of the E value | N1 needs |
| --- | --- | ---: | --- | ---: |
| 1 | Scored group (1,008), detected at 0.02%, mean | 73.1% | `miss226.json` | ≥ 75.1% |
| 2 | Control: payload only in `path` or `body_raw` (242), mean | 69.1% | `names250.py` | ≥ 67.1% |
| 3 | All classes, per-template, uploads out, at 0.02%, mean | 94.97% | #226 issuecomment-8152999401, "all classes, uploads out" | ≥ 93.97% |
| 4 | FPR at the medium block threshold, mean | 0.25% | #226 issuecomment-8152999401, criteria table | ≤ 0.25% |
| 5 | Referer probes blocked (of 96), in every run | 0 / 1 / 0 / 0 / 0 | #226 issuecomment-8152999401, Referer table | ≤ 2 each |
| 6 | other_attack at 0.02%, mean | 74.19% | #226 issuecomment-8152999401 | ≥ 72.19% |
| 7 | traversal at 0.02%, mean | 90.57% | #226 issuecomment-8152999401 | ≥ 88.57% |
| 8 | Evasion gate, **with** fullwidth (spec 11.3), medium block, mean | 70.4% | #226 issuecomment-8152999401; per run in #249 | ≥ 69.4% |
| 9 | **Probe set 2, renaming (hard criterion against name learning),** in every run | E_k on the same set | measured with N1 (E is name-blind) | ≥ E_k − 1.0 pp |
| 10 | **Probe set 1, benign values under attack names,** blocked at the 0.02% point, in every run | (new) | measured with N1 | ≤ the same requests unchanged + 0.5 pp |

**Probe set 2** (criterion 9) tests whether N1's detection depends on
recorded attack names, which a real attacker does not have to use.
- **Source:** the scored group's requests whose payload is in a named
  `query`, `form`, `json` or `multipart` value. That is **701 requests**
  (`cnt250.py` on the training host).
- **Change:** each payload-carrying value field's name is replaced by a
  neutral name, drawn by sha256 of the request id out of the 20 most
  frequent benign value names of the same kind in train (`title`,
  `description`, `search`, `comment`, ...). For `json`, the last key is
  replaced. Nothing else in the request changes.
- **Measure:** N1_k's detection at the 0.02% point on the renamed set must
  be at least E_k's on the same set minus 1.0 pp. Because E is
  name-blind, that is E_k on the original requests. If N1 has learned
  attack names rather than values, it drops below E here.

**Probe set 1** (criterion 10) tests whether a benign value becomes
suspicious under a name that attacks use in training.
- **Source:** the benign test split. Only fields of kind `query`, `form`
  or `json` that **the prefilter passes** are eligible, because a cleared
  value scores nothing under either name. There are 7,849 such fields.
- **Size:** 2,000 fields, those with the lowest sha256 of (record id,
  field index). Each becomes one request: its own request with that one
  field renamed.
- **Names:** 12, fixed now. Each field gets one, drawn by sha256 of its
  record id:
  - the 10 most frequent names on attack values in train that are not
    among the 25 most frequent benign names (counted on arm A's train
    split by `names250.py`): `cmd`, `username`, `password`, `host`,
    `id`, `page`, `path_prefix`, `mosConfig_absolute_path`, `url`, `n`;
  - plus `exec` and `entrypoint` from `labels.COMMAND_NAME`.
- **Measure:** the share of the 2,000 blocked at the 0.02% point, renamed
  against unchanged. In every run, renamed may be at most 0.5 pp above
  unchanged (10 requests).

**Reported as usual:**
- detection at 0.02%, 0.1% and 0.5% FPR and at the run's own threshold;
- cmdi with and without commix, with uploads in and out;
- every class;
- the current basis;
- evasion without fullwidth;
- the Referer probes per seed;
- the #222 probe set;
- the four groups of the problem table, per run;
- detection on evaluate's placed test values per `PARAM_NAMES` name (a
  placement-name check);
- the offline latency ratio to E.

**Outcomes:**
- **If N1 passes,** N2 (a decoded base64 copy) and N3 (a name-aware
  prefilter) get their own issues, with criteria registered before they
  run.
- **If N1 fails,** the contract change is not made, and this note records
  the result.

## Risks

- **Name shortcuts.** Criteria 9 and 10 are there to make such a model
  fail.
  - Train's attack names are concentrated: `cmd` alone is on 706 attack
    values.
  - The `PARAM_NAMES` placements share eight names between train variants
    and test placements. The per-name report shows whether N1 leans on
    them.
- **Benign names the lab never produced.** The benign lab has a few
  applications. Real sites name parameters differently, so the FPR on other
  sites may move more than on ours (the model card's caveat).
- **Cache hit rate.** The same value under different names is scored more
  than once. Only the bench shows whether that matters.

## Decisions asked for

- **Team 1 lead:** the C6 and C5 changes above:
  - format 2;
  - the schema and load checks 6, 10, 15 and 16;
  - `name_base64` in golden vectors;
  - the cache key;
  - `NameSlot` and `tokens_v2`, and the binding arguments.

  Is this acceptable, or does team 1 want other names or another shape for
  the API?
- **Product owner:** the wording change to spec 9.1 and 9.2, asked only if
  N1 passes.
- **Teams 3 and 5:** nothing changes for them unless N1 passes. They are
  listed as C6 consumers.
