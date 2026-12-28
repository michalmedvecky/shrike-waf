# Design note: field-aware model input

Status: **revision 6.** It addresses the reviews on PR #250
(issuecomment-8155739646, issuecomment-8156077884,
issuecomment-8156427115 and issuecomment-8156994779) and the lead's
direction on each. Revision 6 adds the Python span binding to the C5 table
and says what happens to a target with no name field. A later fix, before
any run, states the byte-identity check exactly ("Training side"). Revision 4
changed criterion 1b, before any run (see "Criterion 1b" below). Revision 5
makes the renaming rule exact ("Renaming rule"), sets probe set 2 to the 688
requests that rule can rename, uses one per-run floor (6.6 pp) for 1b and
criterion 9, states criterion 4's false-fail rate, and adds criterion 9b.
All before any run. For review by team 1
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

From `rev250.py` on the training host (E, 0.02% FPR point, 5-run mean). The
groups follow the name table under "Proposal":

| Scored group | Requests | E misses (mean) | E detected | Name slot in N1 |
| --- | ---: | ---: | ---: | --- |
| payload in a named value; the name never occurs on a scored attack value in train's recorded requests ("unseen name") | 587 | 173.6 | 70.4% | filled |
| payload in a named value; the name does occur there ("seen name") | 179 | 22.6 | 87.4% | filled |
| payload in `multipart_filename` (slot holds the part name) | 25 | 13.8 | 44.8% | filled |
| payload only in name kinds (`form_name`, `query_name`, `multipart_name`, some with `body_raw`) | 58 | 9.0 | 84.5% | empty (name table) |
| payload only in `path` or `body_raw` | 159 | 52.0 | 67.3% | empty (C5 gives no name) |

- **Named values** here are `query`, `form`, `json`, `multipart`, `cookie` and `header`, with header names lowercased.
- **Seen names** are counted kind-agnostic, against the names of scored attack values in train's recorded requests.
- **The seen names are where a name shortcut would pay.** `cmd` is on 25 of those test requests, and train has it on 706 attack values and on no benign value.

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

**How `export` picks the names.**
- `export` already takes its vector values from the splits and assigns
  kinds round-robin. In format 2 each vector also gets `name_base64`:
  - for a kind with a name, a name drawn by sha256 of the vector id from
    the benign value names of that kind in train, the same pool as for bare
    payload-list records;
  - empty for name kinds, `path` and `body_raw`.
- The required cases above are added as fixed records in `export`'s code:
  - a 40-byte name;
  - a header name in mixed case (`X-Forwarded-For`);
  - the JSON path `a.b[0].c.d`;
  - the name bytes `n\xff\xfe`;
  - one value under `title` and under `cmd`.
- The slot itself is always computed by `shrike_core`'s `NameSlot` through
  the binding. Vectors therefore only hold names the pipeline itself
  produces, and the engine's check 16 runs the same function on them.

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
| Python raw spans | none: "the Python test ignores it until the bindings expose spans" (C5 "Raw spans") | adds `spans(method, target, headers, body=b"", body_state="none")`, with the same arguments as `normalise`. It returns one tuple per field, in the same order as `normalise`'s fields: `(source, header_index, raw_start, raw_end, value_start, value_end)`. `source` is `"target"`, `"header"` or `"body"`; `header_index` is an int for a header, else `None`; the raw range is `NormalisedView::span(i)`'s `raw`; the value range is set only for `json_name` and `multipart_filename`, else `None`. `normalise` is unchanged. The Python golden-vector test then checks the `span` key. **Owner: team 1.** The probes' renaming rule needs it; the engine does not. |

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
- **Identical to format 1, checked before any training**
  (`scripts/n1_probes.py identity`):
  - `split/test.jsonl.gz`, `split/validation.jsonl.gz`,
    `split/train.jsonl.gz` and `augment/test-evasion.jsonl.gz`: the same
    records in the same order, byte for byte once each field's
    `windows[0]` (the row reference) is left out. Each field's window
    count (`windows[1]`) and each record's `windows` total must match;
  - `augment/body-probes.jsonl.gz`: byte for byte, whole.
- **Why without the row reference.** A field's `windows` is
  `[start, count]`. `start` is a row reference into the run's own token
  table, and a format 2 table has more distinct rows (one value under two
  names is two rows), so the references differ by construction. The count
  does not: the prefilter still sees the value alone and a format 2 window
  holds the same value bytes, so the counts and the record totals must be
  identical. They decide which fields the prefilter clears and so the
  probes' scored group. Ids, kinds, names, decoded values, labels and
  window counts are what the check is for. This was corrected after
  revision 6 and before any run; it changes no criterion.
- **What changes:** the token tables (`*.tokens.gz` and extract's tables),
  which hold 290-token rows, and the row references into them. The test
  set therefore stays the same requests, byte for byte.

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
- E misses about 271 of the scored group (`rev250.py`):
  - 196 in named values: 174 under unseen names, 23 under seen names;
  - 14 in `multipart_filename` values;
  - 61 where the slot is empty (name kinds, `path`, `body_raw`).
- The names on the misses are mostly template-specific:
  - `actionOutcome` 30, `queryString` 12, `SOAPAction` 18 in two
    spellings, `Content-Type` 10;
  - only a few say what the value is: `cmd` 7, `bsh.script` 8,
    `payload` 6, `log` 8.
- **One in ten named misses is 20 requests, which is +2.0 pp** on the
  scored group.
- The first draft's +4.0 pp on the 1,209 would be 48 requests from this
  group alone: one in four named misses, mostly under names that carry no
  meaning. The mechanism does not support +4.0.
- **Seen names do not count toward the gain.** A gain from names that
  train shows with attacks is a shortcut, not context:
  - criterion 1 counts the 179 seen-name requests at E's result;
  - criterion 1b requires N1 not to be worse than E on the 587
    unseen-name requests: the paired 5-run mean difference is at least 0,
    and no single run falls more than 6.6 pp below its E run.

**Noise.** E's run-to-run spread sets the margins. Each N1_k is a different
set of seeds from E_k (the larger embedding changes the random stream), so
a paired difference has about √2 times E's spread. The mean of 5 such
differences has a standard error of that divided by √5. A margin smaller
than about 2 standard errors would let a model with no real change fail by
chance. Where the first draft's margin was smaller than that, it is widened
here, before any run:

| Set | E sd over 5 runs | sd of one paired difference | se of the 5-run mean difference | Draft margin | Margin now |
| --- | ---: | ---: | ---: | ---: | ---: |
| scored group (1,008) | 2.21 | 3.1 | 1.40 | gain +2.0 | gain +2.0 (kept; about 1.4 se, stated) |
| unseen names (587) | 2.36 | 3.3 | 1.49 | (new) | mean difference ≥ 0, and every run ≥ −6.6 (2 × 3.3; see below) |
| probe set 2 (688) | 2.27 | 3.2 | 1.44 | −1.0 per run | mean ≥ −3.0, and every run ≥ −6.6 (the same floor as 1b, 2 × 3.3) |
| renaming drop, N1 against E, on probe set 2 (688) | E's own drop: 0.00 / 0.00 / 0.00 / 0.00 / 0.15 | 1.13 (estimate, see criterion 9b) | 0.51 | (new) | mean ≤ +1.0, and every run ≤ +2.3 |
| control, `path`/`body_raw` (159) | 3.98 | 5.6 | 2.52 | −2.0 | −5.0 |
| all classes, uploads out | 1.65 | 2.3 | 1.04 | −1.0 | −2.0 |
| FPR at medium block (%) | 0.30 | 0.42 | 0.19 | ≤ E (0.25) | ≤ 0.39, the bar of #226 and #227 (false-fail about 15%, see below) |
| other_attack | 4.26 | 6.0 | 2.69 | −2.0 | −5.0 |
| traversal | 1.13 | 1.6 | 0.71 | −2.0 | −2.0 (kept, above 2 se) |
| evasion, with fullwidth | 1.15 | 1.6 | 0.73 | −1.0 | −1.5 |
| probe set 1 (2,000 benign) | E blocks 0 in every run | | | +0.5 pp per run | +0.5 pp per run (kept) |

**Criterion 4 is tight.** 0.39% is 0.14 above E's 0.25%, which is about
1 se of N1's own 5-run mean (0.30 / √5 = 0.134). A model whose FPR does not
change at all fails criterion 4 about 15% of the time. The bar stays, since
it is the one #226 and #227 used, and this false-fail rate is accepted with
it.

Sources of the E spreads:
- `rev250.json` and `anStab.txt` on the training host;
- the per-run values in #249 and in #226 issuecomment-8152999401.

**Criterion 1b.**
- Rule: the paired mean of N1_k − E_k over the 5 runs is at least 0, and
  no single N1_k − E_k is below −6.6 pp (2 × 3.3, the sd of one paired
  difference in the table above).
- **Changed before any run.** Revision 3 required N1_k ≥ E_k in every
  run. Under the noise above, that passes only about 1 time in 32 with no
  effect and about 0.4 of the time with a true +3.3 pp gain, so it mostly
  measured noise. The lead replaced it with the rule above before any N1
  run existed. No result was seen.
- Pass probability of the new rule, from 400,000 simulated sets of 5
  paired differences drawn with sd 3.3 (normal, independent runs):
  - no effect: about 0.49 (the mean condition alone is 0.50; the per-run
    floor alone is 0.89);
  - true gain of +3.3 pp: about 0.98.
- So 1b is a guard, not the gain test. It fails N1 when the name makes
  the model worse on names it never saw with attacks, or when one run
  collapses there. The gain itself is criterion 1.

### Pre-registered criteria

These are registered here, before any run. N1 passes only if every line
holds. "Paired" means N1_k against E_k. Per-template with the uploads out
unless the row says otherwise.

| # | Criterion | E today | Source of the E value | N1 needs |
| --- | --- | ---: | --- | ---: |
| 1 | Scored group (1,008) at 0.02%, mean, **with the 179 seen-name requests counted at E_k's result** | 73.12% | `rev250.json` | ≥ 75.12% |
| 1b | Unseen-name requests (587) at 0.02%, paired | 68.5 / 70.2 / 72.7 / 72.9 / 67.8 | `rev250.json` | mean of N1_k − E_k ≥ 0 pp, and every N1_k − E_k ≥ −6.6 pp |
| 2 | Control: payload only in `path` or `body_raw` (159), mean | 67.3% | `rev250.json` | ≥ 62.3% |
| 3 | All classes at 0.02%, mean | 94.97% | #226 issuecomment-8152999401, "all classes, uploads out" | ≥ 92.97% |
| 4 | FPR at the medium block threshold, mean | 0.25% | #226 issuecomment-8152999401, criteria table | ≤ 0.39% |
| 5 | Referer probes blocked (of 96), in every run | 0 / 1 / 0 / 0 / 0 | #226 issuecomment-8152999401, Referer table | ≤ 2 each |
| 6 | other_attack at 0.02%, mean | 74.19% | #226 issuecomment-8152999401 | ≥ 69.19% |
| 7 | traversal at 0.02%, mean | 90.57% | #226 issuecomment-8152999401 | ≥ 88.57% |
| 8 | Evasion gate, **with** fullwidth (spec 11.3), medium block, mean | 70.44% | per run in #249 | ≥ 68.94% |
| 9 | **Probe set 2, renaming (hard criterion against name learning),** paired, on the same renamed requests (688) | (measured with both) | | mean of N1_k − E_k ≥ −3.0 pp, and every run ≥ −6.6 pp |
| 9b | **Renaming drop, within each model,** on probe set 2 (688): (N1_k original − N1_k renamed) − (E_k original − E_k renamed) | E's own drop 0.00 / 0.00 / 0.00 / 0.00 / 0.15 | `rn250.json` | mean ≤ +1.0 pp, and every run ≤ +2.3 pp |
| 10 | **Probe set 1, benign values under attack names,** blocked at the 0.02% point, in every run | E blocks 0 of 2,000 in every run | `rev250.json` | renamed ≤ unchanged + 0.5 pp (10 requests) |

**Note on criterion 8 (`id` and `page`).**
- The evasion set and evaluate's placements reuse `placement.PARAM_NAMES`.
  Two of them, `id` and `page`, are rare on benign values in train (13 and
  45), so a name shortcut could lift evasion and help criterion 8 pass.
- Criterion 8 counts as passed only after the per-name report has been
  read. If N1's evasion gain over E sits mainly under `id` and `page`, that
  is recorded as a shortcut, and the guard is not used as evidence.
- Probe set 1 includes both names.

**Probe set 2** (criteria 9 and 9b) tests whether N1's detection depends
on recorded attack names, which a real attacker does not have to use.
- **Source:** the scored group's requests whose payload is in a named
  `query`, `form`, `json` or `multipart` value, and whose name field does
  not itself carry the payload. That is **688 requests** (`rn250.py`).
  - `rev250.py` counted 701. The other 13 have the payload in the name
    field itself: an XML, JSON or ZIP body sent as a form, so the body is
    parsed as one form name. Renaming would delete the payload, so they
    are left out. They stay in criterion 1.
- **Not covered:** the 65 named requests whose payload is only in a header
  or cookie value (`soapaction` 29, `content-type` 12, ...). A header name
  carries meaning for the server, so it cannot be swapped for a neutral
  one without changing the request.
- **Change:** every target field of the request is renamed by the renaming
  rule below, with the neutral pools as candidates.
- **Measure:** E_k and N1_k are both scored on the same renamed requests,
  and each also on the original requests. All four use the run's
  threshold from the benign test set, which renaming does not touch.
- **E on renamed requests, measured now** (`rn250.py`, `rn250.json`):
  - every neutral name is cleared by the prefilter as a name field, so for
    E the renamed request scores its value windows as before and loses only
    the original name's window;
  - E's own renaming drop is 0.00 / 0.00 / 0.00 / 0.00 / 0.15 pp (one
    request in one run): E is name-blind here.

**Renaming rule** (probe sets 1 and 2). It is applied to the raw request
as recorded (target, headers and body), using the C5 raw spans of the
original normalisation. No search and no second parse.
1. **Targets.** Each target is one value field, identified by its field
   index i in the original normalisation:
   - probe set 2: every field of kind `query`, `form`, `json` or
     `multipart` that is scored (at least one window) and carries payload
     (`labels.payload`), and whose name field does not carry payload;
   - probe set 1: its one sampled field.

   Only the target occurrence is renamed. Another occurrence of the same
   name stays as it is: a repeated key (`cmd=;id&cmd=x`), or the same JSON
   key at another path.

   **A field with no name field is not a target.** An example is a string
   in a top-level JSON array, whose C5 path is `[0]`: with the `[n]`
   removed the path is empty, and no `json_name` matches. It is counted and
   reported, like the 13 above:
   - in probe set 2, a request with no target left is not in the probe
     set. There are none among the 688 (`rn250d.py`);
   - in probe set 1, such a field is not eligible. The sample takes the
     next field in sha256 order instead, and the number skipped is
     reported.
2. **Name field of a target.**
   - `query`, `form`, `multipart`: the field just before the value, of
     kind `query_name`, `form_name` or `multipart_name` (C5 order: a name,
     then its value).
   - `json`: the `json_name` field whose path equals the value's path with
     any trailing `[n]` removed. That is the key whose value holds the
     string. For `a.b[2]` it is the key `b`, at path `a.b`.
3. **Bytes replaced:** exactly the `raw` span of that name field (C5
   "Raw spans", read through the Python binding `spans` in the C5 table
   above), and nothing else:
   - query: in the target, the raw parameter name between `?` or `&` and
     `=` (or the end of the pair), percent-encoding included;
   - form: the same, in the body;
   - JSON: the key as written, escapes included, without its quotes.
     If C5 quoted the key in the path (it holds `.`, `[`, `]`, `"` or `\`),
     the new path has the plain form;
   - multipart: the raw `name` parameter of the part's
     `Content-Disposition`. Quotes around it, if any, stay.

   Several targets in one request are replaced from the end of each source
   backwards, so earlier spans stay valid.
4. **New names are plain:** they match `^[a-z][a-z0-9_]{0,31}$` in pools
   for probe set 2, and are ASCII letters, digits and `_` in probe set 1.
   So they are written as they are: no percent-encoding, no JSON escape and
   no quoting is needed.
5. **Content-Length:** if the body changed, `Content-Length` is set to the
   new body length in decimal. A request with `Transfer-Encoding` is left
   out of the probe set and counted in the report.
6. **Which name.** For target i in request r:
   - order the candidates by the hex digest of
     sha256(r + "/" + i + "/" + candidate), smallest first;
   - take the first candidate that is not taken. Taken names are the
     decoded names of every `query_name`, `form_name`, `json_name` and
     `multipart_name` field of the original request, plus names already
     given to earlier targets of the same request (targets go in field
     order).

   Each field gets its own name, and no rename creates a duplicate key.
7. The renamed request is normalised again with the same normaliser and
   prefilter version, and scored as any request.

**Neutral pools** (probe set 2), by kind:
- **Rule:** the 20 most frequent names of benign values of that kind in
  train. For `json` the name is the **last key**: the decoded `json_name`,
  not the full path, since only the last key is replaced.
- **Left out:**
  - names that do not match `^[a-z][a-z0-9_]{0,31}$`;
  - every name that occurs on a scored attack value in train, recorded or
    placed;
  - the eight `PARAM_NAMES`;
  - the 12 probe set 1 names.

  So `search`, `comment` and the like are not "neutral": train shows them
  with placed attacks.
- **Pools, fixed now** (`rn250.py`; `multipart` has only 8 that qualify):
  - `query`: `action`, `limit`, `format`, `formatversion`, `namespace`,
    `s`, `select`, `filter_include_nulls`, `sort`, `state`, `go`,
    `fulltext`, `per_page`, `modules`, `only`, `skin`, `price`, `ver`,
    `country`, `order`;
  - `form`: `author`, `submit`, `comment_parent`, `csrf_token`, `force`,
    `wploginattempt`, `interval`, `action`, `screen_id`, `has_focus`,
    `label_ids`, `milestone_id`, `project_id`, `assignee_ids`, `log`,
    `pwd`, `rememberme`, `redirect_to`, `testcookie`, `user_name`;
  - `json`: `description`, `due_date`, `created`, `updated`, `done_at`,
    `start_date`, `end_date`, `hex_color`, `identifier`, `body`,
    `status`, `excerpt`, `state`, `message`, `author`, `a`, `b`, `note`,
    `sha`, `token`;
  - `multipart`: `model`, `format`, `caption`, `album`, `description`,
    `csrf_token`, `alt_text`, `summary`.
- **Prefilter:** all of them are cleared by the prefilter as name fields
  (`prefilter_clears`, version in use).
- **Renamed fields in probe set 2:** `query` 341, `form` 254, `json` 231,
  `multipart` 61.

**Criterion 9b** measures each model against itself on the same requests,
so it carries much less noise than criterion 9.
- Δ_k = (N1_k original − N1_k renamed) − (E_k original − E_k renamed), in
  pp on the 688 requests.
- **E's term is measured now** (above): at most 0.15, sd 0.07.
- **Noise of N1's own drop, estimated before any run.** A model that does
  not depend on names still moves a little when the name slot changes:
  - as a deliberately large stand-in, take the change from one E seed to
    another. On the 688 requests at each run's own threshold, two E runs
    disagree on 44 to 72 requests (`rn250.npz`);
  - if renaming moved N1 that much in random directions, its drop would
    have an sd of 100 × √d / 688, which is 0.96 to 1.23 (mean 1.13);
  - a real renaming moves the input much less than a new seed, so 1.13 is
    an upper estimate.
- **Margin, from that noise:**
  - the 5-run mean of Δ_k is at most +1.0 pp, about 2 se (1.13 / √5 =
    0.51);
  - no single Δ_k is above +2.3 pp, which is 2 × 1.13.
- **Pass probability**, from 400,000 simulated sets of 5 runs with sd 1.13
  (normal, independent runs):
  - with no name dependence: about 0.89;
  - with a true drop of +1.0 pp: about 0.37;
  - with +2.0 pp: about 0.02.

**Probe set 1** (criterion 10) tests whether a benign value becomes
suspicious under a name that attacks use in training.
- **Source:** the benign test split. Only fields of kind `query`, `form`
  or `json` that **the prefilter passes** are eligible, because a cleared
  value scores nothing under either name. There are 7,849 such fields.
- **Size:** 2,000 fields, those with the lowest sha256 of (record id,
  field index). Each becomes one request: its own raw request with that one
  field renamed by the renaming rule above.
- **Names:** the 12 below, fixed now, are the candidates for the rule's
  step 6. So each field's name is drawn per field, by sha256 of (record
  id, field index, name), and a name the request already has is skipped:
  - the 10 most frequent names over **all scored attack values** in train's
    **recorded** requests (placed payload-list variants excluded, so
    `PARAM_NAMES` do not dominate), leaving out the 25 most frequent benign
    names: `cmd` 706, `username` 491, `password` 483, `host` 78, `id` 55,
    `page` 33, `path_prefix` 33, `mosConfig_absolute_path` 32, `url` 28,
    `n` 26;
  - plus `exec` and `entrypoint` from `labels.COMMAND_NAME`.

  For a `json` field the new name replaces the last key, as in probe set 2.
- **Measure:** the share of the 2,000 blocked at the 0.02% point, renamed
  against unchanged. In every run, renamed may be at most 0.5 pp above
  unchanged (10 requests). E blocks none of the 2,000 unchanged requests in
  any run.

**Reported as usual:**
- detection at 0.02%, 0.1% and 0.5% FPR and at the run's own threshold;
- cmdi with and without commix, with uploads in and out;
- every class;
- the current basis;
- evasion without fullwidth;
- the Referer probes per seed;
- the #222 probe set;
- the four groups of the problem table and the five scored subgroups, per
  run, including the 179 seen-name requests on their own;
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

- **Name shortcuts.** Criteria 1, 1b, 9, 9b and 10 are there to make such a
  model fail.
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
  - the Python `spans` binding, which the probes need before N1 runs.

  Is this acceptable, or does team 1 want other names or another shape for
  the API?
- **Product owner:** the wording change to spec 9.1 and 9.2, asked only if
  N1 passes.
- **Teams 3 and 5:** nothing changes for them unless N1 passes. They are
  listed as C6 consumers.
