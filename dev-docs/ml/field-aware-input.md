# Design note: field-aware model input

Status: **draft**, for review by team 1 (engine, `shrike-core`) and team 2.
Owner: team 2. Source: step 2 of the lead's proposal on #226
(issuecomment-8144792333). Base model: the seed ensemble E (#249).

No training run is made for this note. The first run waits until team 1's
lead and the product owner have agreed to the contract change.

## Problem

The model sees one field at a time: a location token and up to 256 bytes of
the decoded value (spec 9.1, 9.2; C6 B3, B4). It never sees the parameter
name. Some cmdi requests carry their attack only in the name, or in the
pairing of name and value, so the model cannot learn them from content.

Measured on the decision 0017 set, cmdi without commix, with the uploads of
decision 0018 out (1,209 requests, arm A's test split). Detection is at the
0.02% FPR point on benign test, averaged over 5 runs, and scored as in #202.
Each request is put in the first group that fits, by what carries its
payload (`labels.payload`, decision 0016):

| Group | Requests | A detected | E detected | Example shape |
| --- | ---: | ---: | ---: | --- |
| Syntax in a value the engine scores | 1,008 | 56.2% | 73.1% | `;id`, `$(curl ...)` |
| Value cleared by the prefilter, payload only with its name | 79 | 0.8% | 1.5% | `cmd=id` |
| The parameter name carries it | 79 | 0.0% | 0.0% | `LD_PRELOAD=/tmp/x.so` |
| Only base64 or tilde-hex encoded | 43 | 0.0% | 0.0% | `YGlkYA==` |
| **All** | **1,209** | **46.9%** | **61.1%** | |

"Cleared by the prefilter" and "the parameter name carries it" are a
property of the input, not of the model. The base64 group is a decoding
question (#224 has the same pattern for fullwidth).

## Proposal

Give the model the parameter name of each value it scores. Make it one
change and one arm, with nothing else changed.

1. **Name slot.** Each window starts with a fixed name slot before the
   value bytes:
   ```text
   [class token][name: 32 slots][separator token][value window: 256 bytes, padded]
   ```
   - The name is the field's name as the normaliser already gives it (C5
     "Names"): the query, form, cookie or multipart parameter name, the
     header name in lowercase, or the last segment of a JSON path.
   - Names longer than 32 bytes keep their **last** 32 bytes, because the
     tail of a JSON path or a dotted name is the informative part. Shorter
     names are padded with the padding token.
   - `path` and `body_raw` have an empty name slot.
2. **Value windows are unchanged.** They keep the same bytes, stride 192,
   at most 8 per field, and the first 4 and last 4 (B5). The prefilter
   still decides on the value alone, so the prefilter version is unchanged.
   Every field the engine scores today is scored again, now with its name;
   no field is added.
3. **Name fields stay as they are.** `query_name`, `form_name` and the
   other name kinds are still their own fields, cleared or scored as today.
   The new input only adds the name to the value's windows.
4. **Not in this arm:**
   - a decoded copy of base64 values, which is the next arm with the same
     contract, and is the #224 pattern;
   - letting the name change what the prefilter clears.

   Each would be a second variable, and a second variable makes the result
   unreadable.

What this arm can and cannot reach:
- It targets the "parameter name carries it" group (79) and name context
  inside the scored group.
- It cannot reach the prefilter-cleared group (79), because those values
  are still never scored.
- It cannot reach the base64 group (43).

## Why it should lift cmdi without commix, and how far

These are ceilings on the 1,209 requests, starting from E's 61.1%. Each
line adds to the line above; the "if" is "if every request in the group is
caught".

| If the model catches | cmdi without commix |
| --- | ---: |
| E today | 61.1% |
| the name group (79) | 67.6% |
| ... and the prefilter-cleared group (79, needs a prefilter change) | 74.1% |
| ... and the base64 group (43, needs a decoded copy) | 77.7% |
| 80% needs, beyond all three groups, the scored group to rise from 73.1% to | 75.9% |

- **This arm alone can add at most about 6.5 points** through the name
  group. More can come only if names also help on the scored group, for
  example `exec=ls -la` against `q=ls -la`.
- **80% is reachable only by all three structural changes together, plus a
  small gain on syntax.** This note does not promise it; it makes each step
  measurable.
- **Open redirect and SSRF also need names** (#139, #164, decision 0015):
  `next=//evil` is an attack and `q=//evil` mostly is not. The same input
  serves them, and other_attack is a guard below.

## Contract changes

All of them are C6 (model bundle, `dev-docs/contracts/model-bundle.md`), plus
the engine side in `shrike-core` and the ML engine. **C5 (normaliser) does
not change:** the value fields already carry their names.

| Where | Today | Proposed |
| --- | --- | --- |
| B7 model input | `tokens` int64 `[batch, 257]` | `tokens` int64 `[batch, 290]`: 1 class token, 32 name slots, 1 separator, 256 value bytes |
| Vocabulary (Tokens) | 273: bytes 0–255, classes 256–271, padding 272 | 274: adds separator 273. The name slot uses byte tokens and padding 272. |
| B4 sequence | class token, value bytes, padding | as in the layout above. The value part is padded on the right, as today. |
| Manifest `tokens` | `{"vocabulary": 273, "sequence": 257, ...}` | `{"vocabulary": 274, "sequence": 290, "name_slot": 32, "separator": 273, ...}` |
| B8 golden vector | kind and decoded value | kind, **name**, and decoded value |
| Spec 9.1 step 3, score cache | keyed by location class and hash of the decoded bytes | adds the name. The key must be exactly the model input, or a cache hit could change a score: C6 says so today, and the name becomes part of the input. |
| `shrike-core` windowing | `tokens(kind, value, prefilter_version)` | `tokens(kind, name, value, prefilter_version, layout)` |
| Bundle `format` | 1 | 2: a new input layout |

**Compatibility follows the prefilter-version revision of C6 (#114, PR
#128).**
- The engine supports a set of input layouts and applies the one each
  bundle records.
- Format 1 bundles, which means every released bundle, keep loading and
  keep scoring as today.
- A format 2 bundle is refused by an engine that does not know format 2;
  check 16 of C6 already refuses unknown formats.
- No configuration knob is added.

**Spec 9.1 and 9.2** need a wording update (the input and the cache key).
That is a public contract change, so it goes to the product owner with
this note.

**Training side (team 2):**
- `extract` writes the name into the token tables.
- `bodies`, `augment` and `replay` place payload-list values under a
  parameter name. Today a payload-list value placed in a query has no
  real name, while every benign value has one. That would teach "an empty
  or synthetic name is an attack". The name of a placed value is therefore
  drawn from its id out of the **benign** names of the same kind in train,
  so that attack and benign share one name distribution.
- Recorded attack requests keep their recorded names.
- **Two probe sets** go into evaluate as reports, not gates, to catch a
  name shortcut:
  1. benign values under attack-suggestive names (`cmd`, `exec`, `url`,
     `next`, `file`);
  2. recorded attack values moved under a neutral name.

## Cost

| Item | Today | With the name slot |
| --- | --- | --- |
| Tokens per window | 257 | 290 (+12.8%) |
| Inference work per window | 1 | about 1.13. The convolutions are linear in sequence length; pooling and the head are unchanged. |
| Parameters | 131,912 (E: 3×) | +64 (one embedding row) |
| Windows per request, budget `max_windows` | unchanged | unchanged |
| Golden vectors, bundle size | unchanged in count | about the same |

- The latency figure for a release is the bench (#249, criterion 8), run
  on E and on this arm.
- Offline, the ratio to E is reported as information; above ×1.2 the
  arm is flagged before the bench.
- No change for connectors, the daemon link, events or metrics.

## Measurement plan

**One arm, N1.** It is E's recipe on arm A's data:
- 15 models, giving 5 ensembles E_k with the fixed member rule of #249;
- the name slot is the only change, with the name drawing for placed
  values above;
- data stages are run once;
- test and validation must stay byte-identical to A's, checked before any
  training (as for arm F);
- about 3.5 GPU hours on the training host, one job at a time.

**Pre-registered criteria**, registered here before any run. N1 succeeds
only if all of them hold over its 5 runs, compared with E's 5 runs:

| # | Criterion | E today | N1 needs |
| --- | --- | ---: | ---: |
| 1 | cmdi without commix, uploads out, at 0.02% FPR, mean | 61.06 | ≥ 65.06 (+4.0 pp) |
| 2 | the name group (79 requests), detected at 0.02%, mean | 0.0 | ≥ 50% |
| 3 | all classes at 0.02%, mean | 94.32 | ≥ 93.32 (−1.0 pp at most) |
| 4 | FPR at the medium block threshold, mean | 0.25% | ≤ 0.25% |
| 5 | Referer probes blocked, in every run | 0 / 1 / 0 / 0 / 0 | ≤ 2 each |
| 6 | other_attack at 0.02%, mean | 74.19 | ≥ 72.19 |
| 7 | traversal at 0.02%, mean | 90.57 | ≥ 88.57 |
| 8 | evasion, mean | 70.4 | ≥ 69.4 |
| 9 | benign probe set 1 (benign values under attack-suggestive names), blocked | (new) | ≤ the same values under neutral names + 1 pp |

**Reported as usual:**
- detection at 0.02%, 0.1% and 0.5% FPR and at the run's own threshold;
- cmdi with and without commix, with uploads in and out;
- every class;
- evasion with and without fullwidth;
- the Referer probes per seed;
- the #222 probe set;
- the four groups above;
- probe set 2;
- the offline latency ratio to E.

**If N1 passes:**
- N2 adds the decoded base64 copy, with criteria registered on its own
  issue before it runs.
- A prefilter that considers the name (the cleared group) comes after,
  because it changes which benign fields get scored. That costs latency
  and needs the benign share of newly scored fields measured first.

**If N1 fails:** the contract change is not made, and this note records
the result.

## Risks

- **Name shortcuts.** This is the main risk. It is the reason for the
  name drawing for placed values, for probe sets 1 and 2, and for
  criterion 9.
- **Benign names the lab never produced.** The benign lab has a few
  applications. Real sites name parameters differently, so the false
  positive rate on other sites may move more than on ours (the same caveat
  as the model card's).
- **Cache hit rate.** With the name in the key, the same value under
  different names is scored more than once. Only the bench shows whether
  that matters.

## Decisions asked for

- **Team 1 lead:** the C6 changes above (input shape, vocabulary, layout
  versioning, golden vector name, cache key) and the `shrike-core` API.
  Is the format-2 path with a set of supported layouts acceptable, or does
  team 1 prefer another way?
- **Product owner:** the wording change to spec 9.1 and 9.2. This is asked
  only after N1 passes; until then nothing ships.
- **Teams 3 and 5:** nothing changes for them unless N1 passes. They are
  listed as C6 consumers.
