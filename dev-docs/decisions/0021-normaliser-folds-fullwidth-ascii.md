# 0021 The normaliser folds fullwidth ASCII

Status: **proposed** (PR to be linked). It becomes accepted when the PR
merges with the approvals that contract C5 requires for an output change:
the team 2 lead (models must be retrained) and the architect (spec 3.2
rule 3). The lead directed the change on the evidence of #274.
Owner: team 1 (normaliser, C5). Consumer: team 2 (ML engine, training).

## Context

Release gate G5 requires at least 70% detection on the evasion subset in
every run (spec 11, 10.4). The #274 options memo reports, for HN1 (#270):

- G5 is 67.3–71.5% per run; four of five runs fail.
- **Fullwidth is about 28% of the evasion file and is detected at
  0.0–0.3% in every run.** With it at zero, G5 cannot exceed about 72%,
  so every run needs about 97% on the rest.
- The cause is not the model. The normaliser keeps fullwidth forms as
  bytes (spec 3.2 rule 3), so `＜ｓｃｒｉｐｔ＞` reaches the model as
  three-byte sequences it has never seen. Training on the transform is not
  allowed: spec 10.4 holds evasion transforms out of training (#274 arm
  G5-b).
- Applications do fold these forms. NFKC normalisation, or a best-fit
  conversion to a legacy code page (Windows, .NET, Java), turns `＜` into
  `<` after the WAF has looked. So the fullwidth payload is a real attack,
  and today the engines cannot see it.

## Decision

1. **The normaliser folds fullwidth ASCII**: U+FF01 to U+FF5E become
   U+0021 to U+007E, and U+3000 (ideographic space) becomes a space. This
   applies to every location kind, names included, as step 4 of decoding in
   contract C5.
2. **Fullwidth only, not full NFKC.**
   - NFKC also rewrites ligatures, superscripts, circled forms, halfwidth
     katakana, Hangul jamo and much more. It needs Unicode tables that
     change between Unicode versions, which would have to be pinned in the
     Rust code and the Python bindings alike.
   - It changes benign text in many scripts, with an unmeasured
     false-positive effect.
   - Fullwidth ASCII is one fixed, contiguous range with a one-to-one
     mapping, and it is the form the evasion data and real payload lists
     use.
   - A wider fold needs its own decision and its own measurement.
3. **After percent-decoding, once.**
   - Fullwidth payloads arrive percent-encoded (`%EF%BC%9C`), so folding
     must follow decoding.
   - Folding runs once, after the last round. An escape that folding
     produces (`％２７` → `%27`) is not decoded, and `partial_parse` does
     not count it. A backend that folds after decoding reads `%27` too.
   - A fullwidth `＋` folds to `+`, after the plus-to-space step, so it
     stays `+`.
4. **Raw bytes are unchanged.** Spans, redaction and events keep what was
   sent; only `decoded` and names change.
5. `NORMALISER_VERSION` goes from 2 to 3, and every model bundle must be
   retrained (spec 9.3).

## Consequences

- **G5 is reported twice for every run from now on:** with the fullwidth
  cases and without them.
  - The 70% target stays unchanged and applies to the figure with the
    fullwidth cases.
  - The figure without them keeps measuring the model's own
    generalisation on the other held-out transforms (#274: overlong
    UTF-8, HTML entities). With fullwidth in, part of the gate now
    measures the normaliser.
- **Every bundle trained on version 2 is refused** by an engine at version
  3, including HN1 and earlier arms. No released bundle exists yet
  (`packaging/model.lock` is empty), so nothing installed breaks. Team 2
  retrains on version 3 before the next gate run.
- **Benign fullwidth text is folded too,** for example CJK input with
  fullwidth punctuation or digits. Its false-positive effect is unmeasured
  until team 2's next run, which reports FPR on the benign sets as usual.
- **Rules see the folded value as well:** R2 now reads `ｓｈｅｌｌ．ｐｈｐ`
  as `shell.php`. A fullwidth name that folds to an existing ASCII name
  repeats it and sets `partial_parse`.
- **Spec 3.2 rule 3 gains an exception** ("except fullwidth ASCII,
  decision 0021"). Contract C5 records the step and the version.
