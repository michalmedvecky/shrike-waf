# 0011 Comparing model runs: seeds, matched FPR, release condition

Status: rules 1, 2, 3, 5 and 6 accepted by the team 2 lead (2026-12-16,
issue #151). Rules 4 and 7 accepted by the lead under the product owner's
standing mandate for P4 (2026-12-17, [comment on
#155](https://github.com/michalmedvecky/shrike-waf/pull/155#issuecomment-7805000855)).
They decide releases, and release gates belong to the spec (AGENTS.md; spec
14: "The gate is not lowered silently"): rule 4 only adds a condition, and
rule 7 measures the existing 1 pp gate on seed means without lowering it.
Owner: team 2.

## Context

Until now, a data or training change was judged by one training run
against the previous model's one run. The seed study in #151 measured how
far that can mislead. It compared 4 runs each (the release seed and three
more) at the source commits of general 0.5.0 and 0.6.0:

- The runs of one commit differ by 1.3 to 2.5 pp (standard deviation) in
  detection at matched false positive rates (Table B), and by up to 5.6 pp
  at 3.1% FPR.
- The FPR at a run's own calibrated block threshold ranges from 0.5% to
  5.6% between seeds of 0.5.0, and from 2.7% to 5.8% for 0.6.0.
- Small classes swing more: cmdi at 3.1% FPR ranges from 23% to 65%.
- Probes and canaries swing too: 22 to 36 of 36 traversal probes blocked,
  and 0 to 20 canaries blocked.

The 1.7 pp gap between the 0.5.0 and 0.6.0 release runs was inside that
spread.

The spread is the seed's alone. A GPU run with the same seed and the same
data reproduces the training log exactly (#151, #154), so a retrain with
the release seed cannot show it. That was shown on the training host's
GPU, driver and torch stack only. Check it again whenever any of them
changes, because the pairing in rule 3 relies on it.

Words used here:
- **Released** means shipped as `builtin:general` (W13).
- A `model/general-0.x` tag only marks a trained candidate's source
  commit. It is not a release.

## Decision

1. **Seeds.**
   - A change that retrains (data, augmentation, training) is compared with
     its own training runs, each with its own seed (`train --seed`).
   - The seeds are the same in every arm, and the release seed
     (`train.SEED`) is one of them.
   - A release decision (rule 4) needs at least 4 seeds per arm.
     Exploratory experiments may use 3, and their result is reported as
     exploratory.
   - A change to evaluation alone does not retrain. It re-evaluates the
     existing runs and needs no new seeds.
2. **Matched FPR.** Arms are compared at matched benign false positive
   rates on the test split (Table B of the model reports).
   - **Fixed points:** exactly 3.10%, 3.38% and 1.00% (primary), and
     4.27%, 5.82% and 0.10% (secondary). Most were past models' operating
     points. They are fixed from now on, so later reports stay comparable.
   - **Matched:** a run's value at a point is its detection at the
     threshold that gives the highest achieved FPR at or below the target.
     The point is unmatched for that run if the achieved FPR is below 80%
     of the target (2.48% for 3.10%, 0.80% for 1.00%). The tolerance is
     relative, so it means the same at the low points as at the high ones.
   - **Basis:** whatever the merged evaluator defines at the time of the
     comparison, named by its report version: the commit recorded in the
     evaluate stage's `stage.json`, from a clean tree (the report has no
     version field of its own). It is applied on the gate basis with
     every lab-host `Referer` and `Origin` ignored (until #135). The
     "without browser-header probes" basis is reported beside it. Both arms are evaluated with the same
     evaluator; a run evaluated earlier is evaluated again. The rule does
     not depend on any one change to the evaluator.
   - Detection at each run's own calibrated threshold is not a
     comparison: that threshold moves with the seed.
3. **Pairing.** Arms are paired by seed. The report gives each arm's mean
   and standard deviation, the per-seed differences, their mean, and a
   paired t value.
4. **Release condition.** A candidate is released only if it **improves**
   on the current release's arm by at least 3.0 pp on the primary metric,
   measured as in rules 1 to 3 with at least 4 seeds per arm.
   - **Primary metric:** computed per seed, then across seeds. For each
     seed, the run's primary value is the mean of its detection at 3.10%,
     3.38% and 1.00% (rule 2). The arm difference for that seed is the
     candidate's value minus the release's. The primary metric is the
     mean of those per-seed differences.
   - **Unmatched points:** if any run of either arm is unmatched at any
     primary point, the comparison is **not comparable**. The point is not
     dropped and no value is imputed. The report says which run and point.
     - The usual cause is a score tie in one seed, which makes the
       achieved FPR jump past the target. That seed is repeated once in
       both arms with a new seed.
     - If ties persist after that repeat, the arm is judged on its
       comparable seeds only, paired as in rule 3. At least 4 comparable
       seeds are required; with fewer, the arm stays not comparable.
   - **Secondary:** 4.27%, 5.82% and 0.10% are reported, not used for the
     decision. At 0.10% the FPR rests on 8 to 17 benign requests.
   - **Exception:** a fix shown by a probe, canary or contract check (the
     traversal or Referer probes, the benign canaries, a C6 check) may be
     released without the 3.0 pp improvement. It counts only if the fix
     holds in every seed of the arm, against the current release's seeds,
     and the primary metric does not drop by more than 1 pp. That bound is
     a point estimate on a metric whose standard error is itself about
     1 pp with 4 seeds, so it stops clear regressions, not small ones.
5. **Spec 11.3 is unchanged.** Rule 4 is an extra condition on top of every
   11.3 gate and never replaces one. A model that fails 11.3 is not
   shipped as passing, whatever Table B shows (spec 14 covers shipping in
   detect mode).
6. **Experiments stay experiments.** Extra-seed runs build no bundle and
   push no tag. Runs on the shared GPU are sequential, one job at a time.
7. **The 11.3 regression gate.**
   - Spec 11.3 allows at most 1 pp of regression against the previous
     released model at an equal FPR. C6 records it as
     `previous.detection_rate_delta`.
   - With a seed spread of about 2 pp per run, a single-run difference of
     1 pp is noise, and 4 seeds per arm cannot resolve 1 pp either: they
     resolve about 3 pp.
   - That gate and that field are therefore measured on the seed means of
     the two arms (rules 1 to 3, primary metric), not on the release seed's
     run alone. Reports state the seed spread beside it.

## Consequences

- A comparison costs at least 8 training runs for a release decision, at
  about 13 minutes each on the training host's GPU. An exploratory one
  costs at least 6. Experiments should target effects that are large
  against the noise, or the noise should be reduced first.
- **Reducing the noise:** end-of-run weight averaging and best-validation
  epoch selection were tried in #154 and rejected.
  - Averaging the last 5 epochs changed nothing: the one-cycle schedule
    anneals the learning rate to about 1e-8, so those epochs are one model.
  - The epoch with the lowest validation loss was epoch 3, which does not
    calibrate.
  - The next candidate is an averaging phase at a constant learning rate,
    or removing the shortcuts seeds pick up or miss (#146, #153).
- **What the seeds can resolve:** with about 2 pp per run, 4 runs per arm
  resolve about 3 pp at 95% (2.8 pp with z, 3.5 pp with t(6)) without
  pairing. 3 runs per arm resolve about 4.5 pp. Resolving 1 pp needs about
  30 runs per arm, fewer if paired. A smaller effect is reported as "not
  resolved", not as a gain or a loss.
- Model reports (`dev-docs/models/`) for a candidate show the Table B mean
  and standard deviation over its arm, not one run.
- If the training variance drops, the 3.0 pp in rule 4 can be lowered by
  amending this record with the new measurement.
