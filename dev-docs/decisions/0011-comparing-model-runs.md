# 0011 Comparing model runs: seeds, matched FPR, release threshold

Status: accepted by the team 2 lead (2026-12-16, issue #151). Owner: team 2.

## Context

Until now, a data or training change was judged by one training run
against the previous release's one run. The seed study in #151 measured
how far that can mislead:

- 4 runs each at the commits of general 0.5.0 and 0.6.0 (the release seed
  and three more) differ by 1.3 to 2.5 pp (standard deviation) in
  detection at matched false positive rates (Table B).
- One commit's runs span up to 5.6 pp at 3.1% FPR.
- The false positive rate at a run's own calibrated block threshold
  ranges from 0.5% to 5.6% between seeds of the same commit.
- Small classes swing more. cmdi at 3.1% FPR ranges from 23% to 65%.

The spread is the seed's alone. On the training host, a GPU run with
the same seed and the same data reproduces the training log exactly
(#151). So a retrain with the release seed cannot show this spread, and
only other seeds reveal it. The 1.7 pp gap between the 0.5.0 and 0.6.0
releases was inside it.

## Decision

1. **Seeds.** Every comparison that decides on a data, training or
   evaluation change uses at least 3 training runs per arm, each with its
   own seed (`train --seed`). The seeds are the same in every arm, and the
   release seed (`train.SEED`) is one of them.
2. **Matched FPR.** Arms are compared at matched benign false positive
   rates on the test split, using Table B of the model reports: the points
   3.10%, 3.38%, 4.27% and 5.82%, about 1% and about 0.09%, on the gate
   basis and with the probe sets removed. The detection rate at each run's
   own calibrated threshold is not a comparison: that threshold moves
   with the seed.
3. **Pairing.** Arms are paired by seed. The report gives each arm's mean
   and standard deviation, the per-seed differences, and their mean with a
   paired t value.
4. **Release threshold.** A new model is released only if the mean
   Table B detection moves by more than about 3 pp at the matched points
   against the current release, measured as in 1 to 3. A move of about 3 pp
   or less keeps the current release, unless the change fixes a defect
   that a probe, canary or contract check shows, such as the traversal or
   Referer probes, the benign canaries or a C6 check.
5. **Experiments stay experiments.** Extra-seed runs build no bundle and
   push no tag. Runs on the shared GPU are sequential, one job at a time.

## Consequences

- A comparison costs at least 6 training runs (about 13 minutes each on the
  training host's GPU) instead of 1. Experiments should target effects that
  are large against the noise, or the noise should be reduced first
  (`train --weights`, PR #154, under evaluation).
- With about 2 pp per run, 4 runs per arm resolve about 3 pp at 95%
  without pairing. Resolving 1 pp would need about 30 runs per arm, fewer
  if paired. A smaller effect is reported as "not resolved", not as a gain
  or a loss.
- Model reports (`dev-docs/models/`) for a release show the Table B mean
  and standard deviation over its arm, not one run.
- If the training variance drops (for example with weight averaging),
  the about 3 pp release threshold in rule 4 can be lowered by amending
  this record with the new measurement.
