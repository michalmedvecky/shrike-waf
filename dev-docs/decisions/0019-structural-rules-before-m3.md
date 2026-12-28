# 0019 Structural rules beside the model before M3

Status: **accepted** (lead decision, 2026-12-28). The product owner
delegated it on 2026-12-28 and approved committing this record; the
approval note in decision 0018 covers both records. It unblocks #202.
Owners: team 1 (engine interface, placement) and team 2 (the rules and
their measurement). PR #230.

## Context

The spec places rule-based engines at M3 (section 2 table, 15.2). Three
attack shapes depend on structure that the ML engine's input does not
carry. The model input has no parameter names and does not read
multipart file contents.

Measured on arm A's test set, 5 seeds, at 0.02% FPR (#202):

| Shape | Rule's attack hits | Model alone | Model or rule, all classes |
| --- | ---: | --- | ---: |
| Open redirect and SSRF in redirect or fetch parameters (R1) | 88, nearly all other_attack | other_attack 59.8% | 90.4% → 90.6% |
| Server-side script file name in an upload (R2) | 294, 271 of them cmdi | 2.9% of the 238 cmdi script-name uploads (4.0% with lab-host `Referer`/`Origin` ignored, as in 0011) | 90.4% → 91.2% |
| Loader variable as a parameter name (R3) | 67 (66 `LD_DEBUG`, 1 `PHPRC`) | cmdi without commix 39.8% | 90.4% → 90.6% |

- On decision 0015's own sets and seeds, R1 (the recommended variant)
  adds +0.18 pp to the primary metric. 0015's measured variant C added
  +0.19 pp.
- No rule flags a single benign request in any split, including every
  hard-negative family.
  - Our benign data barely holds the fields these rules look at, so the
    zeros say little about real false-positive rates.
  - Above all, no benign request uploads a script (0 of 2,299 benign
    multipart file names).

These are fixed facts about a request, not patterns to learn. A rule is
cheap, explainable, and does not vary by seed.

## Decision

1. **Three rules, in one rule engine behind the engine interface.**
   Teams 1 and 2 settle the placement on #202. The default is its own
   engine, so the ML engine stays a model.
   - **R1 redirect/fetch:** the recommended variant of decision 0015.
   - **R2 script upload:** a multipart file part or file-name parameter
     whose file name is a server-side script's (`labels.SCRIPT_FILE`,
     `labels.FILE_NAME`, the lists of 0016 and 0018).
   - **R3 loader variable:** a query, form or JSON parameter name
     starting with `LD_` or `DYLD_`, or in the fixed 28-name list
     measured on #202.
     - The list is matched in exact case. `labels.PAYLOAD_NAME`, a
       frozen 0016 rule, is left unchanged: it matches `LD_*` and six
       names, ignoring case, plus an argument pattern (`-x`, `--opt`)
       that is not part of R3.
     - A test checks that R3 matches every loader name that
       `PAYLOAD_NAME` matches, in its upper-case form.
     - Any change to `PAYLOAD_NAME` itself goes through 0016 rule 6,
       and its effect on the counts is reported.
     - `PATH`, `ENV`, `HOME`, `IFS`, `SHELL` and `TERM` stay out as
       ordinary parameter names.
2. **Detect first, as decision 0015 requires.** Every rule ships in
   detect mode. It emits `would_block` with the rule's name, the
   parameter name and the kind.
   - A rule moves to block by its own PR, after a review of its
     detect-mode events.
   - For R1 the promotion follows 0015: per parameter name, after 1,000
     requests and a review.
   - For R2 and R3 the PR names the deployments and the request counts
     it reviewed.
   - This supersedes nothing in 0015; it extends 0015's process to R2
     and R3.
3. **Each verdict names its rule,** never the model.
4. **Measured before it ships.** Team 2 measures every rule on:
   - every benign split (train, validation, test, every hard-negative
     family);
   - the attack test set, on both bases.

   A rule ships only if it flags no benign request in any split, or if
   each one it flags is listed and accepted in the PR.
5. **Kept out of every model metric.** As in 0015, the spec 11.3 model
   gates and decision 0011 are measured on the model alone. Each rule's
   hits and false positives are reported separately, and with the model
   combined. R2's hits are reported on the `upload` line of 0018, and
   separately where they fall in gated classes.
6. **No new configuration knob.** Detect-first makes a per-rule switch
   unnecessary for now. One can be added with a written reason when a
   rule moves to block.

## Consequences

- #202 is unblocked. The re-measurement it asked for is done
  (issuecomment-8146667322).
- The rule engine is small and fixed. A fourth rule needs a new decision.
- Until a rule is promoted, it blocks nothing. Its value is the
  detect-mode signal and the false-positive evidence that promotion
  needs.
- At M3 these rules move into the spec's rule-based engine, or are
  replaced by it.
