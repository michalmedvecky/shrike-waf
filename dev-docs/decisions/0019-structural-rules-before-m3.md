# 0019 Structural rules beside the model before M3

Status: **accepted** (lead decision, 2026-12-28). The product owner
delegated it: on 2026-12-28 they asked the teams to work independently
towards the goals. It unblocks #202. Owners: team 1 (engine interface,
placement) and team 2 (the rules and their measurement).

## Context

The spec places rule-based engines at M3 (section 2 table, 15.2). Three
attack shapes depend on structure that the ML engine's input does not
carry. The model input has no parameter names and does not read
multipart file contents:

| Shape | Where measured | Model today |
| --- | --- | --- |
| Open redirect and SSRF in redirect or fetch parameters | decision 0015, #139 | the recommended rule adds +0.19 pp overall, about 95 of 171 requests |
| Server-side script file name in an upload | #226, decision 0018 | 6.9% at 0.02% FPR |
| Loader variables as parameter names (`LD_PRELOAD`, `LD_DEBUG`, …) | #226 | 2.9% at 0.02% FPR, 77 requests |

These are fixed facts about a request, not patterns to learn. A rule is
cheaper, explainable, and does not vary by seed.

## Decision

1. **Three rules, in one rule engine behind the engine interface.**
   Teams 1 and 2 settle the placement on #202. The default is its own
   engine, so the ML engine stays a model.
   - **R1 redirect/fetch:** the recommended variant of decision 0015.
   - **R2 script upload:** a multipart file part or file parameter whose
     file name ends in a server-side script extension. The list is the
     one 0016 and 0018 use.
   - **R3 loader variable:** a query, form or JSON parameter name in a
     fixed list of loader and interpreter environment variables
     (`LD_*`, `DYLD_*`, `PERL5OPT`, `PYTHONSTARTUP`, …).
2. **Each verdict names its rule.** Detect mode emits `would_block` with
   the rule's name. The rule gets the same mode as the daemon, as the ML
   engine does.
3. **Measured before it ships.** Team 2 measures every rule before the
   build, on:
   - every benign split (train, validation, test, the hard-negative
     families);
   - the attack test set, on both bases.

   A rule ships only if it flags no benign test request, or if each one
   it flags is listed and accepted in the PR.
4. **One knob, for R2 only:** `rules.script_upload` (default on). File
   hosts and code-review sites upload scripts legitimately. Our benign
   data has no such upload (0 of 2,299 benign multipart file names), so
   R2's false-positive cost cannot be measured here.
5. **Kept out of every model metric.** As in 0015, the spec 11.3 model
   gates and decision 0011 are measured on the model alone. Each rule's
   hits and false positives are reported separately, and with the model
   combined, on the `upload` line of 0018 for R2.

## Consequences

- #202 is unblocked. The re-measurement it asks for (0015's recommended
  variant) is part of rule 3.
- The rule engine is small and fixed. Adding a fourth rule needs a new
  decision.
- At M3 these rules move into the rule-based engine of the spec, or are
  replaced by it.
