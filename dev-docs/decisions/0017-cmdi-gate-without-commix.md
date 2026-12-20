# 0017 The cmdi gate must also pass without commix

Status: **accepted** (product owner approval, 2026-12-20). It makes a
gate of spec 11.3 stricter. Owner: team 2.

## Context

The per-class gate of spec 11.3 asks for at least 80% detection at block
in every class with 500 or more test requests. In the attack-lab test
set commix sends 1,784 of the 3,226 cmdi requests on the per-template
basis (decision 0016), more than half.

PR #216 added a commix recording of the training sink to the training
data. commix builds its payloads from a fixed list and changes only
random words and numbers. With those masked, 1,764 of its 1,784 test
requests (98.9%) carry a payload that is also in training; before #216
it was 34. The request, the target and the parameter differ, so the
deduplication by whole request does not remove them.

commix detection therefore no longer shows how the model handles command
injection it has not seen, and commix alone can lift cmdi over the gate.
It already did in one of the five runs of #216's data, at each run's own
block threshold:

| Seed | 20261210 | 1 | 2 | 3 | 4 |
| --- | ---: | ---: | ---: | ---: | ---: |
| cmdi, all 3,226 requests | 78.6 | 53.4 | 75.0 | 76.7 | **81.2** |
| cmdi without commix, 1,442 requests | 53.3 | 39.7 | 45.8 | 52.0 | 59.5 |

## Decision

1. **The 80% gate for cmdi must pass twice:** on all cmdi test requests,
   and on the cmdi test requests of every tool except commix (1,442
   today).
2. **Each value needs at least 500 test requests.** With fewer, that
   value is `not measured`, and the release gates do not pass.
3. `evaluate` reports and enforces both values
   (`evaluate.CLASS_GATE_WITHOUT`). Reports and PRs that give a cmdi
   number give both.

Nothing else changes: the test set, the per-template basis, the other
per-class gates, the 90% gate on all attack classes (commix included)
and the primary metric of decision 0011.

## Consequences

- A model can no longer pass the cmdi gate by learning commix's payload
  list.
- The value without commix rests almost only on nuclei's tag runs
  (1,432 of 1,442). A cmdi
  tool with payloads outside training would make it broader.
- If a later recording puts another test tool's payloads into training,
  that tool needs the same treatment in a new decision.
