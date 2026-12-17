# 0013 An AI agent's model sees the WAF's decisions and counts only

Status: accepted (2026-12-17, product owner; M2-prep, issue #34). Owner:
team 4.

## Context

The AI skill (`dev-docs/ux/ai-skill.md`) lets an agent operate Shrike
through `shrikectl`. The agent's model may run in the cloud. Spec 12.2.3,
12.2.4 and 15.3 keep live traffic and stored events away from cloud
providers. The design note offered two levels of what the model may see:

- **B, metadata only:** what the WAF itself produced (event ids, times,
  decisions, reasons, scores, modes, revisions, config names, field kind)
  and counts.
- **A, shaped events:** B plus method, status, field names, route shape
  and a client pseudonym, derived from stored events. A departs from spec
  12.2.4 and 15.3.

## Decision

- The product owner chose **B**. The skill's model sees only what the WAF
  produced and counts, never anything that came from the client or the
  application (paths, field names, values, headers, bodies, addresses).
- The choice was offered as "fits the spec as written", so it also settles
  the reading behind it: the WAF's own decisions, reasons, scores and
  counts are not request data under spec 12.2.
- `shrikectl --output redacted` produces exactly that view. The skill uses
  it for every command.
- Where the agent needs a route or a field, the operator reads it locally,
  in a separate terminal and not through the agent, and types what the
  agent needs. That is operator-typed text under spec 12.2.4.

## Consequences

- No exception to spec 12.2.4 or 15.3 is needed, and no redaction key or
  residual-leak acceptance.
- Tests seed canary strings into events and fail if any reaches the
  agent's view.
- Option A is not built. Widening the view later is a new decision for
  the product owner.
- A local model getting full data stays out of M2 (open question 5 of the
  note).
