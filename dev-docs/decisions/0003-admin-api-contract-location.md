# 0003 Location of the admin API contract

Status: accepted (2026-12-03, X2, team 3).

## Context

Spec 2.2 and 7.1 put the admin API contract at `api/openapi.yaml`. The plan
(section 3, X2) puts it at `dev-docs/contracts/admin-api/openapi.yaml`, beside
the other contracts between teams. The spec's import note lets the owning
team choose when it creates the file and record the choice here.

## Decision

The contract is `dev-docs/contracts/admin-api/openapi.yaml`, with its lint
configuration `redocly.yaml` and its `README.md` in the same folder. There is
no `api/` folder. Where the spec says `api/openapi.yaml`, read this path.

## Consequences

- All contracts live under `dev-docs/contracts/`, so the rule "a contract
  change needs approval from every dependent lead" covers this file without
  an exception.
- Generated clients (X8), the daemon's API crate (W6, W7), the API reference
  (X10), the control plane gateway, the OpenTofu provider and `shrikectl`
  read the file from this path.
- Moving the file later breaks those generators and needs a new decision
  record.
