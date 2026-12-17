# C10 shapes

[`openapi.yaml`](openapi.yaml) is the machine-readable part of contract C10
([`../control-plane-link.md`](../control-plane-link.md)): the HTTPS
endpoints the control plane serves to daemons, their problem types and
authentication, and one schema per WebSocket message (`*Message`, with its
`*Body`). The markdown holds the rules and limits; this file is normative
for shapes. Change both in the same pull request.

Resource, event and status shapes are referenced from C3
(`../admin-api/openapi.yaml`), not copied, so the two cannot drift.

Lint from the repository root with `scripts/check openapi` (CI runs the
same step). [`redocly.yaml`](redocly.yaml) uses the C3 rules plus the two
differences it explains.
