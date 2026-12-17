# tools/apidocs

Generates [`docs/api-reference.md`](../../docs/api-reference.md), the admin
API reference, from the contract
[`dev-docs/contracts/admin-api/openapi.yaml`](../../dev-docs/contracts/admin-api/openapi.yaml).
Owner: team 4. Work package X10, issue #37.

- `generate.py`: the generator. Python 3.10 or later and PyYAML
  (`requirements.lock`, hash-pinned). Run it through
  `scripts/generate-api-docs`.
- `test_generate.py`: its tests, run by `scripts/check apidocs`.

The output is committed and checked for staleness the way the generated
clients are (decision 0010); see the contract README, "API reference".
Our own script instead of a third-party renderer: it needs only Python and
PyYAML, which the repo already uses, reads the OpenAPI 3.1 contract
unchanged, and fails on constructs it does not know instead of dropping
them.

Examples: each operation shows its request examples and the examples of its
own `2xx` responses; shared responses (including errors) show theirs once,
under "Shared responses". JSON is printed with two-space indents, keys in
contract order.
