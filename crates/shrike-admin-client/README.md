# shrike-admin-client

Rust client of the admin API, generated from the contract (C3,
`dev-docs/contracts/admin-api/openapi.yaml`). Owner: team 3. For
`shrikectl` (M2) and Rust tests that drive the daemon.

- `src/generated.rs`: types of every schema (module `types`), one method per
  operation on `Client` (the `operationId` in snake case), one
  `<Operation>Params` struct per operation with optional query or header
  parameters. Do not edit it: run `scripts/generate-clients`, which uses
  `tools/clientgen-rust`. `scripts/check clients` fails when it is stale.
- `src/lib.rs`: the runtime those methods call: `Transport`, `Response`
  (status, `ETag`, body), `Error` (with the decoded problem details), and
  `connect`, a blocking plain-HTTP transport over ureq with a bearer token.

```rust
let api = shrike_admin_client::connect("http://127.0.0.1:7480", Some(&token));
let site = api.get_site("default")?;
let mode = shrike_admin_client::types::EngineModePatch { mode: shrike_admin_client::types::Mode::Block };
api.patch_policy_engine_mode("default", "ml-default", &mode,
    &shrike_admin_client::PatchPolicyEngineModeParams::default())?;
```

The tests decode every example of the contract with the generated types
(`src/examples_tests.rs`, through a decoder generated for tests only) and
check the requests the methods build (`tests/client.rs`). The types do not
enforce `if`, `then`, `not` or other constraints typify cannot express; the
server does, and the contract suite checks it. Why typify plus an own emitter and not
progenitor: [decision 0010](../../dev-docs/decisions/0010-admin-api-clients.md).
