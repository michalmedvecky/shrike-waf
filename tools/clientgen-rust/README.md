# clientgen-rust

Generates `crates/shrike-admin-client/src/generated.rs` from the admin API
contract. Owner: team 3. Run it through `scripts/generate-clients`, never
by hand. Its own Cargo workspace: it never enters the shipped dependency
graph. `scripts/check deny` checks its dependencies with two licence
exceptions that apply to it only; `scripts/check clients` lints it and
fails when the committed output is stale.

Types come from typify; `src/main.rs` emits the operations and fails on any
operation construct it does not handle. Value constraints the Rust types
cannot express (`if`, `then` and `not`, which are dropped before typify, and
keywords typify ignores, such as `dependentRequired`) are not enforced by
the client; the server enforces them and the contract suite checks them. See the top of `src/main.rs` and
[decision 0010](../../dev-docs/decisions/0010-admin-api-clients.md).
