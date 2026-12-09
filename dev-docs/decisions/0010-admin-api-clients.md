# 0010 Admin API clients and contract suite

Status: proposed (2026-12-09, X8, issue #26). Owner: team 3.

## Context

Spec 7.1 and the plan (X8) ask for Rust and Go clients generated from the
admin API contract (C3, OpenAPI 3.1), and for a contract test suite that the
daemon now and the control plane gateway later must pass. The contract will
keep changing (events and metrics in PR #74, later milestones), so
regenerating must be one command and stale output must fail CI.

## Decision

- **Generated output is committed**, written by `scripts/generate-clients`.
  `scripts/check clients` regenerates into a temporary directory and fails
  on any difference. Builds never run a generator, so the shipped crates do
  not depend on one and a reviewer sees every change to the clients.
- **Rust: types from typify, operations from our own small emitter**
  (`tools/clientgen-rust`, a separate Cargo workspace, never shipped). The
  output (`crates/shrike-admin-client`) is a blocking client over ureq
  (plain HTTP, no TLS yet) with a `Transport` trait for anything else.
  - progenitor, the usual choice, was tried first: it and its runtime crate
    are MPL-2.0, which `deny.toml` does not allow, and it reads only
    OpenAPI 3.0, so the contract had to be lowered before it could read
    it. Allowing MPL-2.0 for a shipped crate is a licensing decision for the
    product owner; this design does not need it.
  - openapi-generator needs Java and its Rust output pulls in reqwest,
    hyper and an async runtime.
  - The emitter handles exactly the subset the contract uses and fails on
    anything else, so a contract change that needs more is noticed at
    regeneration, not in a client.
  - The generator's own dependencies include `version-ranges` (MPL-2.0),
    which `deny.toml` does not allow. It is allowed for
    `tools/clientgen-rust` only, the way `libfuzzer-sys` is for `fuzz/`, and
    `scripts/check deny-prep` fails if it reaches the shipped workspace.
    MIT-0 (`borrow-or-share`, also in the generator) is MIT without the
    attribution clause, more permissive than licences already allowed, so
    it joins `deny.toml`'s allow list for everything.
  - The test helper that decodes by schema name is generated under
    `#[cfg(test)]`, so it is not part of the crate's interface.
  - Timestamps are strings in the Rust types: typify would use chrono,
    which is unmaintained (RUSTSEC-2026-0543).
- **Go: oapi-codegen v2.9.0** (Apache-2.0), types and client, run with
  `go run` at a pinned version. It reads the 3.1 contract unchanged.
- **Go code lives in `controlplane/`**, one Go module
  (`github.com/michalmedvecky/shrike-waf/controlplane`), as spec 2.2 names
  the directory of the future control plane. The client is
  `controlplane/adminapi`; the gateway and the OpenTofu provider (team 4)
  import it from there. If the provider should not depend on the control
  plane module, the client can become a nested module later without
  changing its import path.
- **The contract suite is Go** (`controlplane/contracttest`), next to the
  gateway it will also test. It talks raw HTTP, so that it can send what a
  generated client cannot (no token, an `Origin` header, broken JSON,
  unknown keys), and validates every response against the 3.1 schemas with
  a JSON Schema 2020-12 validator (santhosh-tekuri/jsonschema, Apache-2.0).
  Its self-tests need no server and run in CI: every schema compiles, every
  example in the contract passes the response checker, the checker rejects
  broken responses, the suite's request bodies validate, and the live steps
  together cover every operation.
- **Go licences** are checked with go-licenses v2.0.1 against the allow list
  read from `deny.toml`, and **Go advisories** with govulncheck v1.10.0
  (`scripts/check go`, also in the nightly CI run).

## Consequences

- A contract change is followed by `scripts/generate-clients` and a commit
  of the two generated files; CI fails otherwise. A new operation also fails
  the suite's coverage self-test until a live step exercises it.
- Team 1 runs `scripts/check contract URL` against `shriked` once W6 serves
  the API; until then the live suite has only been run against a server
  that does not implement the contract (to check the harness).
- CI installs Go (`setup-go`, reading the `toolchain` line of `go.mod`).
- Importers of `controlplane/adminapi`, the OpenTofu provider included,
  need Go 1.26 or later: the generated code needs
  `github.com/oapi-codegen/runtime` v1.10.0, which declares `go 1.26.0`.
