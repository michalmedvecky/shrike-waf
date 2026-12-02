# 0002 cargo-deny covers the dependency audit

Status: accepted (2026-12-02, W0).

## Context

Spec 12.1 names both `cargo-audit` and `cargo-deny`. Both check dependencies
against the RustSec advisory database.

## Decision

CI runs only `cargo deny check`, which covers advisories (the cargo-audit
check), licences, banned crates and sources, configured in `deny.toml`.
`cargo-audit` is not added.

## Consequences

One tool and one config file. A nightly CI run picks up new advisories
without a code change.
