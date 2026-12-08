# 0009 Python bindings live in `bindings/python`, built for abi3

Status: proposed (2026-12-07, W3, PR #56). Owner: team 1.

## Context

Spec 10.1 requires one normaliser, in Rust, which the training pipeline
calls through bindings. Spec 2.2's repository layout has no place for them.
The bindings need PyO3 and maturin, which the daemon must not depend on, and
team 2's pipeline runs on whatever CPython its environment has.

## Decision

- The bindings live in `bindings/python`, a **separate Cargo workspace**
  with its own `Cargo.lock`. PyO3 and the Python build tooling stay out of
  the main workspace, so the daemon's dependency tree, `cargo deny` result
  and build times do not change. `scripts/check` and CI run fmt, clippy,
  `cargo deny` and the tests for it explicitly. The crate depends on
  `shrike-core` by path, so it always builds against the code next to it.
- The module is built for the **stable ABI (abi3), CPython 3.10 and later**:
  one wheel per platform serves every supported Python version, and a new
  CPython release needs no rebuild. The wrapper is thin (bytes in, tuples
  out), so it needs nothing outside the limited API. CI tests the oldest
  (3.10) and a current (3.14) interpreter.
- Further bindings, if any, go next to it as `bindings/<language>`.

## Consequences

W10 (training pipeline) and packaging install the module from a wheel built
by `maturin` in `bindings/python`, pinned in `requirements-build.txt`. Two
lock files must be kept up to date. The equality of Rust and Python output
rests on both running the golden vectors in CI.
