# Contributing to Shrike

Thanks for helping. Shrike is built by people and AI agents together; the
same rules apply to both. Read [AGENTS.md](AGENTS.md) for the principles,
the teams and how work is coordinated, and the
[specification](dev-docs/spec/spec.md) for what is being built.

## Build and test

You need [rustup](https://rustup.rs). The compiler version is pinned in
`rust-toolchain.toml` and installed automatically on the first build.

```bash
cargo build --workspace
```

```bash
cargo test --workspace
```

Before opening a pull request, run the same checks as CI:

```bash
cargo fmt --all --check
```

```bash
cargo clippy --workspace --all-targets --locked -- -D warnings
```

```bash
cargo deny check
```

`cargo deny` is installed with `cargo install --locked cargo-deny`. It checks
licences (every dependency must be compatible with Apache-2.0), known
vulnerabilities from the RustSec database, and dependency sources.

The daemon targets Linux. Most crates build and test on macOS too; anything
that needs Linux (the nginx module, packaging, end-to-end tests) runs in CI or
on the dev VMs listed in [dev-docs/resources.md](dev-docs/resources.md).

## Repository layout

| Path | Contents |
| --- | --- |
| `crates/shrike-core/` | Transaction model, engine interface, pipeline, normaliser |
| `crates/shrike-proto/` | Connector protocol codec (`no_std`) |
| `crates/shriked/` | The daemon |
| `crates/engine-ml/`, `crates/engine-noop/` | Engines |
| `crates/shrike-bench/` | Load and replay tool |
| `docs/`, `dev-docs/` | User and developer documentation |

Further directories from spec section 2.2 (`connectors/`, `training/`,
`testdata/`, `tests/e2e/`, `packaging/`) are added by the work package that
first needs them.

## Pull requests

- One concern per pull request, small enough to read in about ten minutes.
- Say what changed, why, which acceptance criteria it meets, and how you
  tested it. Performance claims include the `shrike-bench` output and the
  machine.
- Names follow [the conventions](dev-docs/conventions.md).
- Update the docs in the same pull request.
- CI must be green. Never skip, disable or weaken a test to get there.
- No secrets, tokens, keys or real traffic data, ever. Test fixtures are
  synthetic.

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE).

## Security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).
