# Contributing to Shrike

Shrike is built by people and AI agents together, under the same rules. Read
[AGENTS.md](AGENTS.md) for the principles, the teams and how work is
coordinated, and the [specification](dev-docs/spec/spec.md) for what is being
built. Names follow [the conventions](dev-docs/conventions.md).

## Build and check

You need [rustup](https://rustup.rs); the compiler version is pinned in
`rust-toolchain.toml` and installed on the first build. The licence and
advisory check also needs `cargo-deny`:

```bash
cargo install --locked cargo-deny
```

Before opening a pull request, run exactly what CI runs (formatting, lints,
tests, the `no_std` build of `shrike-proto`, and `cargo deny` for licences,
RustSec advisories and dependency sources):

```bash
scripts/check
```

CI runs the same script on x86-64 and ARM64 Linux (the licence and advisory
check runs there through the cargo-deny GitHub Action, same tool and config). Most crates also build on
macOS; what needs Linux (the nginx module, packaging, end-to-end tests) runs
in CI or on the machines in [dev-docs/resources.md](dev-docs/resources.md).

The layout follows spec section 2.2. Each code directory has a `README.md`
naming its owner; directories are added by the work package that first needs
them.

## Pull requests

Follow [AGENTS.md, Pull requests](AGENTS.md#pull-requests). In addition:

- State which acceptance criteria the change meets and how you verified it.
  Performance claims include the `shrike-bench` output and the machine.
- No secrets and no live traffic, ever. Test fixtures are synthetic or come
  from public sources listed with their licence.

Contributions are licensed under the [Apache License 2.0](LICENSE).

## Security issues

Do not open a public issue. See [SECURITY.md](SECURITY.md).
