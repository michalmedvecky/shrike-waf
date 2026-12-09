# Packaging: the internal capture packages

Owner: team 5, with team 1. This page describes the internal Debian
packages of P3 ("Internal .deb installs on Debian 12", dev-docs/plan.md):
the capture build that runs in the benign lab (X13) and on the honeypot
(X14) for X9. They are not the release packages of W15 and are never
published (no APT repository, no release upload). Layout and install
behaviour are in the draft contract [C9](contracts/packaging.md), which W15
extends. Operator steps: [docs/install-internal-deb.md](../docs/install-internal-deb.md).

## Build

On the Debian release the packages are for (the dev VMs `dev-d12` and
`dev-d13`, `dev-docs/resources.md`):

```sh
sudo apt install build-essential dpkg-dev clang libclang-dev libpcre2-dev zlib1g-dev libssl-dev curl git
curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
scripts/package-deb                 # writes target/deb/*.deb
```

The toolchain comes from `rust-toolchain.toml`. The script builds
`shriked` (release, with the default `noop` feature), configures the nginx
source of that release's nginx, builds the module against it, and stages
and builds two packages with `dpkg-deb`:

| Release | nginx | Module package | Depends on |
| --- | --- | --- | --- |
| Debian 12 bookworm | 1.22.1 | `shrike-nginx-1.22.1` | `nginx-abi-1.22.1-7` |
| Debian 13 trixie | 1.26.3 | `shrike-nginx-1.26.3` | `nginx-abi-1.26.3-1` |

The version is `<workspace version>~git<commit time UTC>.<commit>`, so
packages of later commits upgrade earlier ones and every release version
sorts above them. `--version` overrides it.

### The module against Debian's nginx

`scripts/check nginx-release` builds the module for the benchmark against
nginx.org 1.24.0 configured with the few flags that make it match Ubuntu
24.04's nginx. For a package the target is Debian's nginx instead, so
`scripts/package-deb` pins per release:

- the nginx.org tarball by SHA-256 (the same file as Debian's
  `nginx_<version>.orig.tar.gz`, checked when the digest was pinned);
- the built-in configure flags of Debian's `nginx -V`, including
  `--with-debug` and every static module, so the generated
  `ngx_auto_config.h` the bindings read is Debian's (dynamic modules and
  paths are left out: they do not change what a module compiles against);
- the module signature of Debian's binary (`8,4,8,...`); the build fails
  if the module's signature differs, rather than nginx refusing to load it
  on the target.

The tree is upstream nginx, not Debian's patched source. Debian's patches
to 1.22.1 and 1.26.3 are security fixes and paths, none of which changes
a structure a module sees; the end-to-end request in the package test
covers the rest. W15 may build from the Debian source package instead.

### Why dpkg-deb, not debhelper

There is no `debian/` directory to keep, the Rust and nginx builds stay the
ones `scripts/check` runs, and the maintainer scripts in `packaging/deb/`
are the whole install behaviour, readable in one place. The systemd steps
in them are the ones debhelper would generate (`deb-systemd-helper`,
`deb-systemd-invoke`). W15, which builds for Ubuntu too, may move to
debhelper.

## Decisions

- **Two packages, as spec 13.1**, not one: the module is tied to one nginx
  ABI and the daemon is not, so W15 can add module packages per nginx
  version without touching `shrike`.
- **The no-op engine ships in the capture build.** There is no ML engine
  before W12, and the seeded defaults name the `ml` engine, so they are not
  seeded (dev-docs/daemon.md); a release build without `noop` would run no
  engine, request no body and record no body prefix. The capture resources
  (`/etc/shrike/resources/capture.yaml`) run `noop` with verdict `pass` in
  detect mode, declaring the body phase. Detect mode never blocks, so this
  is as safe as no engine. On first start the daemon logs one error that
  the defaults were not seeded; that is expected until W12.
- **Every request is recorded** (`events.clean_sample_ratio: 1.0` in the
  shipped `shriked.yaml`): the purpose of the capture build. Redaction
  stays on (`default`); the lab and honeypot deployments of X9 set
  `redaction: none` themselves, per the product owner's decision in C7.
  The store's limits (1 GiB, 7 days) bound the disk.
- **The API token is created by postinst**, not by the daemon: the unit
  keeps `/etc` read-only for `shriked` (`ProtectSystem=strict`), and
  letting the daemon write its own configuration directory would weaken
  that. Same format as the daemon writes (64 hex characters and a newline,
  mode 0600, owner `shrike`).
- **The module is not enabled by the package** (spec 13.1). The package
  adds `www-data` to the group `shrike` and prints the steps.
- **The module package depends on `nginx-abi-*`**, the virtual package
  Debian's nginx provides for exactly this purpose, not on an exact nginx
  revision.

## Test

`scripts/test-deb` runs on the target host as root, with Debian's nginx
installed:

```sh
sudo scripts/test-deb target/deb/shrike_*.deb target/deb/shrike-nginx-*.deb [newer pair]
```

It installs the pair, checks the daemon is active, `/healthz` answers,
owners and modes, and that `systemd-analyze security` scores 2.0 or less;
enables the module with a test server proxying to an upstream, sends a
request and waits for its event in `GET /v1/events`; stops `shriked` and
checks nginx still answers (fail open); reinstalls over itself and checks
the token is kept; upgrades to the newer pair if given; purges and checks
nothing is left and nginx's configuration is still valid; installs again
and purges.

### Results (2026-12-09)

`scripts/test-deb` passed on both dev VMs, each with packages built on
itself, including an upgrade from the package of an earlier commit:

| Host | nginx | Exposure score | Result |
| --- | --- | --- | --- |
| `dev-d12`, Debian 12.15 | 1.22.1-9+deb12u12 | 0.9 | all steps pass |
| `dev-d13`, Debian 13.8 | 1.26.3-3+deb13u12 | 0.9 | all steps pass |

The recorded event of a request through nginx carries the body prefix,
both noop decisions in detect mode, action `allow` and the flag `sampled`.

## Known limits

- The event endpoints of the API come with W7b; until then the test checks
  events through `shrike_events_written_total` and `shriked events export`,
  which holds only events committed more than a minute ago (C7).
- After `shriked` restarts, nginx workers reconnect with a backoff of up to
  5 s; requests in that window pass uninspected and are not recorded.
- The first start logs an error that the default resources were not
  seeded (no `ml` engine yet); expected until W12.
- On the dev VMs (and the Hetzner machines of `infra/hetzner`) the login
  account is called `shrike`. postinst then uses it instead of creating a
  system user and prints a warning, so the daemon runs as that account
  (still without capabilities, `NoNewPrivileges`, home hidden). Hosts for
  the lab and the honeypot should use another login name.
- amd64 only so far; ARM64, Ubuntu, nginx.org packages and signing are
  W15.
