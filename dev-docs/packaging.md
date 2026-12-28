# Packaging: the Debian and Ubuntu packages

Owner: team 5, with team 1. `scripts/package-deb` builds two packages,
`shrike` (the daemon and its client `shrikectl`) and
`shrike-nginx-<nginx version>` (the module), in one of two builds:

- the **release build** (the default; W15, MVP P5): `shriked` with the ML
  engine and without the no-op engine, ONNX Runtime 1.31.0 and the
  built-in model. Installing the pair gives a running daemon in detect
  mode with no configuration. Operator steps: [docs/install.md](../docs/install.md).
- the **capture build** (`--capture`; P3): the internal packages that run
  in the benign lab (X13) and on the honeypot (X14) for X9, recording every
  request. Never published. Operator steps:
  [docs/install-internal-deb.md](../docs/install-internal-deb.md).

Layout and install behaviour are in the draft contract
[C9](contracts/packaging.md). Both builds are made for amd64 and arm64.
CI builds and tests every release and architecture, and a tag makes a
signed draft GitHub release ([CI and releases](#ci-and-releases)).

## Build

**There is no trained model yet.** Until the first release, release
packages are built with the test fixture
`testdata/model-bundle/valid/tiny.swm` as `builtin:general`. They test the
install only: the fixture flags any field containing `'`, `<`, `;`, `|`,
`\`, `{`, `!` or `$`, so such a package must never run in block mode on
real traffic. `/usr/share/doc/shrike/MODEL` names the model a package
contains; the build refuses the fixture for a release version (below).

In a container of the target release, from any host with Docker:

```sh
scripts/package-deb-docker noble --model <bundle.swm>      # writes target/deb/noble/
scripts/package-deb-docker bookworm --capture             # capture build
```

`bookworm`, `trixie` and `noble` are the releases. The packages are built
for the host's architecture, amd64 or arm64, natively (no cross build);
the files are named `<package>_<version>_<release>_<arch>.deb`, for
example `shrike_0.1.0_noble_arm64.deb`: the `shrike` packages of the three
releases have the same name, version and architecture, and one GitHub
release holds them all. The script builds the
image `packaging/docker/Dockerfile` (the release's build dependencies and
the toolchain of `rust-toolchain.toml`, installed with `rustup-init` 1.29.3
from static.rust-lang.org's archive, checked against a SHA-256 pinned per
architecture in the Dockerfile), then runs `scripts/package-deb` in it as
the calling user, with the checkout bind-mounted (`--mount`, the model
read-only). Paths may be relative to the caller's directory. Cargo's output
and downloads stay in `target/docker/` between runs; the version is
computed on the host (`scripts/package-deb --print-version`; a worktree's
`.git` is not visible in the container). A proxy (`HTTP_PROXY`,
`HTTPS_PROXY`, `NO_PROXY`, either case) and its CA (`SSL_CERT_FILE`) set on
the host are passed to the image builds of both docker scripts (the CA as
a build secret, not kept in the image) and to the build container.

Each run stages in its own `mktemp -d` directory under the target
directory: the binary and the module are copied there right after they are
built, checked there (symbols, ONNX Runtime path, module signature) and
packaged from there, so concurrent runs never remove or overwrite each
other's files. The staged `DEBIAN/` and file modes do not depend on the
caller's umask (`umask 022`).

`scripts/package-deb` also runs directly on a host of the release itself
(Debian 12 or 13, Ubuntu 24.04):

```sh
sudo apt install build-essential dpkg-dev clang libclang-dev libpcre2-dev zlib1g-dev libssl-dev curl git
curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
scripts/package-deb --model <bundle.swm>     # or --capture; writes target/deb/*.deb
```

| Release | nginx | Module package | Depends on |
| --- | --- | --- | --- |
| Debian 12 bookworm | 1.22.1 | `shrike-nginx-1.22.1` | `nginx-abi-1.22.1-7` |
| Debian 13 trixie | 1.26.3 | `shrike-nginx-1.26.3` | `nginx-abi-1.26.3-1` |
| Ubuntu 24.04 noble | 1.24.0 | `shrike-nginx-1.24.0` | `nginx-abi-1.24.0-1` |

The version is `X` when HEAD is exactly at the tag `vX` and the tracked
files are unchanged, otherwise `<workspace version>~git<commit time
UTC>.<commit>` (with `+dirty` for uncommitted changes), so packages of
later commits upgrade earlier ones and the release of a workspace version
sorts above its development builds. `--version` overrides it. A release
version (one without `~git`) must be `X.Y.Z` or, for a pre-release,
`X.Y.Z~rcN`, with `X.Y.Z` the workspace version of `Cargo.toml`; anything
else fails the build. Git refuses `~` in a tag, so the only release tag is
`vX.Y.Z`: a tag such as `v0.1.0-rc1` is refused (Debian would sort
`0.1.0-rc1` above `0.1.0`), and a pre-release is built from its commit
with `--version 0.1.0~rc1`.

### The release build

- **Model.** `--model <bundle.swm>` is required: the bundle (contract C6)
  is installed as `/usr/share/shrike/artifacts/general`, the artifact
  `builtin:general` the seeded `ml-default` config names. The released
  bundle is not a file in the repository: `packaging/model.lock` pins it
  and `scripts/fetch-model` downloads it (C9, "The model lock");
  development builds and tests use the fixture
  `testdata/model-bundle/valid/tiny.swm`. The script
  checks that the file is a tar of the four C6 entries in order; the
  engine checks the rest at start. It prints the manifest's `name` and
  `version` and the bundle's SHA-256, and writes them to
  `/usr/share/doc/shrike/MODEL`. A test fixture (manifest `name` is
  `fixture`, or `source_commit` is all zeros, as every bundle of
  `testdata/model-bundle` has) is refused unless the version contains
  `~git`, so a tagged or `--version` release cannot ship one. For a
  release or `~rc` version the bundle must also be the one
  `packaging/model.lock` pins: its SHA-256 equals `sha256=`, its
  manifest's `name`, `version` and `source_commit` equal the lock's, and
  `tag=` is `model/<name>-<version>`; otherwise the build fails naming the
  key. `MODEL` then repeats the lock's lines. The list of built-in digests
  (`/usr/share/shrike/builtin-artifacts.sha256`, `sha256sum` format,
  names relative to the artifacts directory) is written next to it (C9,
  owed to C6).
- **No no-op engine.** `cargo build --no-default-features`, and the build
  fails if the unstripped binary has an `engine_noop` symbol or no
  `engine_ml` one. The package test also checks `GET /v1/engines`.
- **ONNX Runtime.** `scripts/fetch-onnxruntime` fetches Microsoft's 1.31.0
  release (archive digest pinned); `scripts/package-deb` checks
  `lib/libonnxruntime.so.1.31.0` against its own SHA-256, pinned per
  architecture (amd64, arm64), and fails if the fetch fails; it is installed,
  unmodified, as `/usr/lib/shrike/libonnxruntime.so.1.31.0` (root, 0644).
  Both builds compile `shriked` with
  `SHRIKE_ONNXRUNTIME_LIB=/usr/lib/shrike/libonnxruntime.so.1.31.0`, so
  the binary never embeds the builder's checkout path (the capture build
  ships no library, and an `ml` config there fails with a clear error).
  Its MIT licence is appended to `/usr/share/doc/shrike/copyright`, its
  `ThirdPartyNotices.txt` is `/usr/share/doc/shrike/onnxruntime/ThirdPartyNotices.txt.gz`.
- **Configuration.** `packaging/shriked.yaml` sets nothing (comments
  only): `events.clean_sample_ratio` is the daemon default 0.0, so only
  flagged requests are recorded. `/etc/shrike/resources/` ships empty; the
  daemon seeds the default resources (spec 6.3) on first start.
- **From a capture build.** preinst, postinst and postrm run
  `dpkg-maintscript-helper rm_conffile /etc/shrike/resources/capture.yaml`
  with an empty prior version, so the file goes on every upgrade (a
  capture build of a later commit sorts above the release build); a
  changed file is kept as `capture.yaml.dpkg-bak`, which the daemon does
  not read (only `*.yaml`, `*.yml`). The scripts in `packaging/deb/` carry
  a `#MAINTSCRIPT#` line that `scripts/package-deb` replaces, as
  debhelper's `#DEBHELPER#`.
- **Depends** come from `dpkg-shlibdeps` over the binaries and the library:
  `libc6 (>= 2.34), libgcc-s1 (>= 4.3), libstdc++6 (>= 10.2)` (the last for ONNX
  Runtime). The build fails if `dpkg-shlibdeps` yields nothing.

### shrikectl

Both builds ship `shrikectl` (team 4, `crates/shrikectl`) as
`/usr/bin/shrikectl` (root, 0755), built from the same commit as
`shriked` so the two speak the same API version
([design section 8](ux/shrikectl.md#8-language-and-packaging), issue
#181). It is built with its own `cargo build --release --locked -p
shrikectl`, not in the same invocation as `shriked`: Cargo unifies the
features of the packages one invocation builds, and `shriked`'s build
must not change. It is copied into the run's staging directory, stripped,
and given to `dpkg-shlibdeps` with the other binaries (it links only the C
library and libgcc). It is in the same workspace and under the same
licence; its crates are part of the per-crate notices still owed (Known
limits). Not yet: bash and zsh completion, and the static musl binary per
release (design section 8).

### The module against the distribution's nginx

`scripts/package-deb` pins per release:

- the nginx.org tarball by SHA-256 (the same file as the distribution's
  `nginx_<version>.orig.tar.gz`, checked when the digest was pinned);
- the built-in configure flags of the distribution's `nginx -V`, including
  `--with-debug` and every static module, so the generated
  `ngx_auto_config.h` the bindings read is the distribution's (dynamic
  modules and paths are left out: they do not change what a module
  compiles against);
- the module signature of the distribution's binary (`8,4,8,...`), per
  architecture (`NGINX_SIGNATURE_amd64`, `NGINX_SIGNATURE_arm64`); the
  build fails if the module's signature differs, rather than nginx
  refusing to load it on the target. `scripts/test-deb` also compares the
  installed module's signature with the installed `/usr/sbin/nginx`'s and
  prints both if they differ.

The signature is the sizes of a pointer, `sig_atomic_t` and `time_t`, then
one bit per feature nginx's configure found. amd64 values were read from
each release's nginx; the arm64 value of Ubuntu 24.04 was read from
`nginx_1.24.0-2ubuntu7.23_arm64.deb` (`/usr/sbin/nginx`, the same value as
amd64). The Debian 12 and 13 arm64 values are derived (LP64 Linux has the
same sizes and configure finds the same features, so they equal amd64's);
the arm64 CI jobs load the module into Debian's arm64 nginx, which is the
check. **To update a value** (a failing build names the variable, or
`scripts/test-deb` reports the nginx's value): on that release and
architecture, `apt install nginx` and run
`grep -a -o '8,4,8,[01]*' /usr/sbin/nginx`, or without a host,
`apt-get download nginx` (`nginx-core` on Debian 12), `dpkg-deb -x` and
the same `grep` on the extracted binary. If the value differs from the
module's, the built-in configure flags differ too: compare `nginx -V`
with the flags in `scripts/package-deb` and change both.

The tree is upstream nginx, not the distribution's patched source. The
patches to these versions are security fixes and paths, none of which
changes a structure a module sees; the end-to-end request in the package
test covers the rest.

A builder without access to nginx.org can put the tarball at
`<target>/nginx-deb/nginx-<version>.tar.gz` first (for example the
distribution's `nginx_<version>.orig.tar.gz`, the same bytes); the digest
is checked either way.

**Ubuntu 24.04, verified 2026-12-17** in an `ubuntu:noble` container from
the Ubuntu archive: `nginx 1.24.0-2ubuntu7.23` (noble-updates and
noble-security) and the release's `1.24.0-2ubuntu7` both
`Provides: nginx-abi-1.24.0-1`; `nginx -V` lists the same static modules
as Debian 12's (no `--with-http_v3_module`); the signature in
`/usr/sbin/nginx` is `8,4,8,0011111111010111001111111111111111`, as Debian
12's; `nginx_1.24.0-2ubuntu7.23.dsc` gives the orig tarball SHA-256
`77a2541637b92a621e3ee76776c8b7b40cf6d707e69ba53a940283e30ff2f55d`, the
nginx.org file `scripts/check nginx-release` pins. The package does not
create `/usr/lib/nginx/modules` on Ubuntu by itself; the module package
ships the directory.

### CI and releases

`.github/workflows/packages.yml` runs on pull requests and pushes to
`main` that touch the packages (`packaging/`, the package scripts,
`crates/`, `connectors/nginx/`, `Cargo.toml`, `Cargo.lock`, the toolchain,
the fixture bundles in `testdata/model-bundle/`, the workflow), every
night, by hand (`workflow_dispatch`) and for every tag `v*`.

**Matrix.** One job per release (bookworm, trixie, noble) and
architecture: amd64 on `ubuntu-24.04`, arm64 on `ubuntu-24.04-arm`
(GitHub-hosted, as in `ci.yml`), building natively. Each job builds the
release pair (with `testdata/model-bundle/valid/tiny.swm`, version from
`scripts/package-deb --print-version`, a `~git` development version) and
the capture pair (version `<base>~~git<commit>`, which sorts below the
release pair), uploads both as the artifact `debs-<release>-<arch>` (kept
7 days), then runs `scripts/test-deb-docker` three times: the release
pair, the capture pair, and the capture pair upgraded to the release pair.
The runners are cgroup v2 hosts, so the test container gets
`--cgroupns=private`; if it does not boot, the script prints its console
and failed units. Each test ends with one line, `summary: <release>
<arch>, shrike <versions> (release build: yes|no[, model sha256:<digest>]),
nginx <Debian version>, exposure <score>, module signature <value> (as
nginx's)`, with the installed model's digest in a release build (to
compare the six pairs with `packaging/model.lock`), and
the job copies it into its summary page, so a run's results can be copied
into the table below without reading the logs.

**Cache.** `target/docker/` (Cargo's downloads and build, the nginx
tarball and configured tree) is cached per release and architecture, keyed
by the lock files and the toolchain. Only pushes to `main` (and nightly
and manual runs on `main`) save it, under a key ending in the run's id
(a cache entry cannot be overwritten); a run restores the newest entry
with the same lock files, or else the newest of its release and
architecture. GitHub evicts the oldest entries past the repository's
10 GB. Pull requests restore it; tags and internal pre-releases neither
restore nor save it, so they are built from nothing cached. Docker
image layers are not cached: the two images build in a few minutes, and
caching them would need buildx options in the scripts.

**Release, for a tag `vX.Y.Z`.** The matrix builds the release pair with
the released model instead of the fixture: `scripts/fetch-model` reads
`packaging/model.lock` (URL, SHA-256 and identity of the released
`builtin:general` bundle), downloads and checks it. The lock is empty until W13 publishes a
model, and a tag build fails with that message until then. The tag must
give the workspace version (`scripts/package-deb` maps an exact tag `vX`
to `X`; the job fails otherwise). Then the `release` job, after every
matrix job passed:

1. collects the 12 release packages (3 releases, 2 architectures, 2
   packages; capture packages are never published) and the model bundle;
2. writes `SHA256SUMS` over the packages and the bundle;
3. signs it keylessly: `cosign sign-blob --bundle SHA256SUMS.sigstore.json
   SHA256SUMS` with cosign 3.1.6, then runs the `cosign verify-blob`
   command of docs/install.md against the result;
4. adds GitHub build provenance attestations for the packages and the
   bundle (`actions/attest-build-provenance`);
5. creates the GitHub release `vX.Y.Z` as a **draft** with the packages,
   the bundle, `SHA256SUMS` and `SHA256SUMS.sigstore.json`. Publishing
   it is a person's step. If the draft exists (a rerun of the job), the
   files in it are replaced (`gh release upload --clobber`); a published
   release is never changed, the job fails instead.

Only the `release` job has `id-token: write` (OIDC for Sigstore and the
attestations), `attestations: write` and `contents: write`; the workflow
default is `contents: read`.

**A change to `packaging/model.lock`.** A pull request (or push to
`main`) that changes the lock, when the lock afterwards sets `url=` or
`sha256=`, builds the release pairs with the locked model
(`scripts/fetch-model`) instead of the fixture, as version
`<workspace version>~rc0`, so `scripts/package-deb` checks the bundle
against the lock and the six pairs are tested with the model before the
change merges (C9, "The model lock"). The version step compares the lock
of `HEAD` with `HEAD^1` (the checkout fetches two commits): for a pull
request that is its merge commit against the base branch; for a push,
only the last commit, so a push of several commits that changed the lock
in an earlier one is not caught (`main` takes pull requests). `~rc0` is
reserved for this check: a pre-release starts at `~rc1`. Such a run
publishes nothing.

**Internal pre-releases (#185).** A pre-release is not a tag (git refuses
`~`). Run the workflow by hand on `main` (Actions, Packages, Run workflow,
or `gh workflow run packages.yml --ref main -f
prerelease_version=0.1.0~rc1`) with `prerelease_version` set:

- `X.Y.Z~rcN`, with `X.Y.Z` the workspace version and N from 1: built
  with the released model of `packaging/model.lock` (fails while it names
  none);
- `X.Y.Z~git<letters, digits, dots>`: built with the test fixture, the
  only version the fixture is allowed for.

The matrix builds and tests as for a tag, with that version (no cache),
then the `release` job signs and attests the same way and makes a
**draft pre-release** `internal-<version, ~ as ->` at the run's commit
(`internal-*` never matches the `v*` trigger), titled "internal, test-fixture
model, not for production" for `~git` and "internal pre-release, not for
production" for `~rc`; the notes of a `~git` one say that the attached
`tiny.swm` is the test fixture, not a model. The signing identity is
`.github/workflows/packages.yml@refs/heads/main`, not a tag's: the
`cosign verify-blob` of docs/install.md with that identity checks it.
Publishing such a draft (as a GitHub pre-release) is the product owner's
call; it is for testers, never linked from `docs/`.

*Testing a draft pre-release.* A draft has no public download URL, so
the `releases/download/v$V` URLs of docs/install.md do not reach it. A
tester with access to the repository's drafts (`gh auth login` first),
on the host to install on (`R` and `A` as in docs/install.md):

```sh
P=0.1.0~rc1                       # the prerelease_version of the run
R=$(. /etc/os-release && echo "$VERSION_CODENAME")    # noble, bookworm or trixie
A=$(dpkg --print-architecture)                        # amd64 or arm64
gh release download "internal-${P//\~/-}" --repo michalmedvecky/shrike-waf \
    --pattern 'SHA256SUMS*' --pattern "*_${R}_${A}.deb"
V="$P"                            # the package version keeps the ~
```

then follows docs/install.md from the signature check, with
`@refs/heads/main` in place of `@refs/tags/v$V` in the cosign identity and
`--source-ref refs/heads/main` for `gh attestation verify`. If GitHub
renamed the `~` in the uploaded file names, `sha256sum -c` finds no file
and fails; report it on #185 (it would need a name without `~`).

**Signing design** ([decision 0014](decisions/0014-keyless-package-signing.md)).
The signature is Sigstore keyless: Fulcio certifies the job's GitHub OIDC
identity, `https://github.com/michalmedvecky/shrike-waf/.github/workflows/packages.yml@refs/tags/vX.Y.Z`,
for a few minutes, and the signature is logged in Rekor. Operators check
that identity and the issuer `https://token.actions.githubusercontent.com`
(docs/install.md), or the attestations with `gh attestation verify`.
There is no key to keep, rotate, leak or revoke, and no secret in the
repository or CI; in exchange, trust rests on the protection of `v*` tags
and of the workflow file, and on Sigstore's public instance. A `v*` tag
ruleset and branch protection on `main` must exist before the first
signed tag (the decision's precondition); only the product owner, as
repository admin, can set them.

**CI results (per release × arch).** Filled from the summary lines of
the pull request's run (`summary:` lines in each job's summary page);
the module signature is in the same line. PR #196, 2026-12-17, test
fixture model; every module signature matched its nginx's.

| Release | Arch | nginx | Release pair | Capture pair | Capture to release | Exposure | Run |
| --- | --- | --- | --- | --- | --- | --- | --- |
| bookworm | amd64 | 1.22.1-9+deb12u12 | pass | pass | pass | 0.9 | [50096420757](https://github.com/michalmedvecky/shrike-waf/actions/runs/50096420757) |
| bookworm | arm64 | 1.22.1-9+deb12u12 | pass | pass | pass | 0.9 | [50096420757](https://github.com/michalmedvecky/shrike-waf/actions/runs/50096420757) |
| trixie | amd64 | 1.26.3-3+deb13u12 | pass | pass | pass | 0.9 | [50096420757](https://github.com/michalmedvecky/shrike-waf/actions/runs/50096420757) |
| trixie | arm64 | 1.26.3-3+deb13u12 | pass | pass | pass | 0.9 | [50096420757](https://github.com/michalmedvecky/shrike-waf/actions/runs/50096420757) |
| noble | amd64 | 1.24.0-2ubuntu7.23 | pass | pass | pass | 0.9 | [50096420757](https://github.com/michalmedvecky/shrike-waf/actions/runs/50096420757) |
| noble | arm64 | 1.24.0-2ubuntu7.23 | pass | pass | pass | 0.9 | [50096420757](https://github.com/michalmedvecky/shrike-waf/actions/runs/50096420757) |

What only CI checks: the arm64 builds and tests, Debian 12 and 13 (Debian
mirrors and nginx.org are not reachable from the agents' build host), the
cgroup v2 path of `scripts/test-deb-docker`, and the release job.

## Why dpkg-deb, not debhelper

There is no `debian/` directory to keep, the Rust and nginx builds stay the
ones `scripts/check` runs, and the maintainer scripts in `packaging/deb/`
are the whole install behaviour, readable in one place. The systemd steps
in them are the ones debhelper would generate (`deb-systemd-helper`,
`deb-systemd-invoke`), and so is the `dpkg-maintscript-helper` line. Ubuntu
24.04 needed no change to this, so the release build stays with dpkg-deb.

## Decisions

- **Two packages, as spec 13.1**, not one: the module is tied to one nginx
  ABI and the daemon is not, so W15 can add module packages per nginx
  version without touching `shrike`.
- **The release build is the default** of `scripts/package-deb`, and it
  refuses to build without `--model`: a release package without the
  built-in model would start with no site and allow every request.
- **The no-op engine ships in the capture build.** The capture build runs
  no ML engine (it ships no ONNX Runtime and no model), and the seeded
  defaults name the `ml` engine, so they are not seeded (dev-docs/daemon.md).
  The capture resources
  (`/etc/shrike/resources/capture.yaml`) run `noop` with verdict `pass` in
  detect mode, declaring the body phase. Detect mode never blocks, so this
  is as safe as no engine. At every start the daemon logs one expected
  `info` line: the defaults cannot be built, so they are not created
  (`info`, not `warn`, because the capture file defines Site `default`).
  Once a model is packaged, the next start creates EngineConfig
  `ml-default` and Policy `default`, unused while the file's Site
  `default` stays.
- **Every request is recorded in the capture build**
  (`events.clean_sample_ratio: 1.0` in `packaging/capture/shriked.yaml`):
  its purpose. Redaction
  stays on (`default`); the lab and honeypot deployments of X9 set
  `redaction: none` themselves, per the product owner's decision in C7.
  The store's limits (1 GiB, 7 days) bound the disk.
- **The API token is created by postinst**, not by the daemon: the unit
  keeps `/etc` read-only for `shriked` (`ProtectSystem=strict`), and
  letting the daemon write its own configuration directory would weaken
  that. Same format as the daemon writes (64 hex characters and a newline,
  mode 0600, owner `shrike`), checked before it is installed; an existing
  token is kept with its owner and mode reset. `dpkg-reconfigure shrike`
  creates a new one after the file was deleted.
- **A login account named `shrike` is refused.** postinst creates a system
  account (`adduser --system`, shell `/usr/sbin/nologin`). If `shrike`
  exists with uid 1000 or more or with a login shell, postinst fails with a
  message: the daemon parses hostile input and must not run as a person's
  or an admin's account, and the module package would put `www-data` in
  that account's group. A group `shrike` with gid 1000 or more is refused
  the same way (renaming a user with `usermod -l` leaves its group behind);
  an existing system group is used for the new account. An existing system
  user without a group of its own gets one.
- **The module is not enabled by the package** (spec 13.1). The package
  adds `www-data` to the group `shrike` and prints the steps: the
  `modules-enabled` link (still manual; #64) and
  `echo 'shrike on;' | sudo tee /etc/nginx/conf.d/shrike.conf`, a file of
  its own that the distribution's `nginx.conf` includes in `http` and that
  removal deletes with one `rm`.
- **The lab setups refuse a release build.** `labs/*/setup` check that the
  `shrike` package contains `/etc/shrike/resources/capture.yaml`, so a lab
  never records with a release build by mistake.
- **The module package depends on `nginx-abi-*`**, the virtual package
  Debian's and Ubuntu's nginx provide for exactly this purpose, not on an
  exact nginx revision. Spec 13.1 was changed to say so, approved by the product
  owner on 2026-12-09.

- **The build runs in a container of the target release**
  (`scripts/package-deb-docker`), so CI and agents build each release's
  packages on that release, with its C library, without a VM per release.

## Test

`scripts/test-deb` runs as root on a disposable host with the
distribution's nginx installed and no login account named `shrike`. From
any host with Docker:

```sh
scripts/test-deb-docker noble target/deb/noble/shrike_*.deb target/deb/noble/shrike-nginx-*.deb
```

It builds `packaging/docker/Dockerfile.test` (the release with systemd and
nginx; the base image's `policy-rc.d`, which stops packages from starting
services, is removed, and so is the default site's IPv6 `listen`), boots it
privileged with systemd as PID 1, copies the test and the packages in and
runs the test (about two minutes, 65 s of it the export wait). On a cgroup
v2 host the container gets `--cgroupns=private` and no bind mount of
`/sys/fs/cgroup`; on a v1 or hybrid host it shares the host's cgroup
namespace with `/sys/fs/cgroup` bind-mounted, as before. The JSON checks
are independent of key order (each flat object is matched, then its keys
one at a time; the test hosts have neither `jq` nor `python3`). On a host that has a login account `shrike`, the
test also runs in a systemd-nspawn container:

```sh
sudo apt install debootstrap systemd-container
sudo debootstrap --variant=minbase \
    --include=systemd,systemd-sysv,dbus,nginx,curl,adduser,init-system-helpers,procps,passwd \
    bookworm /var/lib/machines/deb-bookworm http://deb.debian.org/debian
printf '[Exec]\nPrivateUsers=no\n[Network]\nPrivate=yes\nVirtualEthernet=no\n' |
    sudo tee /etc/systemd/nspawn/deb-bookworm.nspawn
sudo mkdir /var/lib/machines/deb-bookworm/root/t
sudo cp scripts/test-deb target/deb/*.deb /var/lib/machines/deb-bookworm/root/t/
sudo machinectl start deb-bookworm
sudo systemd-run -M deb-bookworm --wait -q -p WorkingDirectory=/root/t \
    /bin/sh -c 'sh test-deb shrike_*.deb shrike-nginx-*.deb >log 2>&1'
sudo cat /var/lib/machines/deb-bookworm/root/t/log
```

(`trixie` for Debian 13.) The container has only loopback networking, which
is all the test needs. In it:

```sh
sh test-deb SHRIKE_DEB MODULE_DEB [NEWER_SHRIKE_DEB NEWER_MODULE_DEB]
```

It tells the release build from the capture build by the package's
contents (ONNX Runtime). It installs the pair and checks the daemon is
active, `/healthz` answers, owners and modes, the system account, and that
`systemd-analyze security` scores 2.0 or less. It runs the C10
enrolment snippet with a url in TEST-NET-1 (`https://192.0.2.1`, where
nothing answers): first without its drop-in line, where the link reports
`egress_blocked` (the unit's IP filter refuses the connect; skipped with a
note where systemd has no IP firewalling), then the whole snippet twice,
where the link reports `network` (the connect went out), the block is not
appended twice, `shriked --check` passes and the exposure score with the
drop-in is 2.0 or less too (the summary line shows both scores). It then
removes the block and the token and checks that the restart changes no
revision; the drop-in stays for the purge, which must remove it and the
token file. It checks that
`/usr/bin/shrikectl` is root:root 0755 and that `shrikectl status` (as
root, with no flags: endpoint and token from `/etc/shrike`) exits 0 and
reports the daemon (first line `shriked <version> on <instance>, ...,
revision <n>`; in the release build `ml-default (ml): ready`); again after
an upgrade and after the install that follows a purge, and that a purge
leaves no `/usr/bin/shrikectl`. For the release build it
checks that `GET /v1/engines` lists `ml` and not `noop`, that the site
`default` uses the policy `default`, which runs `ml-default` in detect
mode, that `ml-default` is `ready` in `GET /v1/status`, that there is
no `capture.yaml`, the owners and modes of `/usr/share/shrike`, its
`artifacts` directory (root, 0755), the model, the digest list and
`/usr/lib/shrike/libonnxruntime.so.1.31.0` (root, 0644), and that
`sha256sum -c ../builtin-artifacts.sha256` passes in the artifacts
directory. It checks that the module's signature equals the installed
`/usr/sbin/nginx`'s. It enables the module with a test server proxying to an
upstream, sends an SQL injection (query and form body), checks it passes,
waits until `shrike_events_written_total` goes up, and finds the request
in `GET /v1/events` (in the release build with an `sqli` finding) and in
`shriked events export`; in the release build a clean request is not
recorded, and a cross-site scripting request (`q=<script>...`) is
recorded with an `xss` finding. In the release build it then follows spec
14.3 steps 5 and 8 as `docs/install.md` gives them: it notes `revision`
(the first `"revision"` key of `GET /v1/status`), switches `ml-default` to block with one `PATCH
/v1/policies/default/engines/ml-default`, checks that the injection gets
403 and a clean request 200, rolls back to the noted revision and checks
detect mode is back (the injection passes). Then the false positive path
of `docs/install.md`: it sends an injection on a path of its own, notes
the revision, labels the event `legit` with `create_exception: true` as a
dry run (`?dry_run=true`: one exception listed, none created, revision
unchanged) and then for real (the exception exists, exact on that path,
skipping the query parameter `id`; a new revision), checks the same
request is no longer recorded, switches to block mode and checks the same
request answers 200 while the injection on another path answers 403, rolls
back to the noted revision and checks the exception is gone (404), detect
mode is back and the request is recorded again. Block mode, the rollback
and the false positive path run again after an upgrade from a capture
pair. It also flips one byte of the installed model in
place (a copy kept), checks that `dpkg --verify shrike` reports the file,
that `GET /v1/artifacts/builtin:general` answers 404 with the digest list
mismatch as the reason and that a `PUT` of an `ml` config naming
`builtin:general` answers 422; it restores the file and checks that the
`GET` answers 200, the `PUT` 201 (the config is deleted again), `dpkg
--verify shrike` is clean (the Docker images' `path-exclude` of
`/usr/share/doc/*` keeps documentation out, which dpkg reports as
missing; those lines are ignored when that rule is configured) and that
the daemon restarts ready. It stops `shriked` and checks nginx still answers (fail open). It adds a
resource file naming a policy that does not exist and checks that
`systemctl reload shriked` fails (the unit's `ExecReload` runs
`shriked --check` first), that the journal shows the check's error and
that the daemon keeps running; then removes the file and reloads. It
reinstalls over itself (token kept), upgrades to the newer pair if
given (from a capture pair to a release pair, the release checks run
after the upgrade, and a clean request is not recorded), removes and
reinstalls (unit masked, then enabled again, token and events kept, module
link removed, `nginx -t` passes), deletes the token and runs
`dpkg-reconfigure shrike` (new token), purges (nothing left, including
`/usr/lib/shrike` and `/usr/share/shrike`; `nginx -t` passes), installs
again and purges.

### Results of the release build (2026-12-17)

Built with `scripts/package-deb-docker noble --model
testdata/model-bundle/valid/tiny.swm` and tested with
`scripts/test-deb-docker noble` on an Ubuntu 24.04 host (Docker 29,
cgroup v1/v2 hybrid). Debian 12 and 13 could not be built or tested on
that host (its network allows the Ubuntu archive but not Debian's).

| Package pair | Result |
| --- | --- |
| Release | All steps pass: `shrikectl status` exits 0 and reports the daemon (`shriked 0.0.0 on <host>, up 0s, revision 1`, `ml-default (ml): ready`), also after the install that follows the purge; `ml` only, defaults created in detect mode, `ml-default` ready with ONNX Runtime loaded under the unit's hardening, the packaged files' owners, modes and digests as C9, the injection passes with an `sqli` finding on the query parameter `id` (score 0.987), clean requests not recorded, the cross-site scripting request recorded with an `xss` finding on `q` (score 0.994); block mode: the injection 403, a clean request 200; rollback to revision 1 restores detect mode; the false positive: the dry run lists one exception and creates none, the label creates it (query `id`, exact path), the request is then not recorded and answers 200 in block mode while the injection on another path answers 403, the rollback (to revision 3) removes it; the changed model: 404 (`... does not match the built-in digest list ...; reinstall the shrike package`) and `PUT` 422 (`/spec/model: bundle.artifact: ...`), restored: 200, 201, `dpkg --verify` clean, ready after a restart; the reload with an invalid file refused while the daemon keeps running, exposure score 0.9, remove and purge as C9. |
| Capture | All steps pass, including the refused reload and `shrikectl status` (the no-op engine ready); exposure score 0.9. |
| Capture, then release as the upgrade | All steps pass. `shrikectl status` passes before and after the upgrade (revision 2 after it). The upgrade removes `capture.yaml`; at the next start no Site `default` exists, so the daemon creates the defaults: the release checks pass, the injection gets the same `sqli` finding, a clean request is not recorded (the release `shriked.yaml` replaced the capture one), and block mode, the rollback (to revision 2) and the false positive path (rollback to revision 4) work as in the release run. |

Run again on 2026-12-17 after `origin/main` (with `crates/shrikectl`) was
merged into branch `team1-release-deb`, packages from commit `899f03a`
(shrikectl added, #181) with `scripts/test-deb` of that commit: release
`0.0.0~git20261217150544.899f03a2b9`, capture built with `--version
0.0.0~~git20261217150544.899f03a2b9` so that the release upgrades it (a
`~~` sorts below `~`). The release `shrike` package Depends on `libc6 (>=
2.34), libgcc-s1 (>= 4.3), libstdc++6 (>= 10.2)`; `shrikectl` (4.4 MB
stripped) needs only `libc.so.6` and `libgcc_s.so.1`. Only the cgroup v1/hybrid path of
`test-deb-docker` ran; the v2 path (`--cgroupns=private`) is untested
by hand (CI runs it: [CI and releases](#ci-and-releases)).

Run again on 2026-12-17 on branch `team1-pkg-ci` (arm64 support, file
names with the release, the module signature check in `scripts/test-deb`):
on noble amd64 the release pair and the capture-to-release upgrade pass
(the capture pair versioned `0.0.0~~git<commit>` as CI does); module
signature `8,4,8,0011111111010111001111111111111111`, as nginx's. The
upgrade run first failed once in the false positive step: the event list
was read when the events counter had gone up for an earlier request's
event; `scripts/test-deb` now waits for the path's own event.

### Results of the capture build (2026-12-09)

`scripts/test-deb` passed in fresh containers (debootstrap and
systemd-nspawn, booted with systemd) on the dev VMs, with packages built on
the VM, upgrading from the package of an earlier commit. The system
account path ran: no `shrike` account existed before the install.

| Container | nginx | Exposure score | Result |
| --- | --- | --- | --- |
| Debian 12 on `dev-d12` | 1.22.1-9+deb12u12 | 0.9 | all steps pass |
| Debian 13 on `dev-d13` | 1.26.3-3+deb13u12 | 0.9 | all steps pass |

On the VMs themselves, which have a login account `shrike`, postinst
refuses as intended, and a purge removes the half-configured package.

The rename path ran in fresh Debian 12 and 13 containers. A login user
`shrike` (uid 1000, group `shrike` gid 1000) was refused; after
`usermod -l ops shrike` alone the leftover group was refused, with a
message naming `groupmod -n`; after `groupmod -n ops shrike` the install
succeeded with a new system account and group (`ops` untouched), and the
full test passed. On Debian 12 also: an existing system group `shrike`
without a user was used for the new account, and a group `shrike` with
gid 1500 and no user was refused. Do not rename the login account on the
dev VMs themselves; agents log in as `shrike` there.

The recorded event of a request through nginx carries the body prefix,
both noop decisions in detect mode, action `allow` and the flag `sampled`.

## Known limits

- No release yet: `packaging/model.lock` is empty until W13, so a tag
  fails; no GitHub release of a `model/general-X.Y.Z` tag holds a bundle
  yet (team 2 publishes the first, C9 "The model lock"), and the
  `~rc0` check of a lock change has not run. The release job has not run (no tag); its file names and verify
  commands are those of docs/install.md "Get the packages", which says
  there is no public release. nginx.org's nginx packages are not
  targeted.
- **Before the first signed tag: a `v*` tag ruleset and branch
  protection on `main`** ([decision 0014](decisions/0014-keyless-package-signing.md),
  precondition), set by the product owner.
- **Before a public release: per-crate licence notices (S6).**
  `/usr/share/doc/shrike/copyright` holds Shrike's licence and ONNX
  Runtime's, but not the notices of the Rust crates linked into `shriked`,
  `shrikectl` and the module (MIT, BSD and similar licences require their text to
  ship with binaries). To be generated (for example with `cargo about`)
  and installed before the first public release.
- By hand, the release build was verified on Ubuntu 24.04 amd64 only;
  Debian 12 and 13 and arm64 are built and tested by the CI matrix
  ([CI and releases](#ci-and-releases)).
- `shriked` is not bit-for-bit reproducible: Cargo embeds paths of the
  build container (`/src`, the Cargo home) in panic messages. The build
  environment is pinned only in part: the toolchain, `rustup-init`, nginx
  and ONNX Runtime are, but the base images (`debian:bookworm`, ...) and
  the packages apt installs in them are not, so two builds of one commit
  can differ.
- lintian reports, beyond the capture build's warnings (native package
  without changelog, copyright format, maintainer address):
  `embedded-library curl` and `mbedtls` in Microsoft's ONNX Runtime
  build (accepted: it is the reference build, C6), and
  `maintainer-script-should-not-use-dpkg-maintscript-helper` (it wants
  debhelper's `maintscript` file).
- `shriked events export` holds only events committed more than a minute
  ago (C7), so the test waits 65 s once for it.
- After `shriked` restarts, nginx workers reconnect with a backoff of up to
  1 s; requests in that window pass uninspected and are not recorded.
- Every start of the capture build logs one expected `info` line (see
  Decisions).
- The capture resources and the release defaults inspect bodies, so
  nginx reads every request body before passing the request on, also
  under `proxy_request_buffering off`; streaming uploads need
  `shrike off;`.
- On a host with a login account `shrike` (such as the old dev VMs) the
  package cannot be installed directly; test in a container as above.
