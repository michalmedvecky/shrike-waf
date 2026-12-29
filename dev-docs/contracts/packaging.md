# C9 (draft): package layout and install behaviour

Status: **draft**, written with the internal capture package (P3). Owner:
team 5. Consumers: team 1 (daemon, connector), team 2 (built-in model,
ONNX Runtime), team 4 (docs). It needs approval from those leads before it
counts as a contract. It covers what the Debian and Ubuntu packages do
today; W15 extends it to every OS, architecture and nginx version of spec
2.4 and to signing (spec 13.2).

> **Proposed by team 1 on branch `team1-release-deb` (W15, first slice):**
> the release build (packages, files, "Built-in artifacts", "ONNX
> Runtime", install behaviour on upgrade from a capture build, the
> "Release" column below), Ubuntu 24.04 with `nginx-abi-1.24.0-1`, and the
> list of built-in digests owed to C6. Team 5 approved it in #183; team 2
> approved the list of built-in digests in the review of #180. C9 remains
> a draft until teams 1, 2 and 4 approve it.

> **Proposed by team 1 on branch `team1-pkg-ci` (W15, #185 and #186):**
> the architectures amd64 and arm64, the file names, "One source of
> truth" and "The model lock" (from team 2's review), and "Release files
> and signing" below. Needs approval from the lead of every team that
> depends on C9: team 1 (daemon, module), team 2 (the model bundle the
> release ships), team 4 (`shrikectl`, the install docs' UX) and team 5
> (owner of the packages, deployment tests); and the product owner's for
> the signing design ([decision 0014](../decisions/0014-keyless-package-signing.md)).

Spec 13.1 is the source. How the packages are built and tested:
[../packaging.md](../packaging.md).

## Packages

| Package | Contents | Depends |
| --- | --- | --- |
| `shrike` (release build) | `shriked` (ML engine, no no-op engine), `shrikectl`, ONNX Runtime 1.31.0, the built-in model, the list of built-in digests, its systemd unit, `shriked.yaml` (all defaults) | the C and C++ libraries (`dpkg-shlibdeps`), `adduser`, `init-system-helpers` |
| `shrike` (capture build) | `shriked` (with the no-op engine), `shrikectl`, its systemd unit, `shriked.yaml`, the capture resources | the C library, `adduser`, `init-system-helpers` |
| `shrike-nginx-<nginx version>` | `ngx_http_shrike_module.so` for that nginx version, the snippet that loads it | `shrike`, the distribution's `nginx-abi-<version>-<n>` |

The module package depends on the ABI that the distribution's nginx
package provides (`nginx-abi-1.22.1-7` on Debian 12, `nginx-abi-1.26.3-1`
on Debian 13, `nginx-abi-1.24.0-1` on Ubuntu 24.04),
not on an exact package revision: a Debian security update that keeps the
ABI keeps the module installable, and an nginx with another ABI cannot be
installed alongside it. Spec 13.1 says this since the product owner
approved the wording change on 2026-12-09 (the module package depends on
that nginx's module ABI, not on an exact nginx version).

Every `shrike-nginx-<version>` installs the same module path. That is
fine while one Debian release has one nginx; when W15 builds several
module packages for one OS (distribution and nginx.org versions), they
need `Conflicts:` with each other or per-version file names.

## Architectures and file names

Every package is built for **amd64 and arm64** (Debian architecture
names), on each release, natively. The contents and install behaviour are
the same on both; `/usr/lib/shrike/libonnxruntime.so.1.31.0` is
Microsoft's release for that architecture. The model bundle is
architecture-independent: both architectures ship the same file, with the
same digest, as the single `packaging/model.lock` ensures; only ONNX
Runtime differs per architecture. On x86-64, `shriked` refuses to
start on a CPU without AVX2 (spec 2.4); arm64 has no such check.

A package file is named `<package>_<version>_<release>_<arch>.deb`, with
the release's code name: for example `shrike_0.1.0_noble_arm64.deb` and
`shrike-nginx-1.24.0_0.1.0_noble_arm64.deb`. This differs from Debian's
usual `<package>_<version>_<arch>.deb` on purpose: apt ignores file names,
and the code name keeps the same version built for three releases apart
in one release's files.

## Files

| Path | Owner, mode | Kind |
| --- | --- | --- |
| `/usr/sbin/shriked` | root, 0755 | |
| `/usr/bin/shrikectl` | root, 0755 | the admin API client, built from the same commit as `shriked` |
| `/usr/lib/systemd/system/shriked.service` | root, 0644 | |
| `/etc/shrike/` | root:shrike, 0750 | |
| `/etc/shrike/shriked.yaml` | root:shrike, 0640 | conffile |
| `/etc/shrike/resources/` | root:shrike, 0750 | empty in the release build |
| `/etc/shrike/resources/capture.yaml` | root:shrike, 0640 | conffile, capture build only |
| `/etc/shrike/api-token` | shrike:shrike, 0600 | created by postinst, kept on upgrade, removed on purge |
| `/etc/shrike/enrolment-token` | shrike:shrike, 0600 | not in the package: written by the C10 enrolment snippet; removed on purge |
| `/var/lib/shrike/control-plane/` | shrike:shrike, 0700 | not in the package: the C10 credential and delivery state, created by `shriked`; removed on purge |
| `/usr/share/shrike/systemd/control-plane-link.conf` | root, 0644 | both builds; inactive drop-in, `[Service]` `IPAddressAllow=any` (C10) |
| `/etc/systemd/system/shriked.service.d/control-plane-link.conf` | root, 0644 | not in the package: the drop-in as the snippet enables it; removed on purge only while identical to the shipped file (an edited copy stays, with a message) |
| `/var/lib/shrike/` | shrike:shrike, 0700 | state: revisions, event store; removed on purge |
| `/run/shrike/` | shrike:shrike, 0750 | systemd `RuntimeDirectory`; socket `shriked.sock` 0660 |
| `/usr/lib/shrike/libonnxruntime.so.1.31.0` | root, 0644 | release build; Microsoft's file, unmodified |
| `/usr/share/shrike/` | root, 0755 | |
| `/usr/share/shrike/public_suffix_list.dat` | root, 0644 | both builds; the Public Suffix List (MPL-2.0, unmodified) for rule R1; `shriked` prefers `/usr/share/publicsuffix/public_suffix_list.dat` where it exists (docs/rules-engine.md) |
| `/usr/share/shrike/artifacts/` | root, 0755 | release build |
| `/usr/share/shrike/artifacts/general` | root, 0644 | release build; the model `builtin:general` |
| `/usr/share/shrike/builtin-artifacts.sha256` | root, 0644 | release build; the list of built-in digests |
| `/usr/share/doc/shrike/copyright` | root, 0644 | Apache-2.0, then the Public Suffix List's MPL-2.0; in the release build also ONNX Runtime's MIT licence |
| `/usr/share/doc/shrike/onnxruntime/ThirdPartyNotices.txt.gz` | root, 0644 | release build |
| `/usr/lib/nginx/modules/ngx_http_shrike_module.so` | root, 0644 | module package |
| `/usr/share/nginx/modules-available/mod-http-shrike.conf` | root, 0644 | module package; one `load_module` line |

**Rule:** nothing secret may be readable by the group `shrike` in
`/etc/shrike`. `www-data` is in that group (for the socket), so it can read
the 0640 YAML files. Secrets (the API token today; TLS keys and control
plane credentials later) are `shrike:shrike` 0600.

## Built-in artifacts

Each built-in artifact is a file `/usr/share/shrike/artifacts/<name>`,
referenced as `builtin:<name>` (spec 6.6); the release build ships one,
`general`, the model bundle that `packaging/model.lock` pins
([The model lock](#the-model-lock)). The bundle is not a file in the
repository: `scripts/fetch-model` downloads it and checks its SHA-256.

**One source of truth.** For a release (`X.Y.Z`) or `~rc` version, the
`general` digest in the list below is `model.lock`'s `sha256` and nothing
else defines it: `scripts/package-deb` refuses such a build when the
bundle's SHA-256, or its manifest's `name`, `version` or `source_commit`,
differs from the lock, and writes the list from the file it installs. A
`~git` development build is not checked against the lock; CI builds it
with the test fixture `testdata/model-bundle/valid/tiny.swm`.

The list of built-in digests that C6 ("Digest") asks of C9 is
`/usr/share/shrike/builtin-artifacts.sha256`: one line per built-in
artifact, `<64 lowercase hex digits>  <name>`, the format `sha256sum`
writes (two spaces, or a space and `*`), names relative to the artifacts
directory, each a valid `builtin:` name (so the backslash-escaped lines
`sha256sum` writes for unusual file names never occur; empty lines are
ignored), each line ending in a newline, so
`cd /usr/share/shrike/artifacts && sha256sum -c ../builtin-artifacts.sha256`
checks them; the list is at most 64 KiB.
It sits outside the artifacts directory so that it is never listed as an
artifact. The daemon finds the list in the parent of the artifact
directory and serves a packaged file only when its SHA-256 equals the
listed digest (C6 "Digest", check 1). A missing list, a missing entry, a
malformed or duplicate line, or another digest is an error naming the
problem: the engine refuses the reference, and the admin API (C3) neither
lists nor finds the file.

### The model lock

`packaging/model.lock` names the bundle released as `builtin:general`. Its
header gives the format: `url=`, `sha256=`, `name=`, `version=`,
`tag=model/<name>-X.Y.Z` and `source_commit=`, all set, or `url=` and
`sha256=` empty while no model is released (then a release or `~rc` build
fails, saying so). `scripts/fetch-model` checks the shapes, that `tag` is
`model/<name>-<version>` and that the URL is in the location below;
`scripts/package-deb` checks the bundle against the lock (above), and
`/usr/share/doc/shrike/MODEL` repeats the lock's lines.

- **A change to `model.lock` is a model release.** Under
  [decision 0011](../decisions/0011-comparing-model-runs.md), "released"
  means shipped as `builtin:general`, and a `model/general-X.Y.Z` tag only
  marks a candidate's source commit; the lock is what makes it the
  release.
- **Approval.** A pull request that changes the lock needs the approval of
  the team 2 lead and of the product owner. The model must meet the gates
  of spec 11.3 (and decision 0011 rule 4, the release condition, once the
  product owner accepts it), and the PR links the model report
  (`dev-docs/models/`). A bundle whose manifest says `gates_passed: false`
  is shipped only as spec 16.4 allows for a model that misses an 11.3
  gate (detect mode only, the measured numbers published; the gate is not
  lowered silently), and the PR says so.
- **Location.** `url=` is an asset of the GitHub release of the tag
  `model/general-X.Y.Z` in this repository
  (`https://github.com/michalmedvecky/shrike-waf/releases/download/<tag>/<file>.swm`),
  published (not a draft: `scripts/fetch-model` downloads without a
  login) by team 2 with the same approval; making that release public is
  the product owner's call. `name=` is always `general`, the built-in
  model. `source_commit` is the
  commit that tag marks.
- **Tested before it merges.** A pull request (or push to `main`) that
  changes the lock, when the lock names a bundle, builds and tests the six
  release and architecture pairs with the locked model, as version
  `X.Y.Z~rc0` (dev-docs/packaging.md, "CI and releases"); `~rc0` is never
  an internal pre-release. On arm64 that runs C6's golden vectors with
  arm64 ONNX Runtime, at load of the serving session.

## ONNX Runtime

**(Note from W12, for W15; done by the release build.)** The ML engine loads ONNX
Runtime 1.31.0 at run time from a path fixed when `shriked` is built. The
release packages ship Microsoft's official release build, the one
`scripts/fetch-onnxruntime` fetches with SHA-256 digests pinned in the
repository: `libonnxruntime.so.1.31.0` installed as
`/usr/lib/shrike/libonnxruntime.so.1.31.0` (root, 0644), with `shriked`
built with `SHRIKE_ONNXRUNTIME_LIB=/usr/lib/shrike/libonnxruntime.so.1.31.0`
(crates/engine-ml/README.md, "ONNX Runtime"; the path must be absolute,
and the engine refuses a library whose version string is not exactly
1.31.0). Its licence (MIT) and
`ThirdPartyNotices.txt` from the same archive go into the package's
copyright file (`ThirdPartyNotices.txt` as
`/usr/share/doc/shrike/onnxruntime/ThirdPartyNotices.txt.gz`). The internal
capture package does not ship it: it runs no ML engine, and an `ml` engine
config there fails with a clear error. Both builds compile `shriked` with
the path above.

## Install behaviour

- **`shrike` install** creates the system user and group `shrike` (kept on
  purge). An existing system account `shrike` (uid below 1000, no login
  shell) is used, and gets a group of its own if it has none; an existing
  system group `shrike` (gid below 1000) is used for a new account. An
  existing login account `shrike`, or a group `shrike` with gid 1000 or
  more, makes the install fail with a message naming the rename commands. It sets the
  modes above, creates the API token if none exists (an existing one gets
  owner `shrike` and mode 0600 again), enables and starts
  `shriked.service`. The daemon runs in detect mode: the
  site `default` never blocks.
- **`shrike` upgrade** keeps the token, the state and changed conffiles,
  and restarts the daemon. The release build removes the capture build's
  `/etc/shrike/resources/capture.yaml` on every upgrade
  (`dpkg-maintscript-helper rm_conffile` with no prior version, in preinst,
  postinst and postrm); a changed file is kept as
  `capture.yaml.dpkg-bak`, which the daemon does not read, and purge
  deletes it.
- **`shrike` removal** stops the daemon and masks the unit (as debhelper
  does), keeping the configuration, the token and the state; a reinstall
  unmasks it and keeps whether it was enabled. **Purge** also deletes the
  token, the enrolment token, `/var/lib/shrike` (events, revisions and
  the control plane credential), the enabled control plane drop-in while
  it is identical to the shipped file (an edited one is kept, with a
  message), the empty `/etc/shrike` and the unit's enablement state.
- **Control plane drop-in** (C10): the package ships it inactive; the
  enrolment snippet copies it to `/etc/systemd/system/shriked.service.d/`.
  It adds `IPAddressAllow=any` to the unit, which otherwise allows only
  `localhost`, and nothing else. The filter covers both directions, so
  with the drop-in a non-loopback `api.listen` is no longer limited by
  it: the docs say to keep `api.listen` on loopback or narrow the
  drop-in. The base unit is the same with or without
  the link, and the `systemd-analyze security` gate holds with the
  drop-in enabled too.
- **`dpkg-reconfigure shrike`** creates a token if the file is missing and
  restarts the daemon.
- **Module package install** adds `www-data` to the group `shrike` so that
  nginx can open the socket, and prints the three steps that enable the
  module. It does not edit the nginx configuration and does not reload
  nginx.
- **Module package removal** deletes the link
  `/etc/nginx/modules-enabled/50-mod-http-shrike.conf` if it points to the
  package's snippet, because a link to a missing file stops nginx, and
  says that `shrike` directives must be removed. Purge also takes
  `www-data` out of the group `shrike`.

## Release files and signing

The GitHub release `vX.Y.Z` holds, for a published version:

| File | What |
| --- | --- |
| `<package>_<X.Y.Z>_<release>_<arch>.deb` | the release pairs: 3 releases, 2 architectures |
| `<name>.swm` | the model bundle shipped as `builtin:general` (C6), named as `packaging/model.lock`'s URL; its SHA-256 equals the lock's `sha256` and the `general` entry of the installed `builtin-artifacts.sha256` |
| `SHA256SUMS` | `sha256sum` output over the packages and the bundle |
| `SHA256SUMS.sigstore.json` | Sigstore bundle: keyless signature of `SHA256SUMS` |

The signature is keyless ([decision 0014](../decisions/0014-keyless-package-signing.md)):
it verifies with `cosign verify-blob --bundle SHA256SUMS.sigstore.json
--certificate-identity https://github.com/michalmedvecky/shrike-waf/.github/workflows/packages.yml@refs/tags/vX.Y.Z
--certificate-oidc-issuer https://token.actions.githubusercontent.com
SHA256SUMS`. Each package and the bundle also has a GitHub build
provenance attestation from the same workflow run (`gh attestation
verify`). Capture packages are never in a release. The release is made as
a draft; a person publishes it.

## Process hardening

The unit runs `shriked` as `shrike` with no capabilities, a read-only
system, writes only to `/var/lib/shrike` and `/run/shrike`, loopback and
Unix sockets only, and a system call filter (spec 12.3). The package test
checks that `systemd-analyze security shriked.service` scores 2.0 or less.

## Capture build differences (internal only)

The internal package is the capture build of P3 (`scripts/package-deb
--capture`). The release package (the default) differs:

| | Capture build | Release (spec 13.1) |
| --- | --- | --- |
| Engine | `noop` in detect mode, from `/etc/shrike/resources/capture.yaml` | the built-in ML model in detect mode, seeded by the daemon |
| `events.clean_sample_ratio` | `1.0` in `shriked.yaml`: every request is recorded | `0.0`, the daemon default |
| `noop` engine | compiled in (default feature) | `cargo build --no-default-features`; the build fails if the binary has an `engine_noop` symbol, and the package test checks `GET /v1/engines` |
| ONNX Runtime, model | not shipped | shipped (above) |
| `/etc/shrike/resources/capture.yaml` | shipped | not shipped; the release package removes it on upgrade with `dpkg-maintscript-helper rm_conffile`, or a daemon without `noop` rejects the resource files at start |
