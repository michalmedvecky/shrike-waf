# packaging

Files installed by the Shrike packages, and the maintainer scripts of the
Debian and Ubuntu packages. Owner: team 5, with team 1. Built by
[`scripts/package-deb`](../scripts/package-deb) (release build, the
default) or `scripts/package-deb --capture` (internal capture build), in a
container of each release by
[`scripts/package-deb-docker`](../scripts/package-deb-docker); layout and
install behaviour in [C9](../dev-docs/contracts/packaging.md), build and
test notes in [dev-docs/packaging.md](../dev-docs/packaging.md).

| Path | Installed as |
| --- | --- |
| `shriked.service` | `/usr/lib/systemd/system/shriked.service` (hardening of spec 12.3) |
| `shriked.yaml` | `/etc/shrike/shriked.yaml` (release build: all defaults) |
| `capture/shriked.yaml` | `/etc/shrike/shriked.yaml` (capture build) |
| `capture/capture.yaml` | `/etc/shrike/resources/capture.yaml` (capture build) |
| `nginx/mod-http-shrike.conf` | `/usr/share/nginx/modules-available/mod-http-shrike.conf` |
| `deb/shrike.*` | maintainer scripts of `shrike`; `scripts/package-deb` replaces their `#MAINTSCRIPT#` line |
| `deb/shrike-nginx.*` | maintainer scripts of `shrike-nginx-<version>` |
| `docker/Dockerfile` | not installed: the build environment of one release (`scripts/package-deb-docker`) |
| `docker/Dockerfile.test` | not installed: a systemd host for `scripts/test-deb` (`scripts/test-deb-docker`) |
| `model.lock` | not installed: URL and SHA-256 of the released model bundle a tag ships (`scripts/fetch-model`); empty until W13 |
