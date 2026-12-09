# packaging

Files installed by the Shrike packages, and the maintainer scripts of the
internal Debian packages. Owner: team 5. Built by
[`scripts/package-deb`](../scripts/package-deb); layout and install
behaviour in [C9](../dev-docs/contracts/packaging.md), build and test notes
in [dev-docs/packaging.md](../dev-docs/packaging.md).

| Path | Installed as |
| --- | --- |
| `shriked.service` | `/usr/lib/systemd/system/shriked.service` (hardening of spec 12.3) |
| `shriked.yaml` | `/etc/shrike/shriked.yaml` |
| `resources/capture.yaml` | `/etc/shrike/resources/capture.yaml` (capture build only) |
| `nginx/mod-http-shrike.conf` | `/usr/share/nginx/modules-available/mod-http-shrike.conf` |
| `deb/shrike.*` | maintainer scripts of `shrike` |
| `deb/shrike-nginx.*` | maintainer scripts of `shrike-nginx-<version>` |
