# C9 (draft): package layout and install behaviour

Status: **draft**, written with the internal capture package (P3). Owner:
team 5. Consumers: team 1 (daemon, connector), team 4 (docs). It needs
approval from those leads before it counts as a contract. It covers only
what the internal Debian packages do today; W15 extends it to every OS,
architecture and nginx version of spec 2.4 and to signing (spec 13.2).

Spec 13.1 is the source. How the packages are built and tested:
[../packaging.md](../packaging.md).

## Packages

| Package | Contents | Depends |
| --- | --- | --- |
| `shrike` | `shriked`, its systemd unit, `shriked.yaml`, the capture resources | the C library, `adduser`, `init-system-helpers` |
| `shrike-nginx-<nginx version>` | `ngx_http_shrike_module.so` for that nginx version, the snippet that loads it | `shrike`, Debian's `nginx-abi-<version>-<n>` |

The module package depends on the ABI that Debian's nginx package provides
(`nginx-abi-1.22.1-7` on Debian 12, `nginx-abi-1.26.3-1` on Debian 13),
not on an exact package revision: a Debian security update that keeps the
ABI keeps the module installable, and an nginx with another ABI cannot be
installed alongside it.

## Files

| Path | Owner, mode | Kind |
| --- | --- | --- |
| `/usr/sbin/shriked` | root, 0755 | |
| `/usr/lib/systemd/system/shriked.service` | root, 0644 | |
| `/etc/shrike/` | root:shrike, 0750 | |
| `/etc/shrike/shriked.yaml` | root:shrike, 0640 | conffile |
| `/etc/shrike/resources/` | root:shrike, 0750 | |
| `/etc/shrike/resources/capture.yaml` | root:shrike, 0640 | conffile, capture build only |
| `/etc/shrike/api-token` | shrike:shrike, 0600 | created by postinst, kept on upgrade, removed on purge |
| `/var/lib/shrike/` | shrike:shrike, 0700 | state: revisions, event store; removed on purge |
| `/run/shrike/` | shrike:shrike, 0750 | systemd `RuntimeDirectory`; socket `shriked.sock` 0660 |
| `/usr/lib/nginx/modules/ngx_http_shrike_module.so` | root, 0644 | module package |
| `/usr/share/nginx/modules-available/mod-http-shrike.conf` | root, 0644 | module package; one `load_module` line |

`/usr/share/shrike/artifacts/` (spec 13.1) appears with the built-in model
(W12).

## Install behaviour

- **`shrike` install** creates the system user and group `shrike` (kept on
  purge; an existing account of that name is used, with a warning if it is
  a login account), sets the modes above, creates the API token if none exists,
  enables and starts `shriked.service`. The daemon runs in detect mode: the
  site `default` never blocks.
- **`shrike` upgrade** keeps the token, the state and changed conffiles,
  and restarts the daemon.
- **`shrike` removal** stops and disables the daemon; **purge** also
  deletes the token, `/var/lib/shrike` (events and revisions) and the empty
  `/etc/shrike`.
- **Module package install** adds `www-data` to the group `shrike` so that
  nginx can open the socket, and prints the three steps that enable the
  module. It does not edit the nginx configuration and does not reload
  nginx.
- **Module package removal** deletes the link
  `/etc/nginx/modules-enabled/50-mod-http-shrike.conf` if it points to the
  package's snippet, because a link to a missing file stops nginx, and
  says that `shrike` directives must be removed. Purge also takes
  `www-data` out of the group `shrike`.

## Process hardening

The unit runs `shriked` as `shrike` with no capabilities, a read-only
system, writes only to `/var/lib/shrike` and `/run/shrike`, loopback and
Unix sockets only, and a system call filter (spec 12.3). The package test
checks that `systemd-analyze security shriked.service` scores 2.0 or less.

## Capture build differences (internal only)

The internal package is the capture build of P3. W15's release package
will differ in two places:

| | Capture build | Release (spec 13.1) |
| --- | --- | --- |
| Engine | `noop` in detect mode, from `/etc/shrike/resources/capture.yaml` | the built-in ML model in detect mode, seeded by the daemon |
| `events.clean_sample_ratio` | `1.0` in `shriked.yaml`: every request is recorded | `0.0`, the daemon default |
