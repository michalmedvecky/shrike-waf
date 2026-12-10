# Honeypot

Owner: team 5, with teams 1 and 2. Work package X14 (#54), traffic
sourcing decision #51. Runbook (start, stop, what to watch, abuse
complaints, wiping): [dev-docs/honeypot.md](../../dev-docs/honeypot.md).
The server itself: [infra/hetzner/honeypot](../../infra/hetzner/honeypot/main.tf).

Decoy web applications on a spare domain, open to the internet, behind
Debian's nginx with the Shrike module. The internal capture build
(`shriked` in detect mode, fail open, `docs/install-internal-deb.md`)
records every request in full. It yields real in-the-wild traffic, mostly
attacks: scanners, exploit attempts, credential stuffing, crawlers. It is
not a benign source: almost nobody benign visits a new domain.

Everything here runs on the server; `scripts/infra honeypot up` copies the
committed folder (`git archive HEAD`) and the two `.deb` files over SSH and
runs `setup`.

## What runs

| Name | Application (pinned image) | Licence | Why |
| --- | --- | --- | --- |
| `<domain>`, `www.<domain>`, unknown names, the bare address | Static site of a made-up two-person web studio, served by nginx (`www/`), with a client login form that always fails | generated | Catches generic probes (`/.env`, `/.git/`, `/wp-login.php` on the wrong host, `/admin/`), form posts |
| `blog.<domain>` | WordPress 5.8.3 (`docker.io/library/wordpress:5.8.3-php7.4-apache`, January 2022), MariaDB 10.6.20 | GPL-2.0-or-later; MariaDB GPL-2.0 | The most scanned application on the web: `xmlrpc.php`, `wp-login.php` brute force, plugin probes, REST user enumeration |
| `git.<domain>` | Gitea 1.16.9 (`docker.io/gitea/gitea:1.16.9-rootless`, July 2022), SQLite, one public repository | MIT | Code hosting is probed for exposed repositories, API tokens and known Gitea flaws |
| `admin.<domain>` | phpMyAdmin 5.1.1 (`docker.io/library/phpmyadmin:5.1.1-apache`, January 2022) in front of the blog's database server | GPL-2.0-or-later | Login brute force and old phpMyAdmin exploits; a classic scanner target |

**Why these.** Old releases with a visible version (WordPress's generator
tag, Gitea's footer and API, phpMyAdmin's login page) draw version-matched
exploit attempts as well as generic scans, which is what the attack side of
the model needs. They are not deliberately broken: no vulnerable plugins,
no default or weak passwords, registration closed. We want requests, not a
compromise, and an application that is easy to take over would mostly
record one attacker's session after the takeover. Releases from 2022 are
old enough to be listed by scanners and new enough to run on today's
Docker. Memory fits a 4 GB server (about 300 MB for all four in a test).
Every image is pinned by registry, tag and digest in `compose.yaml`.

**Nothing of value.** Content is a few made-up posts and one repository
with a generated README. Passwords are random and different for each
application (WordPress administrator, Gitea administrator, database root,
database user, phpMyAdmin's cookie secret), generated on the server into
`/srv/honeypot/.env` (root only), used only by `setup`, and never written
anywhere else. The database's root account accepts only connections from
inside its own container. No
credential of any real service is on the server: not the Hetzner token,
not the bucket key, not a Git or registry login. The SSH key is a key of
its own (`~/.ssh/shrike_honeypot_ed25519`), and only its public half is on
the server.

**Kept from being abused as a host for others:** WordPress has comments
closed (posts to `wp-comments-post.php` are still recorded by `shriked`,
but WordPress stores nothing, so no visitor's text or address piles up in
its database), cannot install or edit plugins and themes
(`DISALLOW_FILE_MODS`) and has WP-Cron off (it would call the site's own
name from inside the container, which the filter drops); Gitea has
registration closed, migrations off and offline mode on; phpMyAdmin
connects only to its fixed server (`PMA_ARBITRARY` off), so it cannot be
used to reach other databases.

## Containment

| Layer | What it does |
| --- | --- |
| Hetzner Cloud Firewall (`infra/hetzner/honeypot/main.tf`; Hetzner's resolver and NTP addresses are written there and in `egress`, see the runbook's troubleshooting if they change) | Inbound: 80 and 443 from anywhere, 22 only from the jump host's address (a single /32 or /128). Outbound: DNS to Hetzner's resolvers, NTP to Hetzner's three servers, HTTP and HTTPS, ICMP; everything else dropped. No private network, so no path to the ephemeral runs or anything else in the project. |
| Packet filter on the host, containers (`egress`, `honeypot-egress.service`) | Two bridges: `br-honeypot` (172.30.0.0/24: blog, git, admin; nginx proxies here) and `br-honeypot-db` (172.30.1.0/24, internal: the database, blog and admin). Containers may talk to each other on the same bridge and answer connections made to them. Any other connection a container starts is dropped: the internet, the metadata service (169.254.169.254), the host (SSH, `shriked`'s admin API, nginx), the other bridge. DNS lookups are dropped too and counted apart: Docker's resolver forwards them from inside the container, and WordPress or Gitea make some, so they are expected, not an alarm. Lives in the mangle table, which Docker does not rewrite, and starts before Docker (Docker requires it, so if it fails no decoy starts). |
| Packet filter on the host, host accounts (same script) | On the internet interface only replies, ICMP, DNS to Hetzner's resolvers (root, `_apt`, `systemd-timesync`), NTP to Hetzner (`systemd-timesync`), and HTTP/HTTPS for apt's download user `_apt` and the group `honeypot-egress`, which only `certbot.service` and `honeypot-tls.service` get (systemd `SupplementaryGroups`). Every other connection is dropped, root's, `www-data`'s (nginx) and `shrike`'s included. `setup` lets root use HTTP/HTTPS only while it pulls the images. |
| Rule loading | Atomic (`iptables-restore --noflush` replaces only the filter's two chains), so a reload never leaves a gap. `nftables.service` is masked: its `flush ruleset` would wipe the filter and Docker's rules. Drops are logged (`honeypot-container-dns`, `honeypot-container-drop`, `honeypot-host-drop`) and counted in `status`. |
| Containers (`compose.yaml`) | No published ports (nginx proxies to fixed addresses); all capabilities dropped; never root (phpMyAdmin and WordPress run Apache as `www-data`, with the port limit lowered inside the container); `no-new-privileges`; no IPv6; memory (128 to 384 MB), CPU (half a core) and process (256) limits; read-only root filesystems, writable only in data volumes and `/tmp`. Docker's default bridge is off. Not `userns-remap`: no container runs as root already, and remapping would change the ownership of the fixed-user images' volumes for no gain here. |
| Host | Login user `ops`, key only, from the jump host only; no root login, no password login, no TCP forwarding. The laptop's SSH configuration forwards nothing to the server (no agent, no X11, no ports). Security updates install themselves daily and reboot the server at 03:30 UTC when one needs it; `docker.io` is held (a newer Docker could forward container DNS from the host, past the filter). The metadata service's user data holds nothing secret (only the public key). |

**Checked before anything is online.** `setup` runs `containment-check`
right after the decoys start, while nginx is stopped: a positive control
(the Gitea container reaches phpMyAdmin on its bridge, so the probe works),
then five connections that must be blocked (metadata service,
`http://1.1.1.1/`, the host on the bridge, the host's public address, the
database on the other bridge), each of which must fail and raise the
filter's drop counter; a DNS lookup that must fail and raise the DNS
counter; and no IPv6 in the containers. Then nginx starts on 127.0.0.1 only
for the recording and fail-open checks, and only after all of them pass
does it listen on the public addresses. If any step fails, `setup` stops
nginx and the decoys on its way out. The check runs again at every boot
(`honeypot-boot-check.service`, `boot-check`), before nginx: nginx requires
it, so if it fails nginx stays stopped and the decoys are stopped too.
`sudo honeypot-containment-check` repeats the check at any time.

**Residual risk.**

- Root on the host can still make DNS queries to Hetzner's resolvers,
  which could carry data out through a DNS tunnel; and `_apt` and the two
  certbot units can open HTTP and HTTPS connections to anywhere (Debian's
  mirrors and Let's Encrypt use changing addresses, so neither filter can
  name them). An attacker with root on the host can use any of these, or
  simply change the filter.
- Getting root needs a container escape or an nginx-level exploit on a
  patched Debian 12 on top of a decoy compromise. Root can read everything
  on the server, recorded requests included, but no credential of any
  other system.
- The SSH host key is trusted on first use (`StrictHostKeyChecking
  accept-new`, a known_hosts file of the honeypot's own): the first
  connection after `up` or `rebuild` could be intercepted between the jump
  host and Hetzner. It is only a decoy server with a key of its own.
- The signals are in `status` (connection drop counters above zero,
  unexpected containers or load), and the answer is the same every time:
  `scripts/infra honeypot down --yes`, or `rebuild` (dev-docs/honeypot.md).

## Recording

The daemon settings (written by `setup` to `/etc/shrike/shriked.yaml`):

```yaml
instance: {name: shrike-honeypot, labels: {source: honeypot}}
events:
  redaction: none            # lab and honeypot only (PO decision 5 of 2026-12-09, C7)
  clean_sample_ratio: 1.0    # every request recorded
  capture_body_bytes: 65536
  max_bytes: 8589934592      # 8 GiB of the 40 GB disk
  max_age_days: 14
```

`redaction: none` is allowed here by the product owner's decision 5 of
2026-12-09 (contract C7): the daemon logs an error at every start and
reload and sets `shrike_events_redaction_disabled` to 1; `setup` fails
unless it sees both. Visitors are real third parties, so their requests
can hold personal data; exports truncate client addresses (IPv4 /24, IPv6
/48, also in forwarding headers) and carry no evidence windows (C7
decisions 1 and 4). The data is handled like live traffic
(`training/data/manifest.yaml`, sources `honeypot` and `honeypot-eval`).

Every name is checked once by `setup`: a request to each must show up in
the daemon's counters, and nginx must keep serving the proxied blog with
`shriked` stopped and with `shriked` hung (`SIGSTOP`: connections open,
nothing answers), each request within half a second of the slowest
baseline request (fail open).

**Daily export, pulled, not pushed.** `honeypot-export.timer` runs
`export-daily` at 00:15 UTC: `shriked events export` of the previous UTC
day into `/var/lib/honeypot/exports/<day>/` (root only), chained by
`until` so that a day the server was down is picked up by the next export.
The server never holds bucket credentials: `scripts/infra honeypot pull`
on the laptop copies every export it has not uploaded yet over SSH
(exactly the four files below, each with a size cap, and `manifest.json`
must parse),
uploads it with the laptop's `s3.env` to
`s3://<bucket>/recordings/honeypot/<day>/` and marks it `.pulled` on the
server; it deletes its local copy after the upload. The server deletes
pulled exports after 3 days and any export after 30. The bucket keeps
each day for 30 days (`pull` deletes older ones), and the operator moves
it to the DGX Spark meanwhile (product owner, 2026-12-10;
dev-docs/honeypot.md). A compromised decoy (or even root on the server)
gets no key to the bucket.

| File in `<day>/` | Contents |
| --- | --- |
| `export/` | `events.jsonl.gz` and `manifest.json` (contract C7) |
| `metrics.txt` | The daemon's counters at export time |
| `images.txt` | The decoy images with their digests |

## TLS

Every name is served over HTTP from the start, and the bare address and
unknown names also over HTTPS with Debian's self-signed certificate.
`honeypot-tls.timer` runs `tls` every 15 minutes: for each name whose A
record (and AAAA record, if there is one) resolves to the server, it asks
Let's Encrypt for a certificate (HTTP-01 through `/.well-known/acme-challenge/`),
then regenerates the nginx configuration (`nginx-conf`): HTTPS for that
name, and its HTTP server redirects there. Names without records are never
sent to Let's Encrypt, so missing records cannot use up its
failed-validation limit. Renewal is Debian's `certbot.timer`. Certificates
are logged publicly (Certificate Transparency), which is how most scanners
find a new name within hours.

Running `setup` registers an ACME account and so accepts the Let's Encrypt
Subscriber Agreement; the product owner accepted it on 2026-12-10. The
account has no contact address by default (`certbot
--register-unsafely-without-email`), so nobody gets expiry warnings:
`status` lists each certificate's end date. `SHRIKE_HONEYPOT_ACME_EMAIL`
stays an option.

## Files

| File | Installed as | Role |
| --- | --- | --- |
| `setup` | (run once from `~/honeypot`) | Installs everything below |
| `compose.yaml` | `/srv/honeypot/compose.yaml` | The decoys |
| `names` | `/etc/honeypot/names` | Host names and what answers them |
| `www/` | `/srv/honeypot/www/` | The static site (`__SITE__` and `__DOMAIN__` filled in) |
| `nginx-conf` | `/usr/local/sbin/honeypot-nginx-conf` | Writes `/etc/nginx/sites-available/honeypot.conf` |
| `egress` | `/usr/local/sbin/honeypot-egress` | The packet filter |
| `containment-check` | `/usr/local/sbin/honeypot-containment-check` | Proves the filter from inside a container |
| `boot-check` | `/usr/local/sbin/honeypot-boot-check` | The check at every boot, before nginx |
| `tls` | `/usr/local/sbin/honeypot-tls` | Certificates once DNS points here |
| `export-daily` | `/usr/local/sbin/honeypot-export-daily` | The daily export |
| `status` | `/usr/local/sbin/honeypot-status` | Health, for `scripts/infra honeypot status` |
| `systemd/` | `/etc/systemd/system/` | `honeypot-egress.service`, `honeypot-tls.timer`, `honeypot-export.timer`; `honeypot-boot-check.service`; `certbot-egress.conf` as the drop-in `certbot.service.d/honeypot-egress.conf`, `nginx-boot-check.conf` as `nginx.service.d/honeypot-boot-check.conf` |
