# Benign traffic lab

Owner: team 5, with team 2. Work packages X13 (#53) and X9 (#27). Traffic
sourcing decision: #51 (synthetic traffic only, no real sites).

Open source web applications behind Debian's nginx with the Shrike module,
used by automated personas. The internal capture build (`shriked` in
detect mode, `docs/install-internal-deb.md`) records every request. The lab
yields benign requests for the training pipeline (W10) and is where the
capture build's fail-open behaviour is checked. Everything in it is
synthetic: accounts, passwords, posts, files and searches are generated
(`personas/labdata.py`), and nothing leaves the server except the export.
The personas send requests only to the lab's own nginx (`*.lab.test`
names resolve to 127.0.0.1).

## Run it

One command on the product owner's laptop creates the Hetzner server,
installs the lab, records, exports, uploads and destroys the server
(`infra/hetzner/README.md` for credentials and cost):

```sh
# The capture packages, built on Debian 12 (dev VM dev-d12):
#   scripts/package-deb --out <dir>, then copy both .deb files to target/deb/
export SHRIKE_INFRA_ENV_DIR=~/.config/shrike/hetzner/hetzner-shrike-dev
export SHRIKE_SSH_ALLOWED_CIDRS=203.0.113.7/32   # your public address
scripts/infra run benign                        # shows what it would do
scripts/infra run benign --yes --duration 60m
```

It takes about 12 minutes of setup plus the duration plus 2 minutes. The
server is a CCX33 (8 dedicated vCPU, 32 GB) on Debian 12 (`benign_image`),
because the internal packages are built for Debian 12 and its nginx 1.22.1.
The result lands in `target/infra/benign-<time>/` and in
`s3://<bucket>/recordings/benign/<time>/`:

| File | Contents |
| --- | --- |
| `export/` | `shriked events export`: `events.jsonl.gz` and `manifest.json` (contract C7) |
| `summary.md` | Counts and distributions only (`summarize`), safe to commit |
| `persona-stats.json` | Requests the personas sent, by app, action and HTTP status, per minute |
| `failopen.txt` | Result of the fail-open check |
| `images.txt` | The application images with their digests |
| `metrics-start.txt`, `metrics-end.txt` | The daemon's counters |

## What runs

| Host | Application (pinned image) | Licence | Request shapes it adds |
| --- | --- | --- | --- |
| `wp.lab.test` | WordPress 6.7.1 (`wordpress:6.7.1-php8.3-apache`), MariaDB 11.4.4 | GPL-2.0-or-later; MariaDB GPL-2.0 | Pages, search, comment and login forms, admin-ajax, REST API with application passwords, multipart media uploads |
| `git.lab.test` | Gitea 1.22.6 (SQLite) | MIT | Forms with CSRF tokens, repository browsing, REST API (POST, PATCH, DELETE with JSON bodies), git smart HTTP clones |
| `wiki.lab.test` | MediaWiki 1.42.3 (SQLite) | GPL-2.0-or-later | Query-heavy reads (`index.php?title=…&action=…`, `load.php`), typeahead search, `api.php`, multipart edit form with wikitext |
| `cloud.lab.test` | Nextcloud 30.0.4 (SQLite) | AGPL-3.0-or-later | WebDAV (PROPFIND with XML, PUT, MKCOL, MOVE, PROPPATCH, DELETE), OCS JSON API, login form |
| `todo.lab.test` | Vikunja 0.24.6 (SQLite) | AGPL-3.0-or-later | JSON REST where PUT creates, POST updates and DELETE removes; bearer tokens; multipart attachments; filter expressions in query strings |
| `rest.lab.test` | PostgREST 12.2.3 on PostgreSQL 16.6 (synthetic shop, `shopdb-init.sh`) | MIT; PostgreSQL Licence | Query operators in parameters (`price=lt.100`, `or=(…)`, `select=*,reviews(*)`), JSON writes, `Prefer` and `Range` headers, HEAD |
| `graphql.lab.test` | Hasura GraphQL Engine 2.44.0 on the same database | Apache-2.0 | GraphQL queries with variables, mutations, occasional introspection |
| `www.lab.test` | Static site served by nginx (`personas/gen_static.py`) | generated | Crawling via `robots.txt` and `sitemap.xml`, conditional and range requests, assets, 404s |

nginx is Debian's package (BSD-2-Clause), Docker is Debian's `docker.io`
(Apache-2.0). The applications run only inside the lab server; nothing of
them is redistributed by this repository. Image tags are pinned in
`compose.yaml`; `setup` records the digests it pulled in `images.txt`, and
the first capture's digests are in
[dev-docs/benign-lab/](../../dev-docs/benign-lab/).

Lab-only settings, because all personas reach the applications from the
same address (the Docker gateway) and would otherwise be throttled:
WordPress comment flood check off, MediaWiki rate limits off, Nextcloud
brute-force and rate-limit protection off, Vikunja rate limits off.
Telemetry, update checks and outgoing mail are off where the application
has a switch for it.

## Personas

`personas/lab_traffic.py` runs N concurrent personas (default 40,
`LAB_PERSONAS`). Each lives 1 to 15 minutes, then a new one takes its
slot, so a one-hour run sees several hundred distinct clients. A persona
has:

- a kind: anonymous reader (30 %), signed-in member (25 %), API client
  (15 %), mobile user (12 %), fumbler (8 %: wrong passwords, empty and
  misspelt searches, URLs that do not exist), crawler (5 %), administrator
  (5 %);
- a user agent matching the kind (desktop and mobile browsers, HTTP
  libraries and app clients, crawlers), and browser-like headers for the
  browser kinds;
- a language (`Accept-Language` and the language of what it types:
  English, Czech, German, Spanish, Japanese, Ukrainian);
- its own loopback source address 127.x.y.z, so the daemon sees distinct
  clients (exports truncate them to /24);
- one of the seeded accounts per application, with its own cookies.

Inputs mix plain text with the benign inputs that matter for false
positives: names with apostrophes, HTML in comments, shell and SQL
snippets in wiki pages and issues, paths, percent signs and quotes in
searches, binary uploads. Think times are exponential around 0.3 to 3
seconds per persona. The driver records only counts (app, action, HTTP
status), never content.

## Steps of a run

1. `setup DEB_DIR` (as root): Debian packages, the containers of
   `compose.yaml`, nginx virtual hosts (`nginx/lab.conf`), each
   application's install, then `personas/seed.py` creates 16 synthetic
   accounts per application and content (posts, repositories, issues, wiki
   pages, files, tasks). Seeding happens before the Shrike packages are
   installed, so it is not recorded. Then the packages are installed,
   `/etc/shrike/shriked.yaml` is set for the lab (below), the module is
   enabled for the whole `http` block (`/etc/nginx/conf.d/shrike.conf`),
   and a request to every host must show up in the daemon's counters.
2. `record SECONDS OUT_DIR`: runs the personas; halfway through,
   `failopen-check` stops `shriked` for 60 seconds while the personas keep
   going, probes every application each second, starts the daemon again
   and checks that requests are recorded again. After the personas stop,
   it waits 75 seconds (the export leaves out the last minute) and runs
   `shriked events export --since 24h`.
3. `scripts/infra` copies the result off the server, writes `summary.md`
   with `summarize`, uploads with `rclone` (credentials stay on the
   laptop) and destroys the server.

The daemon settings of the lab:

```yaml
instance: {name: shrike-benign, labels: {source: benign_lab}}
events:
  redaction: none            # lab and honeypot only (PO decision 2026-12-09, C7)
  clean_sample_ratio: 1.0    # every request is recorded
  capture_body_bytes: 65536  # whole JSON bodies and small uploads
  max_bytes: 17179869184     # 16 GiB, so nothing is evicted during a run
```

`redaction: none` is allowed only because every byte in the lab is
synthetic. It logs an error at every start and sets the gauge
`shrike_events_redaction_disabled` to 1. Never copy this file to a host
that serves real users.

## The fail-open check passes when

- the admin API does not answer while `shriked` is stopped (it really is
  down);
- no probe fails (no connection error, no 5xx) while it is down beyond
  what failed before the stop;
- nginx workers reconnect after the start (`shrike_connector_connections`);
- the events written during 20 seconds after the restart are at least the
  number of probe requests in that time (recording resumed).

Requests served while the daemon is down pass uninspected and are not
recorded; `failopen.txt` counts them from nginx's access log.

## Running parts by hand

On a server from `scripts/infra up benign --yes` (log in with
`scripts/infra ssh-config benign`), copy `labs/benign/` and the two `.deb`
files over, then `sudo ./setup <deb dir>` and
`sudo ./record 600 ~/rec`. `setup` is meant for a fresh server; run it
once. Destroy the server with `scripts/infra down benign --yes`.
