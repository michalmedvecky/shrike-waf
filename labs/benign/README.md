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
# The capture packages, built and tested by CI (packages workflow, main):
gh run download -R michalmedvecky/shrike-waf -n debs-bookworm-amd64 -D target/deb-ci \
  "$(gh run list -R michalmedvecky/shrike-waf -w packages.yml -b main -s success -L 1 --json databaseId -q '.[0].databaseId')"
export SHRIKE_DEB_DIR=target/deb-ci/capture
# That is main's newest passing build (artifacts are kept 7 days); its
# capture/ version names the commit. If main's run is older or failing,
# start one: gh workflow run packages.yml -R michalmedvecky/shrike-waf
export SHRIKE_INFRA_ENV_DIR=~/.config/shrike/hetzner/hetzner-shrike-dev
export SHRIKE_SSH_ALLOWED_CIDRS=203.0.113.7/32   # your public address
scripts/infra run benign                        # shows what it would do
scripts/infra run benign --yes --duration 60m
```

It takes about 12 minutes of setup plus the duration (at least `10m`;
`45m`, `1h30m`, `10m30s` and plain seconds are accepted) plus 2 minutes.
The server gets the committed `labs/benign/` (`git archive HEAD`), never
local edits or untracked files. The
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
| `dufs.lab.test` | dufs 0.47.0 (`sigoden/dufs:v0.47.0`) | MIT OR Apache-2.0 | Directory listings (`?json`, `?simple`, sorting), `?q=` search, `?hash`, `?zip`, range downloads, WebDAV PUT, MKCOL, MOVE, DELETE; anonymous reads |
| `files.lab.test` | File Browser 2.63.23 (`filebrowser/filebrowser:v2.63.23`) | Apache-2.0 | JSON login, token in `X-Auth`, `/api/resources` with raw-body uploads, rename and copy by PATCH with query parameters, checksums, search, shares, `/api/raw?auth=` downloads |
| `dav.lab.test` | hacdias/webdav 5.18.0 (`hacdias/webdav:v5.18.0`) | MIT | Desktop WebDAV clients and rclone: OPTIONS, PROPFIND (allprop, prop lists, empty body), LOCK and UNLOCK with `If` headers, PUT, HEAD, COPY, MOVE, DELETE |
| `filer.lab.test` | SeaweedFS 4.55 filer (`chrislusf/seaweedfs:4.55`) | Apache-2.0 | JSON listings, multipart uploads, `?metadata=true`, renames by `?mv.from=`, DELETE |
| `s3.lab.test` | SeaweedFS 4.55 S3 gateway (same container) | Apache-2.0 | S3 with AWS Signature V4 from rclone: ListObjectsV2, PutObject, HEAD, CopyObject and DeleteObject (moves), path-style buckets |

nginx is Debian's package (BSD-2-Clause), Docker is Debian's `docker.io`
(Apache-2.0), rclone is Debian's package (1.60.1, MIT). `NOTICE` lists
every image and package with its version, licence and source. The applications run only inside the lab server; nothing of
them is redistributed by this repository. Image tags are pinned in
`compose.yaml`; `setup` records the digests it pulled in `images.txt`, and
the first capture's digests are in
[dev-docs/benign-lab/](../../dev-docs/benign-lab/).

Lab-only settings, because all personas reach the applications from the
same address (the Docker gateway) and would otherwise be throttled:
WordPress comment flood check off, MediaWiki rate limits off, Nextcloud
brute-force and rate-limit protection off, Vikunja rate limits off.
File Browser is archived upstream (2.63.23 is its last release); it runs
here only behind the lab's loopback nginx, with its command runner off
(the default). The SeaweedFS filer has no authentication, as by default.

The file-storage applications are all under permissive licences. ownCloud
and servers built on sabre/dav are left out on purpose: Nextcloud is built
on sabre/dav and is the held-out application (below), so nothing in the
lab shares its WebDAV code.
Telemetry, update checks and outgoing mail are off where the application
has a switch for it.

## Personas

`personas/lab_traffic.py` runs N concurrent personas (default 40,
`LAB_PERSONAS`). Each lives 1 to 15 minutes, then a new one takes its
slot, so a one-hour run sees several hundred distinct clients. A persona
has:

- a kind: anonymous reader (28 %), signed-in member (23 %), API client
  (14 %), mobile user (11 %), fumbler (7 %: wrong passwords, empty and
  misspelt searches, URLs that do not exist), sync client (7 %, below),
  crawler (5 %), administrator (5 %);
- a user agent matching the kind (desktop and mobile browsers, HTTP
  libraries and app clients, crawlers), and browser-like headers for the
  browser kinds;
- a language (`Accept-Language` and the language of what it types:
  English, Czech, German, Spanish, Japanese, Ukrainian);
- its own loopback source address 127.x.y.z, so the daemon sees distinct
  clients (exports truncate them to /24);
- one of the seeded accounts per application, with its own cookies.

The sync client keeps a local folder of generated files in step with one
of three remotes, mostly with rclone (`personas/rclone_lab.py`): WebDAV on
`dav.lab.test` and `dufs.lab.test`, S3 on `s3.lab.test`. It copies the
folder (files from `labdata.storage_file`, below), then changes it and runs `sync`, `check`, listings (`lsjson`,
`lsf`, `lsl`, `size`, `lsd`), downloads and renames (`copyto`,
`moveto`). rclone connects from the persona's own loopback address
(`--bind`) with its own user agent; its remotes are given in environment
variables, so no rclone configuration file is written. Between rclone runs it
also behaves as a desktop WebDAV client (Windows, macOS, GNOME, KDE,
davfs2, Cyberduck and WinSCP user agents). The other kinds use dufs,
File Browser and the filer API now and then.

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
   pages, files, tasks; folders and files in the file-storage applications
   and three S3 buckets; one shared `sync` account for WebDAV and dufs and
   one S3 key pair for the sync clients). Seeding happens before the Shrike packages are
   installed, so it is not recorded. Then the packages are installed,
   `/etc/shrike/shriked.yaml` is set for the lab (below), the module is
   enabled for the whole `http` block (`/etc/nginx/conf.d/shrike.conf`),
   and a request to every host must show up in the daemon's counters.
2. `record SECONDS OUT_DIR`: runs the personas; halfway through,
   `failopen-check` makes the daemon fail three ways while the personas
   keep going (below). After the personas stop,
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
synthetic. It means the export holds the lab's secrets in clear, as the
personas sent them: login form passwords, Basic auth application
passwords, Gitea tokens, Vikunja bearer tokens and the Hasura admin secret
header. All are synthetic, random per run (the admin and database ones) or
derived from a fixed seed (the persona accounts), and die with the server;
they unlock nothing outside the lab. It logs an error at every start and sets the gauge
`shrike_events_redaction_disabled` to 1. Never copy this file to a host
that serves real users.

## The fail-open check

Three cases, one after the other, each with probes of every application
once a second before, during and after:

| Case | Failure | Outage |
| --- | --- | --- |
| `stop` | `systemctl stop shriked` (graceful) | 60 s, then start |
| `kill` | SIGKILL (a crash: connections reset) | until systemd restarts it (1 s) |
| `hang` | SIGSTOP (connections open, nothing answers) | 30 s, then SIGCONT |

nginx's access log (`nginx/log.conf`) carries the connector's
`$shrike_action` and `$shrike_reason` and the time as Unix seconds, so the
check reads directly what the module did. A case passes when:

- no probe fails (no connection error, no 5xx) during the outage beyond
  what failed before it, and no probe takes more than 3 s;
- nginx's log shows `fail_open` during the outage: at least one per probe
  for `stop` and `hang` (reason `unavailable` or `timeout`), at least one
  for `kill`;
- after the outage, the probes are inspected again (`allow`) and the
  events written in the next 15 s are at least the number of probes
  (recording resumed);
- for `stop`, the admin API no longer answers (the daemon really is down).

`failopen.txt` also reports probe latency (p50, p99) and nginx's request
time before, during and after each outage, and the `fail_open` reasons.
Requests served during an outage pass uninspected and are not recorded.

## Limits of the traffic

- Plain HTTP/1.1 on `*.lab.test`, no TLS or HTTP/2, no proxy or CDN
  headers. No JavaScript runs: single-page-app and XHR requests are
  approximated by the driver.
- Every client address is in 127/8 (one per persona, truncated to /24 in
  exports). No real traffic looks like that: do not use client address
  features from this source.
- Vocabulary, user agents (about 30) and persona plans are small, and the
  seeded content is the same in every run (fixed seed). Bodies and queries
  repeat: deduplicate on normalised content and split by run or persona,
  not by event. Shape counts of Gitea, Nextcloud and the file-storage
  applications are inflated by random file names.
- The sync clients share one WebDAV account and one S3 key pair, and the
  files are small and generated (at most about 150 KB), far below rclone's
  multipart cutoff (200 MiB): no multipart or chunked uploads.
- The file-storage applications get their own vocabulary, folders and file
  maker (`labdata.STORAGE_WORDS`, `STORAGE_FOLDERS`, `storage_file`):
  log, YAML, SVG, TSV, GIF, INI and binary files, none of the formats or
  words the Nextcloud persona's `a_file` uses. Their traffic is planned as
  training data and Nextcloud is the test set, so a pipeline test checks
  that they share no word, held-out stem, name suffix or 32-byte piece of
  file content with it.
- Think times are not fitted to any real traffic.
- The applications and versions do not match `training/data/manifest.yaml`
  yet (it holds Nextcloud out for testing); filing a capture under a data
  source is team 2's decision before `ingest`. The file-storage hosts are
  in no manifest source yet: `ingest` counts their events as unlisted
  hosts and reads none of them until team 2 files them (they are planned
  as an unlabelled transfer set for distillation, not as test data). They
  are WebDAV, like the held-out Nextcloud, so a model trained on them no
  longer meets Nextcloud's WebDAV as an unseen kind of traffic; report
  results on `cloud.lab.test` separately when they are used.

## Running parts by hand

On a server from `scripts/infra up benign --yes` (log in with
`scripts/infra ssh-config benign`), copy `labs/benign/` and the two `.deb`
files over, then `sudo ./setup <deb dir>` and
`sudo ./record 600 ~/rec`. `setup` is meant for a fresh server; run it
once. Destroy the server with `scripts/infra down benign --yes`.
