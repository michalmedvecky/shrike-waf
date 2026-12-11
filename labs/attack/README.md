# Isolated attack lab

Owner: team 5, with team 2. Work package ATTACK-LAB ([#22](https://github.com/michalmedvecky/shrike-waf/issues/22),
plan section 3 and 7). Traffic sourcing decision: [#51](https://github.com/michalmedvecky/shrike-waf/issues/51)
(synthetic traffic only, no real sites).

Deliberately vulnerable web applications behind Debian's nginx with the
Shrike capture module, attacked by pinned open-source tools, in a network
with **no egress**. The internal capture build (`shriked` in detect mode,
`docs/install-internal-deb.md`) records every request on the same path as
the [benign lab](../benign/README.md), so the W10 ingest
([training/](../../training/README.md)) reads the export unchanged. The lab
yields attack requests covering every class of the 8-class model, each with
a ground-truth label, plus a benign baseline against the same apps (hard
negatives).

Everything in it is synthetic and destroyed at the end of the run. The
applications are vulnerable by design; the isolation ("Containment" below)
is what keeps that safe. Nothing here is ever reachable from the internet,
and after setup nothing in the lab can reach the internet, the cloud
metadata service or DNS.

## Run it

One command on the product owner's laptop creates the servers, sets the lab
up, records, exports, uploads and destroys everything
([infra/hetzner/README.md](../../infra/hetzner/README.md) for credentials,
cost and isolation):

```sh
# The capture packages, built on Debian 12 (dev VM dev-d12):
#   scripts/package-deb --out <dir>, then copy both .deb files to target/deb/
export SHRIKE_INFRA_ENV_DIR=~/.config/shrike/hetzner/hetzner-shrike-dev
export SHRIKE_SSH_ALLOWED_CIDRS=203.0.113.7/32   # your public address
scripts/infra run attack                         # shows what it would do
scripts/infra run attack --yes --duration 2h
```

It takes about 15 minutes of setup (image pulls and the tool-image build)
plus the duration (at least `10m`) plus a couple of minutes. The servers get
the committed `labs/attack/` (`git archive HEAD`), never local edits. The
result lands in `target/infra/attack-<time>/` and in
`s3://<bucket>/recordings/attack/<time>/`:

| File | Contents |
| --- | --- |
| `export/` | `shriked events export`: `events.jsonl.gz` and `manifest.json` (C7) |
| `ground-truth.jsonl` | One line per driver run (window): tool, intended class, target, host, split, kind, start, end (RFC 3339). The labels, recorded outside the request. |
| `driver-stats.json` | Each run's window and exit code |
| `tool-logs/` | The tail of each run's own output (diagnosis only) |
| `summary.md` | Counts per class, tool and target (`summarize`), no data, safe to commit |
| `failopen.txt` | Result of the fail-open check |
| `containment.txt` | The containment check run just before recording |
| `isolation.txt` | The laptop-side isolation check after setup |
| `images.txt` | The application images with their digests |
| `metrics-start.txt`, `metrics-end.txt` | The daemon's counters |

## Topology

Two ephemeral Hetzner servers on a private network (infra/hetzner):

- `shrike-bastion`: a public server that serves the lab its time (chrony)
  and, **during setup only**, its single route to the internet (NAT), and is
  the SSH jump host. It runs none of the lab.
- `shrike-lab`: Debian 12, **no public interface**. At boot it has no default
  route, so no egress. `setup` adds a temporary default route (via the
  private network's gateway, whose route to the internet points at the
  bastion) to pull the images, then removes it and proves the lab is sealed.

Inside the lab, one Docker bridge (`br-attack`, 172.31.0.0/24) carries the
applications, the generated sink, the tool container and ZAP; a second,
internal bridge carries the databases and the LDAP server. The host's nginx
listens on the bridge gateway (172.31.0.1) and proxies each `*.lab.test`
host to one application container, so a tool's request is recorded exactly
as any client's would be. The tools reach nginx at the gateway with a `Host`
header; they never reach the host otherwise, the databases, the daemon's
admin API, or anything off the lab.

## What runs

Applications, pinned by digest in [`compose.yaml`](compose.yaml):

| Host | Application | Role | Licence |
| --- | --- | --- | --- |
| `dvwa.lab.test` | DVWA (with MariaDB, as in its own compose file) | training target | GPL-3.0-only |
| `juice.lab.test` | OWASP Juice Shop | training target | MIT |
| `webgoat.lab.test` | OWASP WebGoat | training target | GPL-2.0-or-later |
| `sink.lab.test` | generated sink (one route per class) | training target | own |
| `mutillidae.lab.test` | OWASP Mutillidae II | **held-out target** | GPL-3.0-only |
| `sink-test.lab.test` | generated sink (second instance) | **held-out target** | own |

Tools, pinned in [`tools/Dockerfile`](tools/Dockerfile) (nuclei templates and
payload lists vendored so the lab runs offline): sqlmap, ghauri, commix,
XSStrike, dalfox, nuclei, nikto, ffuf, and ZAP (its own image). The driver
([`driver/drive.py`](driver/drive.py)) runs them in bounded, sequential
windows, in rounds until the duration is spent (each run gets about 1/50 of
it, at least 15 s). Inside the tool containers every `*.lab.test` name
resolves to nginx, so the tools address the apps by name, as any client
would. `setup` creates the DVWA and Mutillidae databases, and the driver logs
in to DVWA (its public default user, at the container directly so the login
is not recorded) and sends that session with the DVWA runs, so the tools
reach DVWA's vulnerable pages instead of its login page. Each run's own
output is kept in `tool-logs/` beside the recording, to see why a run sent
little.

The benign baseline sends ordinary values (names, phrases, words with
quotes, ampersands or `<`) to the same endpoints the attacks hit, as hard
negatives.

The sink is a small generated app ([`sink/app.py`](sink/app.py)) with one
route per class (`/sqli`, `/xss`, `/cmd`, `/path`, `/tpl`, `/xml`, `/dir`,
`/fetch`). It is not a real vulnerability: it reads the input far enough that
the request carries the attack, answers 200 and does nothing else. The
driver replays a pinned payload list against each route with `ffuf`, so every
class of the 8-class model is covered even where an interactive tool is thin
(XXE, SSTI, LDAP, NoSQL and SSRF fold into `other_attack`, spec 9.2).

## Ground truth and labelling

Each recorded request must carry a ground-truth label (tool, intended class,
target), and it must be recorded **outside the request** so it cannot leak
into a training feature. The driver does this with time windows: it runs the
tools strictly one at a time, and for each run writes one line to
`ground-truth.jsonl` with the run's start and end (RFC 3339 UTC), tool,
intended class, target, `split_target` and `kind`. An event belongs to the
run whose `[start, end]` covers its `time` (C7); the runs never overlap (a
one-second guard gap). Nothing about the label is ever sent to nginx or the
applications.

W10 reads this with the `AttackLabExport` adapter
([training/shrike_training/adapters.py](../../training/shrike_training/adapters.py)):
it matches each event to its window and labels it, into four manifest
sources, **held out by target application** so a test target is never trained
on (spec 10.4):

| Source | Targets | Split |
| --- | --- | --- |
| `attack-lab` | DVWA, Juice Shop, WebGoat, sink | train |
| `attack-lab-test` | Mutillidae II, sink-test | test |
| `attack-lab-benign` | the training targets (baseline) | train |
| `attack-lab-benign-test` | the held-out targets (baseline) | test |

The ground truth also keeps the tool, so a per-tool hold-out (the `lab-*`
manifest entries) can be built later; see
[training/data/README.md](../../training/data/README.md) and the open
question in [dev-docs/attack-lab/](../../dev-docs/attack-lab/README.md).
Training on the tool recordings is a product-owner decision (decision 0006
rule 4); the sources are marked a PROPOSAL. sqlmap is run only against the
held-out targets, never into training, because its authors read its licence
as covering its output.

## Containment

The lab's isolation is the whole point, so it is checked with a positive
control and the run fails if any probe gets out:

- The lab has no public interface. Its only route to the internet exists
  during `setup` (through the bastion's NAT) and is removed before any attack
  traffic is sent. `setup` then removes the metadata route, empties the
  resolver and loads an iptables DROP for everything the host tries to start
  except the private subnet, loopback and established replies, and for
  everything a container tries to send off its own bridge (in `DOCKER-USER`,
  which Docker evaluates before its own accept rules), and `run attack`
  turns the bastion's NAT and forwarding off: the way out is closed at both
  ends.
- [`containment-check`](containment-check) runs from inside the tool
  container and from the host: a **positive control** (the tool container
  reaches nginx on the lab network) must succeed first, so a failing probe
  cannot be mistaken for a broken probe; then every probe to the internet,
  the metadata service (169.254.169.254) and DNS must fail, from the
  container and from the host, and the host must have no default route and no
  resolver. `setup` runs it before marking the lab ready, and `record` runs
  it again before sending any traffic; either failing stops the run.
- The cloud firewall (infra/hetzner) denies all inbound on any public
  interface and is attached to the lab by label as a second layer.

## The fail-open check

`record` runs the same three-case fail-open check as the benign lab
([`failopen-check`](failopen-check)) halfway through, while the driver keeps
sending traffic: `stop` (graceful), `kill` (SIGKILL) and `hang` (SIGSTOP).
Each case passes only if every application keeps answering through nginx,
nginx's log shows the connector applying `fail_open` during the outage, and
recording resumes afterwards. The run fails (after the upload and the
destroy) if the check failed.

## The daemon settings of the lab

```yaml
instance: {name: shrike-attack, labels: {source: attack_lab}}
events:
  redaction: none            # lab and honeypot only (PO decision 2026-12-09, C7)
  clean_sample_ratio: 1.0    # every request is recorded
  capture_body_bytes: 65536
  max_bytes: 17179869184     # 16 GiB, so nothing is evicted during a run
```

`redaction: none` is allowed only because every byte in the lab is
synthetic. Never copy this file to a host that serves real users.

## Running parts by hand

On servers from `scripts/infra up attack --yes` (log in with
`scripts/infra ssh-config attack`), copy `labs/attack/` and the two `.deb`
files to the lab, then `sudo ./setup <deb dir> <bastion private ip>` and
`sudo ./record 1800 ~/rec`. `setup` is meant for a fresh server; run it once.
Destroy with `scripts/infra down attack --yes`.
