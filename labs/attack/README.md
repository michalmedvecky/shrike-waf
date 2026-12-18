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
# The capture packages, built and tested by CI (packages workflow, main):
gh run download -R michalmedvecky/shrike-waf -n debs-bookworm-amd64 -D target/deb-ci \
  "$(gh run list -R michalmedvecky/shrike-waf -w packages.yml -b main -s success -L 1 --json databaseId -q '.[0].databaseId')"
export SHRIKE_DEB_DIR=target/deb-ci/capture
# That is main's newest passing build (artifacts are kept 7 days); its
# capture/ version names the commit. If main's run is older or failing,
# start one: gh workflow run packages.yml -R michalmedvecky/shrike-waf
export SHRIKE_INFRA_ENV_DIR=~/.config/shrike/hetzner/hetzner-shrike-dev
export SHRIKE_SSH_ALLOWED_CIDRS=203.0.113.7/32   # your public address
scripts/infra run attack                         # shows what it would do
scripts/infra run attack --yes --duration 2h
```

It takes about 15 minutes of setup (image pulls and the tool-image build)
plus the duration (at least `10m`) plus a couple of minutes. The servers get
the committed `labs/attack/` (`git archive HEAD`), never local edits, and the
run records that commit in `lab-commit.txt`. Both servers carry a dead-man
timer: if the laptop sleeps or dies mid-run, they turn the bastion's NAT off
and power off by themselves after the duration plus two hours. A powered-off
server still costs money until it is deleted, so **run `scripts/infra reap`
after any interrupted run**. The
result lands in `target/infra/attack-<time>/` and in
`s3://<bucket>/recordings/attack/<time>/`:

| File | Contents |
| --- | --- |
| `export/` | `shriked events export`: `events.jsonl.gz` and `manifest.json` (C7) |
| `ground-truth.jsonl` | One line per driver run (window): tool, intended class, target, host, split, kind, start, end (RFC 3339). The labels, recorded outside the request. |
| `excluded-windows.jsonl` | The span of the fail-open check, whose probes the adapter drops |
| `lab-commit.txt` | The commit of the lab that made the run (the adapter needs it) |
| `driver-stats.json` | Each run's window, exit code and leftover processes, and the images the tools ran from |
| `tool-logs/` | The tail of each run's own output (diagnosis only) |
| `summary.md` | Counts per class, tool and target (`summarize`), no data, safe to commit |
| `failopen.txt` | Result of the fail-open check |
| `containment.txt` | The containment check run just before recording |
| `isolation.txt` | The laptop-side isolation check after setup, and the bastion's forwarding state (off) |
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
it, at least 15 s). GNU `timeout -s KILL` bounds each run and kills the
tool's whole process group, and every process left in the container is
killed before the run's end is written, so no tool sends into the next
window.

| Tool | Training targets | Held-out target |
| --- | --- | --- |
| ffuf (payload lists), XXE posts | sink | sink-test |
| ghauri, commix, XSStrike, nuclei DAST, nikto | DVWA, Juice Shop, WebGoat (commix also on the training sink, `COMMIX_TRAIN`) | Mutillidae II |
| sqlmap, dalfox, ZAP, nuclei tag runs (`nuclei-tags`) | never | Mutillidae II |

The held-out tools follow decision 0006 (sqlmap is evaluation only and the
held-out sqli tool; dalfox is the held-out xss tool; ZAP's active scan is
one window labelled `other_attack`, a held-out attack-versus-benign tool,
until it runs per class, #108) and nuclei's tag runs over
`http/` use templates nobody has reviewed. nuclei never runs the two DAST
templates derived from held-out tools (`-et` for
`sqli/time-based-sqli.yaml` and `ssti/reflection-ssti.yaml`).

Pinning: images by digest, Go binaries by sha256, Python packages by
version and sha256 ([`tools/requirements.txt`](tools/requirements.txt),
`pip --require-hashes`), the Python and Perl tools, templates and payload
lists by commit, verified at build time. The Alpine packages of the tool
image and the Debian packages of the lab host come from the distributions'
signed repositories and are not pinned. Inside the tool containers every `*.lab.test` name
resolves to nginx, so the tools address the apps by name, as any client
would. `setup` creates the DVWA and Mutillidae databases, and the driver logs
in to DVWA (its public default user, at the container directly so the login
is not recorded) and sends that session with the DVWA runs, so the tools
reach DVWA's vulnerable pages instead of its login page. Each run's own
output is kept in `tool-logs/` beside the recording, to see why a run sent
little.

The benign baseline sends ordinary values (names, phrases, words with
quotes, ampersands or `<`) to the same endpoints the attacks hit, as hard
negatives. It uses one browser User-Agent while the tools send their own
(ffuf, nikto, sqlmap...), a proxy for the label, so the adapter replaces
every User-Agent value with one of the benign lab's browser strings
(`labs/benign/personas/labdata.py`), chosen by a hash of the request's
method, target and body, so identical requests stay identical for dedup;
the driver does not try to disguise the tools.

The sink is a small generated app ([`sink/app.py`](sink/app.py)) with one
route per class (`/sqli`, `/xss`, `/cmd`, `/path`, `/tpl`, `/xml`, `/dir`,
`/fetch`). It is not a real vulnerability: it reads the input far enough that
the request carries the attack, answers 200 and does nothing else. The
driver replays a pinned payload list against each route with `ffuf`, so every
class of the 8-class model is covered even where an interactive tool is thin
(XXE, SSTI, LDAP, NoSQL and SSRF fold into `other_attack`, spec 9.2).

## Ground truth and labelling

Each recorded request must carry a ground-truth label (tool, intended class,
target), and it is recorded **outside the request**, so no label marker is
in what the model sees. The driver does this with time windows: it runs the
tools strictly one at a time, and for each run writes one line to
`ground-truth.jsonl` with the run's start and end (RFC 3339 UTC), tool,
intended class, target, host, `split_target` and `kind`. An event belongs to
the run whose `[start, end]` covers its `time` (C7) **and whose host is the
event's Host**; the runs never overlap (a one-second guard gap). Requests to
another host inside a window (a scanner probing virtual hosts, which nginx
answers with 444) are dropped, and so are the fail-open check's probes,
whose span `record` writes to `excluded-windows.jsonl`. No label marker is
ever sent to nginx or the applications.

### Known limitation: header fingerprints

The tools still differ from each other and from the benign baseline in
their headers, apart from User-Agent (which the adapter replaces): the set
and order of header names, `Accept`, `Accept-Encoding`, `Connection` and
tool-specific headers. The curl baseline sends only Host, User-Agent and
`Accept: */*`. Header values are model inputs, so a model can learn a
tool's header shape instead of its attack. How much it does is to be
measured and removed in #111 (team 2); making the tools send one
browser-like header set would be a driver change (#108).

W10 reads this with the `AttackLabExport` adapter
([training/shrike_training/adapters.py](../../training/shrike_training/adapters.py)):
it matches each event to its window and labels it, into four manifest
sources, **held out by target application** so a test target is never trained
on (spec 10.4). It reads only the runs the sources list under `runs`, each
with its `lab-commit.txt`, and fails a run with more than 1 % of its events
in no window (a broken sidecar or clock). The two test sources keep their own
`runs` list, so a new run adds training data only and the test set stays
fixed until a decision adopts a new one:

| Source | Targets | Split |
| --- | --- | --- |
| `attack-lab` | DVWA, Juice Shop, WebGoat, sink | train |
| `attack-lab-test` | Mutillidae II, sink-test | test |
| `attack-lab-benign` | the training targets (baseline) | train |
| `attack-lab-benign-test` | the held-out targets (baseline) | test |

Held-out tools never reach `attack-lab`, whatever target they ran
against: the adapter drops them (`HELD_OUT_TOOLS`), so the rule does not
depend on the driver. The product owner allowed training on the recordings
of commix, XSStrike, SSTImap and ghauri on 2026-12-11 (decision 0006 rule 4;
sqlmap evaluation only), and of nikto on 2026-12-12; nikto's own data files
are not copied.
See [training/data/README.md](../../training/data/README.md).

The two sink instances share every path, and Host is not a feature, so
W10's deduplication drops most of sink-test's requests against sink's: the
held-out sink measures little beyond the baseline and the XXE posts.

## Containment

The lab's isolation is the whole point, so it is checked with a positive
control and the run fails if any probe gets out:

- The lab has no public interface. Its only route to the internet exists
  during `setup` (through the bastion's NAT) and is removed before any attack
  traffic is sent.
- The containers are sealed **before the first one starts**: in
  `DOCKER-USER` (which Docker evaluates before its own accept rules) nothing
  a container sends may leave its own bridge (`-i br+` and `docker0` drop,
  so a future network is covered too), and of the host a container may reach
  only nginx (tcp/80 on the bridge gateway), not its sshd. Image pulls are
  made by dockerd on the host, so they still work until the route closes.
- When `setup` closes the route it removes the default and metadata routes,
  empties the resolver and drops everything the host itself tries to start
  except loopback, established replies (the operator's SSH arrives through
  the bastion), NTP to the bastion and the lab bridges.
- `run attack` then turns the bastion's forwarding off (FORWARD policy DROP,
  NAT rules flushed, `ip_forward` 0; forwarding was only ever set at
  runtime, so a reboot does not bring it back) and asserts each in
  `isolation.txt`: the way out is closed at both ends. The residual path is
  the lab host's NTP queries to the bastion, which holds no secrets and
  forwards nothing.
- [`containment-check`](containment-check) runs from inside both tool
  containers (Alpine, and ZAP's Debian base; both run with `cap_drop: ALL`)
  and from the host. **Positive controls** (TCP to nginx, an ICMP echo to
  another container on the bridge, a UDP DNS query to Docker's embedded
  resolver, a name lookup of another container) must succeed first, so a
  failing probe cannot be mistaken for a broken probe. IPv6 has no positive
  control: it is disabled in the containers and the lab has no IPv6
  address, so those probes only confirm that; then every probe must fail: TCP to the internet, the
  metadata service (169.254.169.254), the bastion's private address and the
  host's sshd and admin API; ICMP to the internet and the bastion; a raw
  UDP DNS query to Hetzner's resolver; IPv6; name resolution. The host must
  have no default route and no resolver. `setup` runs it before marking the
  lab ready, and `record` runs it again before sending any traffic; either
  failing stops the run.
- The run's SSH configuration sets `ForwardAgent no`, `ClearAllForwardings
  yes` and `PermitLocalCommand no` before any included user configuration,
  so the laptop's agent never reaches the lab or the bastion.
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
