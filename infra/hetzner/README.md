# Ephemeral Hetzner Cloud machines

Owner: team 5. Proposal and approval: [#68](https://github.com/michalmedvecky/shrike-waf/issues/68)
(option A). Machines exist only for a run: `scripts/infra` creates them,
uses them, copies the results off and destroys them. Nothing is kept on a
server. **Nothing is applied without the product owner's go**; a standing
go for create-run-destroy runs, once given, is recorded in
[resources.md](../../dev-docs/resources.md).

OpenTofu with the `hetznercloud/hcloud` provider (versions pinned in
`versions.tf`, hashes in `.terraform.lock.hcl`). One root module; the
variable `run` picks what it creates.

## What each run creates

Every run has its own private network (`10.68.0.0/16`), its own SSH key
entry (`~/.ssh/shrike_agents_ed25519.pub` by default) and its own Hetzner
Cloud Firewalls. Every resource carries the labels `shrike-run=<run>` and
`shrike-created=<unix time>`. Images are Ubuntu 24.04 (variable `image`),
except the benign lab, which runs Debian 12 (`benign_image`) because the
internal capture packages are built for it; location `nbg1` (variable
`location`).

| Run | Servers | Public address | Used for |
| --- | --- | --- | --- |
| `gate` | `shrike-ref-a`, `shrike-ref-b`: CCX33 (8 dedicated vCPU, AVX2, 32 GB) | IPv4, SSH only | W9 gate run (spec 11.4): nginx and `shriked` on ref-a, load generator and stub upstream on ref-b; benchmark traffic over the private network |
| `benign` | `shrike-benign`: CCX33 (`benign_server_type`), Debian 12 | IPv4, SSH only; outbound internet | Benign traffic lab and capture build (X13 #53, X9 #27; [labs/benign](../../labs/benign/README.md)) |
| `verify` | `shrike-x86`: CCX23 (`verify_server_type`, 4 dedicated vCPU, 16 GB) | IPv4, SSH only; outbound internet | x86-64 golden check of a model export (contract C6; [training/README.md](../../training/README.md)) |
| `attack` | `shrike-lab`: CCX33 (dedicated 8 vCPU, 32 GB; shared types were often unavailable in nbg1), Debian 12; `shrike-bastion`: CX23 (cheapest) | lab: **none**; bastion: IPv4, SSH only | Attack lab (#22, [labs/attack](../../labs/attack/README.md)), reached through the bastion |

No IPv6 anywhere. Inbound SSH is allowed only from `ssh_allowed_cidrs`,
which has no default and refuses anything wider than a /8; every other
inbound packet on a public interface is dropped. Hetzner Cloud Firewalls do
not filter the private network, which the servers of a run use to talk to
each other.

cloud-init on every server: login user `ops` with the agents' key only and
passwordless sudo; root login and password login off. The login user is
not `shrike`, because the `shrike` package creates that system user for
the daemon (dev-docs/packaging.md). Gate hosts also get
the distribution nginx (1.24.0, what the bench module is built for) with
its service and the apt timers off, so that nothing else runs during a
measurement, and the packages to build the binaries on `shrike-ref-a`.
The verify host gets a C toolchain, libclang and `python3-venv`.

## Cost

From #68 (approximate list prices after the 2026 price changes; check the
Hetzner console before the first run). A server costs only while it exists,
billed by the hour.

| Run | Per hour | Typical month (#68) |
| --- | --- | --- |
| `gate` | ~$0.44 (2 × CCX33 at ~$0.22) | ~10 h: ~$5 |
| `benign` | ~$0.22 (CCX33; ~$0.13 with a shared 8 vCPU type) | ~40 h: ~$5–9 |
| `verify` | ~$0.11 (CCX23) | one 15-minute run per model: cents |
| `attack` | ~$0.22 (CCX33) plus the bastion (cheapest type, about a cent an hour) | a few 2 h runs: ~$2 |
| Object Storage | base price, covers about 1 TB | ~$6 |

About **$20 a month** at that usage. Each public IPv4 adds a small hourly
charge while it exists. Hetzner has no budget alerts: the cost is bounded
by destroying every run at its end and by the reaper below.

## Credentials

The product owner keeps two files **outside the repository**, for example
in `~/.config/shrike/hetzner/hetzner-shrike-dev/`, readable only by them (`chmod 600`). Agents
never see or handle the values; the scripts read them from the environment.

`hcloud.env`:

```sh
HCLOUD_TOKEN=...                          # read-write API token of project shrike-dev
SHRIKE_SSH_ALLOWED_CIDRS=203.0.113.7/32   # optional here: your public address
```

`s3.env` (Hetzner Object Storage; only `run benign` and `run attack`):

```sh
S3_ENDPOINT=https://nbg1.your-objectstorage.com
S3_REGION=nbg1
S3_BUCKET=...
AWS_ACCESS_KEY_ID=...
AWS_SECRET_ACCESS_KEY=...
```

`AWS_ENDPOINT_URL` and `AWS_DEFAULT_REGION` (the AWS CLI names) work in
place of `S3_ENDPOINT` and `S3_REGION`. Servers default to `nbg1`, the
location of the bucket.

Point the scripts at the folder with `SHRIKE_INFRA_ENV_DIR`. They source
both files without printing them, never trace (`set -x`), refuse a folder
inside the repository, and pass credentials to tools only through the
environment (`HCLOUD_TOKEN` to OpenTofu and `hcloud`, the S3 variables to
`rclone`).

## How to run

Needs [OpenTofu](https://opentofu.org/docs/intro/install/) (`tofu`), `ssh`
and `python3`; `rclone` for `run benign|attack`; the
[`hcloud` CLI](https://github.com/hetznercloud/cli) for `reap`. Every
command that creates or deletes prints exactly what it will do (the
OpenTofu plan, or the resource list) and stops unless `--yes` is given.

```sh
export SHRIKE_INFRA_ENV_DIR=~/.config/shrike/hetzner/hetzner-shrike-dev
export SHRIKE_SSH_ALLOWED_CIDRS=203.0.113.7/32   # unless set in hcloud.env

scripts/infra plan gate          # what `up gate` would create; changes nothing
scripts/infra up gate --yes      # create
scripts/infra ssh-config gate    # entries for ~/.ssh/config
scripts/infra down gate --yes    # destroy

scripts/infra run gate --yes     # up, scripts/bench ref, results, down
scripts/infra run verify WORK --yes   # up, x86-64 golden check of a model export, down
scripts/infra run benign --yes --duration 60m   # up, lab, record, export, upload, down
scripts/infra run attack --yes
```

- **`run gate`** writes a temporary ssh config for the new hosts (own
  `known_hosts`, the user's `~/.ssh/config` for every other host), then
  calls `scripts/bench ref` with the private addresses of the pair.
  `shrike-ref-a` builds the binaries itself (the toolchain and build
  packages are installed at boot and by the script), then waits until its
  load has settled before the first measurement. Results go to
  `dev-docs/bench-results/hetzner-ccx33-nbg1/<date>/` (or
  `SHRIKE_GATE_OUT`), with `infra.txt` naming the server types and
  location. About 40 minutes.
- **`run verify WORK`** creates one x86-64 server (CCX23), copies the
  committed code and only `WORK/export/`, `WORK/split/stage.json` and
  `WORK/train/stage.json`, installs Rust, uv and Python 3.14 with
  `training/requirements.lock`, runs `make verify-vectors` and writes
  `WORK/verify/x86_64.json`. It refuses an export of the private line or
  from another commit than the checkout's
  ([training/README.md](../../training/README.md)). About 15 minutes.
- **`run benign`** installs the committed benign lab ([labs/benign](../../labs/benign/README.md))
  with the internal capture packages from `SHRIKE_DEB_DIR` (default
  `target/deb`), runs the personas for `--duration` (default `30m`, at
  least `10m`) with a fail-open check halfway, exports the events, copies
  everything to `target/infra/benign-<time>/` with a `summary.md`, and
  uploads it with `rclone` to `s3://$S3_BUCKET/recordings/benign/<time>/`.
  It fails (after the upload and the destroy) if the fail-open check
  failed. About 15 minutes plus the duration.
- **`run attack`** sets up the isolated attack lab
  ([labs/attack](../../labs/attack/README.md)) with the capture packages from
  `SHRIKE_DEB_DIR`, pulls the deliberately vulnerable images through the
  bastion, closes the lab's route to the internet and proves it is sealed,
  runs the pinned tools for `--duration` (default `30m`, at least `10m`) with
  a fail-open check halfway, exports the events, copies everything to
  `target/infra/attack-<time>/` with a `summary.md` and the ground-truth
  labels, and uploads it to `s3://$S3_BUCKET/recordings/attack/<time>/`. It
  fails (after the upload and the destroy) if the fail-open check failed.
  About 15 minutes plus the duration. Both servers get a dead-man timer that
  turns the bastion's NAT off and powers them off after the duration plus
  two hours, should the laptop sleep or die mid-run; powered-off servers
  still cost money, so **run `scripts/infra reap` after any interrupted
  run**.
- Credentials stay on the laptop; the lab servers never hold them.
- Every `run` destroys what it created through an exit trap, also when a
  step fails or on Ctrl-C. If the destroy itself fails it says so loudly;
  run `scripts/infra down <run> --yes`, then `scripts/infra reap`.

**State** is local, one OpenTofu workspace per run:
`infra/hetzner/state/<run>/terraform.tfstate` (gitignored). There is no
remote backend yet, so runs are started from one machine (the product
owner's laptop). Only one run can exist at a time: Hetzner rejects a second
project SSH key with the same fingerprint, and the script refuses `up`
while another run still has resources.

## Attack lab isolation

The lab is deliberately vulnerable, so its isolation is proven, not assumed
(labs/attack/README.md "Containment"). Images are pulled before the lab is
sealed, as the honeypot pulls its images before its egress filter closes.

- `shrike-lab` has **no public IPv4 or IPv6**, only the run's private
  network, and at boot no default route, so no egress. The run's private
  network has a route `0.0.0.0/0` to the bastion, which runs NAT
  (`iptables MASQUERADE`) for the private subnet. During `setup` the lab
  adds a temporary default route via the network gateway (Hetzner delivers
  all private traffic through it); this is the only time the lab can reach
  the internet, to pull the application images and build the pinned tool
  image. The containers are sealed (`DOCKER-USER`, host `INPUT`) before the
  first one starts. `setup` then removes the route, empties the resolver,
  and loads an iptables DROP for everything the host tries to start except
  loopback, established replies, NTP to the bastion and the lab bridges.
  `run attack` then sets the bastion's FORWARD policy to DROP, flushes its
  NAT rules and sets `ip_forward` to 0 (it was only ever set at runtime, no
  `sysctl.d` file, so a reboot does not bring it back), and asserts each in
  `isolation.txt`: the way out is closed at both ends.
- Time from the bastion only: the bastion runs chrony for the private
  network; the lab's `systemd-timesyncd` points at it (private, so it keeps
  working after the route is removed).
- A Hetzner Cloud Firewall that denies all inbound and outbound traffic is
  applied to the lab by label, as a second layer should a public address
  ever be attached (it has none). Cloud firewalls do not filter the private
  network, so the bastion NAT and the lab's own iptables are what seal it.
- The bastion is used only as an SSH jump host (`ProxyJump`, key-only) and
  as the lab's NAT and time source during setup. It runs none of the lab.
  The run's SSH configuration sets `ForwardAgent no`, `ClearAllForwardings
  yes` and `PermitLocalCommand no` for every run host, before any included
  user configuration.
- `labs/attack/setup` proves the lab is sealed with a positive-control
  containment check before the lab is marked ready, and `run attack` checks
  from the laptop after setup that the lab resolves no name, cannot reach
  `https://1.1.1.1` and has no public address (`isolation.txt`); `record`
  runs the containment check once more before any traffic. Any failure stops
  and destroys the run.

To check on first apply: that the bastion's NAT lets the lab pull images,
that `setup` closes the route and the containment check passes, and that
cloud-init finishes on the lab (it reaches the metadata service over the
private network at boot, before the route is added).

## Honeypot (long-lived)

The honeypot (X14) is the one server that is not ephemeral. It is a root
module of its own in [`honeypot/`](honeypot/main.tf) with its own state
(kept next to the credentials in `$SHRIKE_INFRA_ENV_DIR/honeypot/`, not in
a checkout), SSH key, firewall and no private
network, driven by `scripts/infra honeypot plan|up|dns|status|pull|rebuild|down`.
It has no `shrike-run` label, so `down RUN` and `reap` cannot delete it,
and `honeypot down` cannot delete a run. Runbook, cost and threat model:
[dev-docs/honeypot.md](../../dev-docs/honeypot.md).

## Reaper

`scripts/infra reap` lists every server, firewall, network and SSH key
labelled `shrike-run` that Hetzner created more than 12 hours ago (by the
API's creation time). It is a dry run by default; `--yes` deletes exactly
the listed resources, servers first. Run it from cron on the laptop, for
example hourly:

```
0 * * * * SHRIKE_INFRA_ENV_DIR=$HOME/.config/shrike/hetzner/hetzner-shrike-dev /path/to/shrike-waf/scripts/infra reap --yes >>$HOME/.cache/shrike-reap.log 2>&1
```

A scheduled GitHub Action would need the token as a repository secret; not
done yet. #68 also proposes asking Hetzner support for a server limit of 5
on the project.

## CI

`scripts/check infra` (CI job `infra (OpenTofu)`) runs `tofu init
-backend=false`, `tofu fmt -check` and `tofu validate` for this module and
the honeypot's, plus a syntax check (and `shellcheck`, where installed) of
`scripts/infra` and the benign lab's and honeypot's scripts. It needs no credentials and never talks to Hetzner. It
is not part of `scripts/check all`, which does not need OpenTofu.
