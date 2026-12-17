# Honeypot runbook

Owner: team 5. Work package X14 ([#54](https://github.com/michalmedvecky/shrike-waf/issues/54)),
sourcing decision [#51](https://github.com/michalmedvecky/shrike-waf/issues/51).
What runs on the server and why: [labs/honeypot](../labs/honeypot/README.md).
The OpenTofu module: [infra/hetzner/honeypot](../infra/hetzner/honeypot/main.tf).

One long-lived Hetzner Cloud server (CX23: 2 shared vCPU, 4 GB, 40 GB,
Debian 12, nbg1) with decoy web applications on a spare domain, recorded
by `shriked` in detect mode with redaction off. Unlike the ephemeral runs
it stays up until someone runs `down`. It is a separate OpenTofu root
module with its own state (in `$SHRIKE_INFRA_ENV_DIR/honeypot/`, see
[State](#state)), its own SSH
key, its own firewall and no private network; it carries no `shrike-run`
label, so `scripts/infra down RUN` and `scripts/infra reap` never touch
it, and `scripts/infra honeypot down` never touches a run.

**It exposes a server to the internet: create it only with the product
owner's go.** The first go (2026-12-10) covers one week on a CX23.

## Cost

Approximate list prices; check the Hetzner console before the first start.

| Item | Per month |
| --- | --- |
| CX23 server | about €4–5 |
| Primary IPv4 (kept across rebuilds; billed while it exists) | about €0.50–0.70 |
| Primary IPv6 | free |
| Traffic | 20 TB included; a honeypot uses a few GB |
| Exports in the bucket | a few MB a day, inside the bucket's base price |

About **€5–6 a month**, billed by the hour while the resources exist.

## Threat model

| Asset | Threat | Mitigation | Residual |
| --- | --- | --- | --- |
| The rest of the infrastructure (dev VMs, runs, the laptop) | A compromised honeypot is used as a stepping stone | No private network; SSH in only from the jump host, key only, a key used for nothing else; the honeypot holds no credential for anything (no Hetzner token, no bucket key, no Git login); exports are pulled by the laptop, which the honeypot cannot reach | An attacker with root on the server sees the jump host's address and the public key |
| Third parties on the internet | A compromised decoy attacks others, sends spam, hosts malware | Containers cannot start any connection off their bridge (host packet filter, proved from inside a container before anything is online); the cloud firewall allows outbound only DNS and NTP to Hetzner, HTTP, HTTPS, ICMP (no SMTP); on the host only `_apt` and the two certbot units may use HTTP and HTTPS, every other account (root, `www-data`, `shrike`) has no outbound; WordPress cannot install plugins and has comments closed, Gitea registration is closed | Root on the host can change the filter, and can use DNS to Hetzner's resolvers as a tunnel. Getting root takes a container escape or an nginx-level exploit on patched Debian 12 |
| The domain's reputation | Spam or phishing published under the domain | No user-writable public content (above) | A takeover of a decoy could change its pages until `rebuild` |
| Recorded requests (third parties' data: addresses, anything they send) | Read by an attacker on the server; kept too long | Export folder root only; containers have no access to the host; exports truncate addresses; the server keeps 14 days of events and deletes exports 3 days after the pull; the bucket keeps 30 days; handled like live traffic (manifest sources `honeypot`, `honeypot-eval`, spec 10.5) | Root on the server reads up to 14 days of events |
| The Hetzner project | Token or API misuse | The token stays on the laptop (`hcloud.env`); the server cannot read it; user data holds only the public key | — |
| The laptop | A compromised server attacks the laptop over SSH or through the files it sends | The laptop's SSH configuration forwards nothing (no agent, no X11, no ports, no local commands); `pull` copies exactly four known files, each with a size cap, and checks the manifest parses before uploading | The first SSH connection after `up` or `rebuild` trusts the host key it is shown (`accept-new`); an interception between the jump host and Hetzner at that moment would go unnoticed |
| Cost | Forgotten server | Fixed size, no autoscaling; `status` shows it is up; first go is one week | It runs until `down` |

## Before the first start (once)

1. **A key of its own** for the honeypot (the agents' key cannot be used:
   Hetzner refuses a second project key with the same fingerprint while a
   run exists):

   ```sh
   ssh-keygen -t ed25519 -f ~/.ssh/shrike_honeypot_ed25519 -C shrike-honeypot
   ```

2. **`honeypot.env`** next to `hcloud.env` and `s3.env` in
   `SHRIKE_INFRA_ENV_DIR` (outside the repository, `chmod 600`). The domain
   lives here, not in the repository, so that the public repository does
   not point at the honeypot:

   ```sh
   SHRIKE_HONEYPOT_DOMAIN=example.org            # the spare domain
   SHRIKE_HONEYPOT_SSH_CIDRS=203.0.113.7/32      # public address of the jump host; /32 (or /128) only
   SHRIKE_HONEYPOT_JUMP=coppenhagen              # default; "none" to connect from the laptop directly
   SHRIKE_HONEYPOT_DNS_ZONE=my-zone              # Cloud DNS managed zone name (gcloud dns managed-zones list)
   # SHRIKE_HONEYPOT_ACME_EMAIL is left unset: no contact (product owner, 2026-12-10)
   ```

   The jump host's public address is the address the honeypot sees SSH
   come from: on the jump host, `curl -s https://ifconfig.co` (or the
   router's WAN address). SSH reaches the honeypot only from there.

3. **The internal capture packages** in `target/deb/` (or
   `SHRIKE_DEB_DIR`), built on Debian 12 as for the benign lab:
   `scripts/package-deb --capture --out <dir>` on dev-d12, then copy both `.deb`
   files over.

4. Tools on the laptop: `tofu`, `ssh`, `python3`, `rclone` (for `pull`).

## Start

```sh
export SHRIKE_INFRA_ENV_DIR=~/.config/shrike/hetzner/hetzner-shrike-dev

scripts/infra honeypot plan       # what would be created; changes nothing
scripts/infra honeypot up         # the plan again, what setup will do; creates nothing
scripts/infra honeypot up --yes   # create, set up (about 10 minutes), print the DNS records
```

`up --yes` creates the SSH key entry, two primary addresses (IPv4, IPv6),
the firewall and the server, waits for cloud-init, copies the committed
`labs/honeypot/` and the packages, and runs `setup`. Nothing is served to
the internet until every check has passed: no container can reach the
metadata service, the internet, the host or the other bridge (proved with a
positive control and the filter's drop counters), every name is recorded,
the redaction error line and gauge are there, and nginx keeps serving the
blog with `shriked` stopped and hung. nginx listens only on 127.0.0.1 for
those checks.

**If `setup` fails**, it stops nginx and the decoys before it exits, so the
server serves nothing, and `up` says so. The server still exists and is
billed: look at it (`ssh -F $SHRIKE_INFRA_ENV_DIR/honeypot/ssh_config
shrike-honeypot`), then `rebuild --yes` once the cause is fixed, or
`down --yes`.

It ends with the **DNS records** to add, as commands for Google Cloud DNS
(print them again any time with `scripts/infra honeypot dns`):

```text
gcloud dns record-sets create example.org. --zone=ZONE --type=A --ttl=300 --rrdatas=203.0.113.10
gcloud dns record-sets create example.org. --zone=ZONE --type=AAAA --ttl=300 --rrdatas=2001:db8:1:2::1
gcloud dns record-sets create www.example.org. --zone=ZONE --type=A --ttl=300 --rrdatas=203.0.113.10
...                                                   (www, blog, git, admin: A and AAAA each)
gcloud dns record-sets create example.org. --zone=ZONE --type=CAA --ttl=300 --rrdatas='0 issue "letsencrypt.org"'
```

`ZONE` is the managed zone's name (`SHRIKE_HONEYPOT_DNS_ZONE` fills it
in). Add the records by hand; a record that already exists is changed with
the same line and `update` instead of `create`. The CAA record lets only
Let's Encrypt issue certificates for the domain. Within 15 minutes of a
name resolving to the server, the server gets its certificate and serves
it over HTTPS (`honeypot-tls.timer`); until then it is served over HTTP.
`scripts/infra honeypot status` lists each name's certificate.

`up --yes` on an existing honeypot changes only what the OpenTofu files
changed (for example the firewall after a new jump host address) and does
not set the server up again.

## Every day: pull the export

```sh
scripts/infra honeypot pull
```

It runs the export on the server (a no-op if the 00:15 UTC timer already
did), copies every day not uploaded yet, uploads each to
`s3://<bucket>/recordings/honeypot/<day>/` with the laptop's `s3.env`, and
marks it pulled. It copies exactly `export/events.jsonl.gz` (at most
2 GiB), `export/manifest.json`, `metrics.txt` and `images.txt` (at most
1 MiB each), and stops without uploading if a file is too large or the
manifest does not parse. The server deletes pulled exports after 3 days and
unpulled ones after 30, so pull daily, or at least weekly. From cron on the laptop:

```
30 7 * * * SHRIKE_INFRA_ENV_DIR=$HOME/.config/shrike/hetzner/hetzner-shrike-dev /path/to/shrike-waf/scripts/infra honeypot pull >>$HOME/.cache/shrike-honeypot-pull.log 2>&1
```

## Where the exports go, and for how long

Product owner decision of 2026-12-10 (manifest sources `honeypot` and
`honeypot-eval`, `training/data/manifest.yaml`):

1. `pull` uploads each day to `s3://<bucket>/recordings/honeypot/<day>/`.
2. **30 days in the bucket.** At its end, `pull` deletes every day folder
   whose date is more than 30 days ago (`scripts/infra honeypot prune`
   does only that: it lists without `--yes`, deletes with it). This uses
   the laptop's `s3.env`; there is no bucket lifecycle rule and no other
   credential. Deleting is permanent.
3. **Then the DGX Spark.** Within those 30 days the operator copies each
   day to the Spark's encrypted volume (spec 10.5.1: the operator moves
   exports), for example `rclone copy shrikes3:<bucket>/recordings/honeypot/<day> <spark volume>/honeypot/<day>`
   run on the Spark. There it is kept like live traffic (`max_age_days`
   of the manifest) and deleted with everything derived from it.
4. Use: the private model may train on it (`honeypot`, the requests older
   than the 14 days before a build's cut-off); both models are evaluated on
   `honeypot-eval` (the 14 days before the cut-off); the public model never
   trains on it.

## What to watch

`scripts/infra honeypot status` prints counts and states, no request
content. Look at it daily during the first week.

| Line | Expect | If not |
| --- | --- | --- |
| `from here: http://<ip>/ answers` | `200` | The server or nginx is down: `status` over SSH, `journalctl -u nginx`. After a reboot, nginx starts only once `honeypot-boot-check` has proved the containment again; if that failed, nginx and the decoys stay stopped on purpose: `journalctl -u honeypot-boot-check`, then `rebuild --yes` (or `down --yes`) |
| services | all `active` | `sudo systemctl status <unit>` on the server |
| containers | all `Up` | `sudo docker logs <name>`; a container restarting in a loop points at its memory limit or a broken volume |
| `filter loaded` | `yes` | The packet filter is gone (for example `nft flush ruleset` by hand): `down --yes` or `rebuild --yes`; do not just reload it |
| `container DNS lookups blocked` | any number | Expected: Docker forwards the decoys' lookups from inside the container, and the filter drops them |
| `container connections dropped`, `host connections dropped` | **0** (`setup` resets them at its end; `containment-check` adds its own probes) | Something on the server tried to reach out. Read `sudo journalctl -k | grep honeypot-` for source, destination, port and (host) uid. A decoy calling home is a compromise: `rebuild --yes` (or `down --yes`), then tell the team in #54 |
| `redaction disabled` | `1` | Recording runs with redaction: the configuration was changed; rebuild |
| `requests fail_open` | 0 or rising only while `shriked` restarts | `journalctl -u shriked` |
| `events dropped` | 0 | Disk full or store errors: `df -h`, `journalctl -u shriked` |
| `disk /` | under 70 % | The store keeps at most 8 GiB; look at `/var/lib/docker` and `/var/log` |
| `reboot required` | `no`, or `yes` for up to a day | Unattended upgrades reboot the server at 03:30 UTC when an update needs it. Still `yes` after that: `rebuild --yes` or `sudo reboot` |
| certificates | a date for every name once DNS exists | A record missing or pointing elsewhere (`dig +short A <name>`); `journalctl -u honeypot-tls` |
| exports | each day `pulled` | Run `pull` |

**First-week checklist** (also post the results in #54):

1. Day 1, after `up --yes`: `status` is all green, every name has a certificate once DNS exists, `pull` uploads the first day.
2. After the first automatic reboot (`reboot required` back to `no`, uptime reset): `from here` answers `200`, `sudo journalctl -b -u honeypot-boot-check` says "containment verified", and `cloud-init status --long` on the server is `done`. Root has no HTTP in the steady state, so a cloud-init fetch after boot would be dropped: harmless, but it shows up in `host connections dropped` with root's uid in `sudo journalctl -k | grep honeypot-host-drop`. Note it in #54 if so.
3. Day 7: the product owner decides whether it keeps running.

## Stop

```sh
scripts/infra honeypot pull         # last export first
scripts/infra honeypot down         # what would be deleted
scripts/infra honeypot down --yes   # delete server, addresses, firewall, key entry
```

Then delete the DNS records it prints: once the addresses are released,
Hetzner can give them to someone else, and the names would point there.

## Wipe and rebuild

A honeypot is rebuilt from scratch rather than repaired:

```sh
scripts/infra honeypot pull
scripts/infra honeypot rebuild --yes
```

`rebuild` replaces the server by a new one with a fresh disk and runs
`setup` again; the addresses, firewall and DNS records stay, the
certificates are issued again within 15 minutes, and the decoys get new
random passwords. Do it after any sign of compromise, and otherwise every
few weeks.

To remove the honeypot's data as well: `down --yes` deletes everything on
the server. Exports already uploaded stay in the bucket under
`recordings/honeypot/` for up to 30 days (the next `pull` or `prune --yes`
deletes older days) and on the Spark under its own retention. Deleting them
earlier is permanent and needs the product owner's word, for example
`rclone purge shrikes3:<bucket>/recordings/honeypot/<day>` with the remote
from `scripts/infra`'s `rclone_env`.

## State

The OpenTofu state, the plans, `ssh_config` and the honeypot's own
`known_hosts` live in `$SHRIKE_INFRA_ENV_DIR/honeypot/` (`chmod 700`), next
to `hcloud.env` and `s3.env`, not in a checkout: the server is long-lived
and billed, and a second clone or a `git clean` must not lose track of it.
Back that folder up with the credentials.

**Migrating** from a version that kept the state in the checkout:
`scripts/infra honeypot ...` refuses to run while
`infra/hetzner/honeypot/state/terraform.tfstate` exists and prints the
command:

```sh
mkdir -p "$SHRIKE_INFRA_ENV_DIR/honeypot"
mv infra/hetzner/honeypot/state/* "$SHRIKE_INFRA_ENV_DIR/honeypot/"
rmdir infra/hetzner/honeypot/state
```

**Lost state.** The resources still exist and cost money. List them with
`hcloud server list -l shrike-honeypot=true` (and `hcloud primary-ip list`,
`hcloud firewall list`, `hcloud ssh-key list` with the same label), then
either delete them in the console, or import them into a fresh state from
the repository root:

```sh
d="$SHRIKE_INFRA_ENV_DIR/honeypot"
tofu -chdir=infra/hetzner/honeypot init -reconfigure -backend-config="path=$d/terraform.tfstate"
# with TF_VAR_ssh_allowed_cidrs and TF_VAR_ssh_public_key_path set as in scripts/infra:
tofu -chdir=infra/hetzner/honeypot import hcloud_ssh_key.honeypot <key id>
tofu -chdir=infra/hetzner/honeypot import hcloud_primary_ip.v4 <id>
tofu -chdir=infra/hetzner/honeypot import hcloud_primary_ip.v6 <id>
tofu -chdir=infra/hetzner/honeypot import hcloud_firewall.honeypot <id>
tofu -chdir=infra/hetzner/honeypot import hcloud_server.honeypot <id>
```

`time_static.created` cannot be imported with its old value; the next plan
creates it anew and updates the `shrike-created` label in place.

## Abuse complaints

Hetzner forwards abuse reports about the server's addresses to the
project owner's e-mail and expects a statement, usually within 24 hours;
if nobody answers it may block the address or the server. Reports about a
honeypot are usually one of two kinds:

1. **Someone reports traffic *from* the honeypot** (port scans, attacks,
   spam). The honeypot should send nothing but answers. Check `status`
   (drop counters) and `sudo journalctl -k | grep honeypot-` on the server.
   If outbound traffic is confirmed or cannot be ruled out: `down --yes`
   at once (pull first only if it is quick), keep the report, and answer
   Hetzner that the server was a research honeypot, that it was shut
   down, and what was found. Rebuild only after the cause is understood.
2. **Someone reports content on the domain** (phishing, malware links).
   The decoys publish nothing users write, so this means a decoy was taken
   over: `rebuild --yes`, answer Hetzner (and the registrar, if it came
   through them) that the content was removed by rebuilding the server.

A report that only says the honeypot answered a scanner needs a short
statement and nothing else. Post every complaint and the answer in #54.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `up` or `status` waits for SSH and gives up | The jump host's public address changed or is wrong: set `SHRIKE_HONEYPOT_SSH_CIDRS` and run `up --yes` (changes only the firewall). `ssh coppenhagen` must work from the laptop |
| Host key warning after `rebuild` | `rebuild` deletes the honeypot's own `known_hosts` (`$SHRIKE_INFRA_ENV_DIR/honeypot/known_hosts`); delete it by hand after rebuilding outside the script |
| A name stays on HTTP | Its A record (or AAAA record) does not point at the server yet; `scripts/infra honeypot dns` shows the right values. `journalctl -u honeypot-tls` on the server |
| `setup` fails with `containment: FAIL` | The line says which check: the positive control (the probe itself is broken), a blocked probe that did not raise the counter (something else stopped it, so the filter is unproven), or a container that reached out (the filter did not load: `systemctl status honeypot-egress`, `iptables -t mangle -S HONEYPOT-CONTAINERS`). nginx and the decoys are already stopped; `down --yes` or fix and `rebuild --yes` |
| Lost local state | See [State](#state) |
| Time drifts, or Let's Encrypt and apt fail although DNS is right | The addresses of Hetzner's resolvers (185.12.64.1/2, 2a01:4ff:ff00::add:1/2) and NTP servers (ntp1.hetzner.de, ntp2.hetzner.com, ntp3.hetzner.net) are written into `infra/hetzner/honeypot/main.tf` (cloud firewall) and `labs/honeypot/egress` (host filter). If Hetzner changes them, update both, `up --yes` (firewall) and `rebuild --yes` (host). Check with `timedatectl` and `sudo journalctl -k | grep honeypot-host-drop` |
| `pull` stops with "less than 2.5 GiB free" | It needs room for the largest possible day before it copies anything. Free space on the laptop, then pull again; nothing was copied or marked |
