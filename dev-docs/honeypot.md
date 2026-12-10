# Honeypot runbook

Owner: team 5. Work package X14 ([#54](https://github.com/michalmedvecky/shrike-waf/issues/54)),
sourcing decision [#51](https://github.com/michalmedvecky/shrike-waf/issues/51).
What runs on the server and why: [labs/honeypot](../labs/honeypot/README.md).
The OpenTofu module: [infra/hetzner/honeypot](../infra/hetzner/honeypot/main.tf).

One long-lived Hetzner Cloud server (CX23: 2 shared vCPU, 4 GB, 40 GB,
Debian 12, nbg1) with decoy web applications on a spare domain, recorded
by `shriked` in detect mode with redaction off. Unlike the ephemeral runs
it stays up until someone runs `down`. It is a separate OpenTofu root
module with its own state (`infra/hetzner/honeypot/state/`), its own SSH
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
| Third parties on the internet | A compromised decoy attacks others, sends spam, hosts malware | Containers cannot start any connection off their bridge (host packet filter); the cloud firewall allows outbound only DNS to Hetzner, HTTP, HTTPS, NTP, ICMP (no SMTP); `www-data` and `shrike` have no outbound; WordPress cannot install plugins, Gitea registration is closed, comments are never published | Root on the host can reach anywhere on ports 80 and 443 (needed for apt and Let's Encrypt). Getting there takes a container escape or an nginx-level exploit on patched Debian 12 |
| The domain's reputation | Spam or phishing published under the domain | No user-writable public content (above) | A takeover of a decoy could change its pages until `rebuild` |
| Recorded requests (third parties' data: addresses, anything they send) | Read by an attacker on the server; kept too long | Export folder root only; containers have no access to the host; exports truncate addresses; the server keeps 14 days of events and deletes exports 3 days after the pull; handled like live traffic (manifest source `honeypot`, spec 10.5) | Root on the server reads up to 14 days of events |
| The Hetzner project | Token or API misuse | The token stays on the laptop (`hcloud.env`); the server cannot read it; user data holds only the public key | — |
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
   SHRIKE_HONEYPOT_SSH_CIDRS=203.0.113.7/32      # public address of the jump host
   SHRIKE_HONEYPOT_JUMP=coppenhagen              # default; "none" to connect from the laptop directly
   SHRIKE_HONEYPOT_DNS_ZONE=my-zone              # Cloud DNS managed zone name (gcloud dns managed-zones list)
   SHRIKE_HONEYPOT_ACME_EMAIL=                   # optional contact for Let's Encrypt
   ```

   The jump host's public address is the address the honeypot sees SSH
   come from: on the jump host, `curl -s https://ifconfig.co` (or the
   router's WAN address). SSH reaches the honeypot only from there.

3. **The internal capture packages** in `target/deb/` (or
   `SHRIKE_DEB_DIR`), built on Debian 12 as for the benign lab:
   `scripts/package-deb --out <dir>` on dev-d12, then copy both `.deb`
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
`labs/honeypot/` and the packages, and runs `setup`, which fails (and
says why) unless every name is recorded, the redaction error line and gauge
are there, nginx keeps serving with `shriked` stopped, and no container
can reach the metadata service, the internet or the host.

It ends with the **DNS records** to add, as commands for Google Cloud DNS
(print them again any time with `scripts/infra honeypot dns`):

```text
gcloud dns record-sets create example.org. --zone=ZONE --type=A --ttl=300 --rrdatas=203.0.113.10
gcloud dns record-sets create example.org. --zone=ZONE --type=AAAA --ttl=300 --rrdatas=2001:db8:1:2::1
gcloud dns record-sets create www.example.org. --zone=ZONE --type=A --ttl=300 --rrdatas=203.0.113.10
...                                                   (www, blog, git, admin: A and AAAA each)
```

`ZONE` is the managed zone's name (`SHRIKE_HONEYPOT_DNS_ZONE` fills it
in). Add the records by hand; a record that already exists is changed with
the same line and `update` instead of `create`. Within 15 minutes of a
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
marks it pulled. The server deletes pulled exports after 3 days and
unpulled ones after 30, so pull at least weekly. From cron on the laptop:

```
30 7 * * * SHRIKE_INFRA_ENV_DIR=$HOME/.config/shrike/hetzner/hetzner-shrike-dev /path/to/shrike-waf/scripts/infra honeypot pull >>$HOME/.cache/shrike-honeypot-pull.log 2>&1
```

## What to watch

`scripts/infra honeypot status` prints counts and states, no request
content. Look at it daily during the first week.

| Line | Expect | If not |
| --- | --- | --- |
| `from here: http://<ip>/ answers` | `200` | The server or nginx is down: `status` over SSH, `journalctl -u nginx` |
| services | all `active` | `sudo systemctl status <unit>` on the server |
| containers | all `Up` | `sudo docker logs <name>`; a container restarting in a loop points at its memory limit or a broken volume |
| `container connections dropped`, `host account connections dropped` | **0** | Something on the server tried to reach out. Read `sudo journalctl -k | grep honeypot-` for source, destination and port. A decoy calling home is a compromise: `rebuild --yes` (or `down --yes`), then tell the team in #54 |
| `redaction disabled` | `1` | Recording runs with redaction: the configuration was changed; rebuild |
| `requests fail_open` | 0 or rising only while `shriked` restarts | `journalctl -u shriked` |
| `events dropped` | 0 | Disk full or store errors: `df -h`, `journalctl -u shriked` |
| `disk /` | under 70 % | The store keeps at most 8 GiB; look at `/var/lib/docker` and `/var/log` |
| `reboot required` | `no` | Run `rebuild --yes` (cleaner than a reboot), or `sudo reboot` on the server |
| certificates | a date for every name once DNS exists | A record missing or pointing elsewhere (`dig +short A <name>`); `journalctl -u honeypot-tls` |
| exports | each day `pulled` | Run `pull` |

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
random passwords. Do it after any sign of compromise, when a reboot is
due, and otherwise every few weeks.

To remove the honeypot's data as well: `down --yes` deletes everything on
the server. Exports already uploaded stay in the bucket under
`recordings/honeypot/` (and wherever they were copied, such as the Spark)
until deleted there; deleting them is permanent and needs the product
owner's word, for example `rclone purge shrikes3:<bucket>/recordings/honeypot/<day>`
with the remote from `scripts/infra`'s `upload`.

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
| Host key warning after `rebuild` | `rebuild` deletes the honeypot's own `known_hosts` (`infra/hetzner/honeypot/state/known_hosts`); delete it by hand after rebuilding outside the script |
| A name stays on HTTP | Its A record (or AAAA record) does not point at the server yet; `scripts/infra honeypot dns` shows the right values. `journalctl -u honeypot-tls` on the server |
| `setup` fails at "containers cannot reach out" | The packet filter did not load: `systemctl status honeypot-egress`, `iptables -t mangle -S HONEYPOT-CONTAINERS`. Do not leave the server up in that state: `down --yes` or fix and `rebuild --yes` |
| Lost local state (`infra/hetzner/honeypot/state/`) | The resources still exist and cost money. Find them in the Hetzner console by the label `shrike-honeypot=true` and delete them there, or import them into a new state (`tofu import`) |
