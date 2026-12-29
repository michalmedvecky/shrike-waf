# Install Shrike on Debian or Ubuntu

Shrike comes as two packages: `shrike`, the daemon, and
`shrike-nginx-<nginx version>`, the module for your distribution's nginx.
After installing them and adding one line to nginx, every request is
scored by the built-in ML model in **detect mode**: nothing is blocked, and
requests that look like attacks are recorded in a local event store.
Nothing leaves the host.

| Distribution | nginx | Module package | Architectures |
| --- | --- | --- | --- |
| Ubuntu 24.04 (noble) | 1.24.0 | `shrike-nginx-1.24.0` | amd64, arm64 |
| Debian 12 (bookworm) | 1.22.1 | `shrike-nginx-1.22.1` | amd64, arm64 |
| Debian 13 (trixie) | 1.26.3 | `shrike-nginx-1.26.3` | amd64, arm64 |

Every pair in the table is built and its install tested in CI, on amd64
and arm64, for every change to the packages and every night: install, the
checks below, block mode and rollback, upgrade, removal and purge, in a
container of that distribution with its own nginx. On x86-64 the daemon
needs a CPU with AVX2; arm64 has no such requirement.

## Before you start

- Root through `sudo`, and the distribution's own nginx
  (`sudo apt install nginx`; nginx.org's packages are not supported).

## Get the packages

**There is no public release yet, and no trained model.** The model that
ships as `builtin:general` is still being trained. Until the first release,
packages can only be built from source
([Build](../dev-docs/packaging.md#build) in the developer notes: one
command per distribution, writing the two files named below) with the test
fixture `testdata/model-bundle/valid/tiny.swm` as the model. Such packages
test the install and nothing more: the fixture flags any field that
contains `'`, `<`, `;`, `|`, `\`, `{`, `!` or `$`, so in block mode it
would block ordinary traffic. **Never switch a package built with the
fixture to block mode on real traffic.** `/usr/share/doc/shrike/MODEL`
names the model a package contains (the fixture is named `fixture`).

Once released, each version `V` will be attached to the GitHub release
`vV`: the packages, named `<package>_<V>_<distribution>_<architecture>.deb`,
the model bundle, a checksum file `SHA256SUMS` and its signature
`SHA256SUMS.sigstore.json`. On Ubuntu 24.04 on amd64, for example, the
two packages for version 0.1.0 are `shrike_0.1.0_noble_amd64.deb` and
`shrike-nginx-1.24.0_0.1.0_noble_amd64.deb`.

Set the version; the distribution, architecture and nginx version come
from the host, so the distribution's nginx is installed first:

```sh
sudo apt install nginx                                # the distribution's nginx
V=0.1.0                                               # the version you install
R=$(. /etc/os-release && echo "$VERSION_CODENAME")    # noble, bookworm or trixie
A=$(dpkg --print-architecture)                        # amd64 or arm64
N=$(dpkg-query -W -f '${Version}' nginx | cut -d- -f1)  # 1.24.0, 1.22.1 or 1.26.3
: "${N:?install the distribution's nginx first}"
base=https://github.com/michalmedvecky/shrike-waf/releases/download/v$V
curl -fLO "$base/shrike_${V}_${R}_${A}.deb" \
     -fLO "$base/shrike-nginx-${N}_${V}_${R}_${A}.deb" \
     -fLO "$base/SHA256SUMS" \
     -fLO "$base/SHA256SUMS.sigstore.json"
```

`N` must be one of the nginx versions of the table; if it is not, your
nginx is not the distribution's and the module will not load.

First check that `SHA256SUMS` was signed by this repository's release
workflow for the tag `vV`. The signature is keyless (Sigstore): there is
no public key to fetch, the command names the identity instead. With
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 3
or later:

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
    --certificate-identity "https://github.com/michalmedvecky/shrike-waf/.github/workflows/packages.yml@refs/tags/v$V" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    SHA256SUMS
```

It must print `Verified OK`. Then check the downloaded files against it:

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

Each file you downloaded must print `OK`. Together, the two checks show
the packages are the ones the release workflow built from the tag.

To verify with the GitHub CLI instead, see
[Other ways to verify](#other-ways-to-verify).

## 1. Install

In the directory with the two files, with `V`, `R`, `A` and `N` set as in
[Get the packages](#get-the-packages), install the pair:

```sh
sudo apt install ./shrike_${V}_${R}_${A}.deb ./shrike-nginx-${N}_${V}_${R}_${A}.deb
```

The daemon starts at once. Check it:

```sh
systemctl is-active shriked                 # prints: active
curl http://127.0.0.1:7480/healthz          # prints: ok
sudo shrikectl status                       # lists: ml-default (ml): ready, rules-default (rules): ready
```

`shrikectl` is the command line client of the admin API, installed with
the daemon. It reads the address and the token from
`/etc/shrike/shriked.yaml` and `/etc/shrike/api-token`, so it runs with
`sudo`.

## 2. Turn Shrike on in nginx

Enable the module, and turn Shrike on for every site with one file in
`/etc/nginx/conf.d/` (the distribution's `nginx.conf` reads it inside its
`http` block):

```sh
sudo ln -s /usr/share/nginx/modules-available/mod-http-shrike.conf \
    /etc/nginx/modules-enabled/50-mod-http-shrike.conf
echo 'shrike on;' | sudo tee /etc/nginx/conf.d/shrike.conf
```

Check the configuration and reload nginx. The reload is needed even if
nginx already ran: it lets the workers join the `shrike` group, which gives
them access to the daemon's socket.

```sh
sudo nginx -t && sudo systemctl reload nginx
```

## 3. Check that it works

Send an SQL injection and a cross-site scripting attempt through nginx,
under a path of their own (use a host name and port your nginx serves).
Both get your site's normal answer, whatever it is for that path: detect
mode never blocks.

```sh
curl -s -o /dev/null -w '%{http_code}\n' "http://localhost/shrike-check?id=1'%20OR%20'1'='1"
curl -s -o /dev/null -w '%{http_code}\n' 'http://localhost/shrike-check?q=%3Cscript%3Ealert(1)%3C/script%3E'
```

Wait a second (events are written in batches), then list the events of
that path and show their findings:

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:7480/v1/events?path=/shrike-check' |
    grep -o '"findings":\[[^]]*\]'
```

Each event has a finding that names the field and the attack class, for
example (key order and scores vary):

```text
"findings":[{"field":{"kind":"query","name":"q"},"class":"xss","score":0.98,"range":{"start":0,"end":25}}]
"findings":[{"field":{"kind":"query","name":"id"},"class":"sqli","score":0.99,"range":{"start":0,"end":11}}]
```

The full events also carry the flag `would_block` when the model would
have blocked the request in block mode. Ordinary requests are not
recorded. If nothing is listed, see
[If it does not work](#if-it-does-not-work).

## What runs by default

On its first start the daemon creates four resources, which you can read
and change through the admin API on `127.0.0.1:7480`:

- the site `default`, used for every request, with fail mode `open`: when
  the daemon is down or slow, nginx lets requests through;
- the policy `default`, which inspects up to 128 KiB of each request body
  and blocks with status 403 when an engine is in block mode;
- the engine config `ml-default`: the built-in model `builtin:general` at
  sensitivity `medium`, in **detect** mode;
- the engine config `rules-default`: fixed checks for redirect and fetch
  parameters, script uploads and loader variables, in **detect** mode only
  ([The rules engine](rules-engine.md)).

The model, its settings and metrics: [The ML engine](ml-engine.md).

## Before switching to block mode

Let detect mode run on your real traffic first, then read what would have
been blocked (in a new shell, set `TOKEN` again):

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:7480/v1/events?since=24h&limit=100'
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:7480/v1/events/summary?group_by=path&since=24h'
```

Filters combine: `path=/login`, `reason=ml.sqli`, `min_score=0.9`,
`client=203.0.113.0/24`. Read one event in full, with its headers and
body, with `GET /v1/events/<id>`.

**A false positive** (a legitimate request the model flagged) is fixed by
labelling its event `legit` and letting the daemon create exceptions from
it: for each field a finding named, an exception that skips that field on
that exact path and method, for that engine config. Note the current
revision first, so that you can undo it:

```sh
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7480/v1/status   # note "revision"
ID=01JDZ3K7Q4R8S6T2V9W5X1Y0AB   # the event's "id"
# Preview the exceptions, then create them:
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  "http://127.0.0.1:7480/v1/events/$ID/label?dry_run=true" -d '{"label": "legit", "create_exception": true}'
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  "http://127.0.0.1:7480/v1/events/$ID/label" -d '{"label": "legit", "create_exception": true}'
```

The answer lists the exceptions under `exceptions` and the new
`revision`. A label `attack` records a correct detection; it creates
nothing.

**Switch to block mode** with one call when the flagged events are
attacks or have exceptions:

```sh
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://127.0.0.1:7480/v1/policies/default/engines/ml-default -d '{"mode": "block"}'
```

**To undo** any change (block mode, exceptions from a label), roll back to
the revision you noted. It activates that revision's configuration as a
new revision. The configuration as installed is the revision the install
created (see `GET /v1/revisions`: the one that created `ml-default`;
revision 1 on a fresh install):

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7480/v1/revisions/<n>/rollback
```

`GET /v1/revisions` lists the last 50 revisions with what each changed.

## If it does not work

| Symptom | Cause and fix |
| --- | --- |
| `curl http://127.0.0.1:7480/healthz` does not print `ok`, or answers `503` | The daemon is not running, or runs but cannot serve verdicts. Read `sudo journalctl -u shriked`, and `TOKEN=$(sudo cat /etc/shrike/api-token)` then `curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7480/v1/status`: `engines` must list `ml-default` with `"state":"ready"`. |
| `apt install` says `shrike-nginx-... : Depends: nginx-abi-... but it is not installable` | The distribution's nginx is not installed, nginx comes from nginx.org's repository (its package does not provide `nginx-abi-*`), or the module package is for another distribution. Install the distribution's nginx (`sudo apt install nginx`, from the distribution's archive), and use the module package of your distribution from the table above. |
| `apt install` stops with `the existing account 'shrike' ... is a login account` or `the existing group 'shrike' ... is not a system group` | The package creates a system account and group `shrike` for the daemon and refuses to use a login account or a non-system group of that name. Rename both from another account (here to `ops`): `sudo usermod -l ops shrike && sudo groupmod -n ops shrike`, then install again. |
| `nginx -t` says the module is `not binary compatible` | The module was built for another nginx. Use the module package for your distribution, and keep the distribution's nginx. |
| Nothing is recorded, and `shrike_requests_total` in `curl -s http://127.0.0.1:7480/metrics` stays at 0 | nginx does not reach the daemon and lets requests pass. Check that `id -nG www-data` lists `shrike`, that `/etc/nginx/conf.d/shrike.conf` holds `shrike on;`, and that nginx was reloaded; look for `shrike` in `/var/log/nginx/error.log`. |
| Requests are counted, the attacks are not recorded | Read `sudo journalctl -u shriked`. `ml-default` must be `"state":"ready"` in `/v1/status` (see the first row). |
| `shriked` does not start | Read `sudo journalctl -u shriked`. If `/etc/shrike/api-token` was deleted, run `sudo dpkg-reconfigure shrike`: it creates a new token and restarts the daemon. |

## Files

| Path | Contents |
| --- | --- |
| `/etc/shrike/shriked.yaml` | Daemon settings, all at their defaults. `sudo systemctl restart shriked` after a change. |
| `/etc/shrike/resources/` | Optional resource files; empty. Resources created through the API live in the daemon's state. |
| `/etc/shrike/api-token` | The admin API token. |
| `/usr/bin/shrikectl` | The command line client of the admin API. |
| `/var/lib/shrike/` | The event store and the configuration history. |
| `/usr/share/shrike/artifacts/general` | The built-in model. |
| `/usr/share/doc/shrike/MODEL` | The built-in model's name, version and digest. |
| `/run/shrike/shriked.sock` | The socket nginx connects to. |

Logs: `journalctl -u shriked`. The event store keeps at most 1 GiB and 7
days of events (`events.max_bytes`, `events.max_age_days`).

## Upgrade

Install the newer pair the same way, with its file names, then reload
nginx to load the new module. The token, the events and your configuration
are kept, and the daemon restarts. With `R`, `A` and `N` set as in
[Get the packages](#get-the-packages):

```sh
V=0.1.1   # the new version
sudo apt install ./shrike_${V}_${R}_${A}.deb ./shrike-nginx-${N}_${V}_${R}_${A}.deb
sudo nginx -t && sudo systemctl reload nginx
```

## Removal

Take the module out of nginx first, or nginx fails at its next reload:

1. Delete the file from step 2, any other `shrike` directive you added,
   and the module link:

   ```sh
   sudo rm /etc/nginx/conf.d/shrike.conf
   sudo rm /etc/nginx/modules-enabled/50-mod-http-shrike.conf
   ```

2. `sudo nginx -t && sudo systemctl reload nginx`.
3. Remove the packages (Ubuntu 24.04 shown; use your module package).
   `remove` keeps the configuration, the token and the events; `purge`
   deletes them too:

   ```sh
   sudo apt remove shrike-nginx-1.24.0 shrike
   # or
   sudo apt purge shrike-nginx-1.24.0 shrike
   ```

## Other ways to verify

Instead of cosign and `sha256sum`, you can check each package's build
provenance with the GitHub CLI, from the same workflow and tag. This needs a
GitHub account (`gh auth login` first) and a recent `gh`: the `gh`
packages of Debian 12 and Ubuntu 24.04 are too old to have `gh
attestation`, so install it from GitHub's own apt repository
([cli.github.com](https://github.com/cli/cli/blob/trunk/docs/install_linux.md)).
If `gh attestation verify --help` does not list `--source-ref`, your `gh`
is too old; use cosign instead.

```sh
for f in "shrike_${V}_${R}_${A}.deb" "shrike-nginx-${N}_${V}_${R}_${A}.deb"; do
    gh attestation verify "$f" --repo michalmedvecky/shrike-waf \
        --signer-workflow michalmedvecky/shrike-waf/.github/workflows/packages.yml \
        --source-ref "refs/tags/v$V"
done
```

Run it in the directory with the two files, with `V`, `R`, `A` and `N`
set as in [Get the packages](#get-the-packages).
