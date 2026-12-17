# Install Shrike on Debian or Ubuntu

Shrike comes as two packages: `shrike`, the daemon, and
`shrike-nginx-<version>`, the module for your distribution's nginx. After
installing them and adding one line to nginx, every request is scored by
the built-in ML model in **detect mode**: nothing is blocked, and requests
that look like attacks are recorded in a local event store. Nothing leaves
the host.

| Distribution | nginx | Module package |
| --- | --- | --- |
| Debian 12 (bookworm) | 1.22.1 | `shrike-nginx-1.22.1` |
| Debian 13 (trixie) | 1.26.3 | `shrike-nginx-1.26.3` |
| Ubuntu 24.04 (noble) | 1.24.0 | `shrike-nginx-1.24.0` |

amd64 only for now. You need the two `.deb` files built for your
distribution: `shrike_<version>_amd64.deb` and
`shrike-nginx-<nginx version>_<version>_amd64.deb`.

## Before you start

- Root through `sudo`, and the distribution's own nginx
  (`sudo apt install nginx`; nginx.org's packages are not supported).
- No login account or group on the host is called `shrike`. The package
  creates a system account and group of that name for the daemon and stops
  if a login account or a non-system group already has it. To free the
  name, rename both from another account (here to `ops`):
  `sudo usermod -l ops shrike && sudo groupmod -n ops shrike`.

## 1. Install

In the directory with the two files (Debian 12 shown; use your module
package's name):

```sh
sudo apt install ./shrike_*_amd64.deb ./shrike-nginx-1.22.1_*_amd64.deb
```

The daemon starts at once. Check it:

```sh
systemctl is-active shriked                 # prints: active
curl http://127.0.0.1:7480/healthz          # prints: ok
```

## 2. Turn Shrike on in nginx

Enable the module:

```sh
sudo ln -s /usr/share/nginx/modules-available/mod-http-shrike.conf \
    /etc/nginx/modules-enabled/50-mod-http-shrike.conf
```

Add `shrike on;` to the `http` block of `/etc/nginx/nginx.conf`:

```nginx
http {
    shrike on;
    ...
}
```

Check the configuration and reload nginx. The reload is needed even if
nginx already ran: it lets the workers join the `shrike` group, which gives
them access to the daemon's socket.

```sh
sudo nginx -t && sudo systemctl reload nginx
```

## 3. Check that it works

Send an ordinary request and an SQL injection through nginx (use a host
name and port your nginx serves). Both get your site's normal answer:
detect mode never blocks.

```sh
curl -s -o /dev/null -w '%{http_code}\n' 'http://localhost/'
curl -s -o /dev/null -w '%{http_code}\n' "http://localhost/?id=1'%20OR%20'1'='1"
```

The daemon counts both, and records the second:

```sh
curl -s http://127.0.0.1:7480/metrics | grep -E '^shrike_(requests_total|events_written_total)'
TOKEN=$(sudo cat /etc/shrike/api-token)
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:7480/v1/events?limit=5'
```

`shrike_requests_total{site="default",action="allow"}` is at least 2, and
the event of the injection has a finding with `"class":"sqli"` and the flag
`would_block` when the model would have blocked it. Ordinary requests are
not recorded. If the counters stay at 0, see
[If it does not work](#if-it-does-not-work).

## What runs by default

On its first start the daemon creates three resources, which you can read
and change through the admin API on `127.0.0.1:7480`:

- the site `default`, used for every request, with fail mode `open`: when
  the daemon is down or slow, nginx lets requests through;
- the policy `default`, which inspects up to 128 KiB of each request body
  and blocks with status 403 when an engine is in block mode;
- the engine config `ml-default`: the built-in model `builtin:general` at
  sensitivity `medium`, in **detect** mode.

When the recorded events look right, switch to block mode with one call:

```sh
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://127.0.0.1:7480/v1/policies/default/engines/ml-default -d '{"mode": "block"}'
```

`{"mode": "detect"}` switches back. The model, its settings and metrics:
[The ML engine](ml-engine.md).

## If it does not work

| Symptom | Cause and fix |
| --- | --- |
| `apt install` says `shrike-nginx-... : Depends: nginx-abi-... but it is not installable` | nginx is not installed, it is nginx.org's package, or the module package is for another distribution. Install the distribution's nginx, or use the module package from the table above. |
| `apt install` stops with `the existing account 'shrike' ... is a login account` or `the existing group 'shrike' ... is not a system group` | Rename the account and its group as in [Before you start](#before-you-start), then install again. |
| `nginx -t` says the module is `not binary compatible` | The module was built for another nginx. Use the module package for your distribution. |
| `shrike_requests_total` stays at 0 | nginx does not reach the daemon and lets requests pass. Check that `id -nG www-data` lists `shrike`, that `shrike on;` is in the `http` block, and that nginx was reloaded; look for `shrike` in `/var/log/nginx/error.log`. |
| Requests are counted, the injection is not recorded | Read `journalctl -u shriked`. The `ml-default` config must be `"state":"ready"` in `curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7480/v1/status`. |
| `shriked` does not start | Read `journalctl -u shriked`. If `/etc/shrike/api-token` was deleted, run `sudo dpkg-reconfigure shrike`: it creates a new token and restarts the daemon. |

## Files

| Path | Contents |
| --- | --- |
| `/etc/shrike/shriked.yaml` | Daemon settings, all at their defaults. `sudo systemctl restart shriked` after a change. |
| `/etc/shrike/resources/` | Optional resource files; empty. Resources created through the API live in the daemon's state. |
| `/etc/shrike/api-token` | The admin API token. |
| `/var/lib/shrike/` | The event store and the configuration history. |
| `/usr/share/shrike/artifacts/general` | The built-in model. |
| `/run/shrike/shriked.sock` | The socket nginx connects to. |

Logs: `journalctl -u shriked`. The event store keeps at most 1 GiB and 7
days of events (`events.max_bytes`, `events.max_age_days`).

## Upgrade

Install the newer pair the same way, from a directory that holds only the
new files, then reload nginx to load the new module. The token, the events
and your configuration are kept, and the daemon restarts.

```sh
sudo apt install ./shrike_*_amd64.deb ./shrike-nginx-1.22.1_*_amd64.deb
sudo nginx -t && sudo systemctl reload nginx
```

Upgrading from the internal capture build removes its
`/etc/shrike/resources/capture.yaml` (kept as `capture.yaml.dpkg-bak` if
you had changed it) and records only flagged requests from then on.

## Removal

Take the module out of nginx first, or nginx fails at its next reload:

1. Delete `shrike on;` (and any other `shrike` directive) from the nginx
   configuration, and the link from step 2:
   `sudo rm /etc/nginx/modules-enabled/50-mod-http-shrike.conf`.
2. `sudo nginx -t && sudo systemctl reload nginx`.
3. `sudo apt remove shrike-nginx-1.22.1 shrike` keeps the configuration,
   the token and the events; `sudo apt purge shrike-nginx-1.22.1 shrike`
   deletes them too.
