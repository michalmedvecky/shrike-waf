# Install the internal capture package (Debian 12)

This page installs the internal capture build of Shrike on Debian 12 with
Debian's own nginx. The capture build runs in detect mode: it never blocks
a request, and it records every request, redacted, in a local event store.
It is for the benign traffic lab and the honeypot, not for production. The
packages are not published; you get the two `.deb` files from the team that
built them (`scripts/package-deb --capture`). For everything else, use the
release packages: [Install Shrike on Debian or Ubuntu](install.md).

| File | What it is |
| --- | --- |
| `shrike_<version>_bookworm_amd64.deb` | The daemon `shriked` |
| `shrike-nginx-1.22.1_<version>_bookworm_amd64.deb` | The nginx module, for Debian 12's nginx 1.22.1 |

On Debian 13 the files are `shrike_<version>_trixie_amd64.deb` and
`shrike-nginx-1.26.3_<version>_trixie_amd64.deb`, built on Debian 13: use
those names in the commands below; everything else on this page is the
same.

## Before you start

- You need root through `sudo`, Debian's nginx (`apt install nginx`, not
  nginx.org's package), and up to 1 GiB of free disk in `/var/lib` for the
  event store. Nothing listens beyond the host: the admin API is on
  `127.0.0.1:7480` and nginx talks to the daemon over a local socket.
- No login account or group on the host is called `shrike`. The package
  creates a system account and group of that name for the daemon and
  refuses to install if a login account or a non-system group already has
  the name. To free the name, rename both (here to `ops`):

  ```sh
  sudo usermod -l ops shrike && sudo groupmod -n ops shrike
  ```

  The home directory keeps its path; add `-d /home/ops -m` to the
  `usermod` command to move it too. Do this from another account, not
  while logged in as `shrike`.

## 1. Install

In the directory holding the two files (use their full names if it holds
files of other versions too):

```sh
sudo apt install ./shrike_*_bookworm_amd64.deb ./shrike-nginx-1.22.1_*_bookworm_amd64.deb
```

The daemon starts at once. Check it:

```sh
systemctl is-active shriked                 # prints: active
curl http://127.0.0.1:7480/healthz          # prints: ok
```

No line with `"level":"warn"` or `"level":"error"` is expected. One
`info` line at every start needs no action:

- `the built-in default resources cannot be built in this daemon, so they
  are not created`: the built-in defaults use the ML model, which this
  build does not ship. The capture site `default` in
  `/etc/shrike/resources/capture.yaml` inspects the traffic instead
  (built-in defaults: [The ML engine](ml-engine.md#built-in-defaults)).

## 2. Enable the module in nginx

The package does not touch the nginx configuration. Enable the module:

```sh
sudo ln -s /usr/share/nginx/modules-available/mod-http-shrike.conf \
    /etc/nginx/modules-enabled/50-mod-http-shrike.conf
```

Add one line to the `http` block of `/etc/nginx/nginx.conf`:

```nginx
http {
    shrike on;
    ...
}
```

Then check the configuration and reload nginx. The reload is needed even
if nginx already ran: it lets the workers join the `shrike` group that
gives them access to the daemon's socket.

```sh
sudo nginx -t && sudo systemctl reload nginx
```

## 3. Check that nginx reaches the daemon

Send a request through nginx (use a host name and port nginx serves), then
read the daemon's counters:

```sh
curl -s -o /dev/null http://localhost/
curl -s http://127.0.0.1:7480/metrics | grep -E '^shrike_(requests_total|events_written_total|connector_connections)'
```

Expected output, with your own numbers (each at least 1 where shown):

```text
shrike_connector_connections{kind="tcp"} 0
shrike_connector_connections{kind="unix"} 4
shrike_events_written_total 1
shrike_requests_total{site="default",action="allow"} 1
shrike_requests_total{site="default",action="block"} 0
shrike_requests_total{site="default",action="fail_closed"} 0
shrike_requests_total{site="default",action="fail_open"} 0
```

`connector_connections{kind="unix"}` counts nginx worker processes
connected to the daemon. `requests_total{...action="allow"}` and
`events_written_total` go up with every request. Events are written in
batches, so `events_written_total` can lag a request by up to a second:
if it shows 0, wait a second and read it again. If the counters stay at 0,
see [If it does not work](#if-it-does-not-work).

## 4. Read the recorded requests

The admin API needs the token in `/etc/shrike/api-token` (readable by root
and by the `shrike` account):

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7480/v1/status
```

It proves the token works and shows what runs. Expected (shortened; one
`connectors` entry per nginx worker):

```json
{"connectors":[{"kind":"unix","pid":1234,"streams_in_flight":0}],
 "engines":[{"config":"capture","engine":"noop","phases":["request_headers","request_body"],"state":"ready"}],
 "instance":{"labels":{},"name":"web-01"},"revision":1,"version":"0.0.0"}
```

`engines` must show `capture` with `"state":"ready"`. A `401` answer means
the token is wrong.

List the newest recorded requests (`limit` up to 1000; filters such as
`path=/login` or `since=2026-12-09T00:00:00Z` narrow the list):

```sh
curl -s -H "Authorization: Bearer $TOKEN" 'http://127.0.0.1:7480/v1/events?limit=5'
```

Each event shows the method, target, headers, the start of the body
(redacted), the engine's decision and the flag `sampled`.

To move the recorded events off the machine, export them. Client addresses
are truncated, evidence is left out, and events of the last minute are not
included yet. The export directory must not exist yet:

```sh
out=/var/lib/shrike/export-$(date +%Y%m%dT%H%M%S)
sudo -u shrike shriked events export --out "$out" --since 24h
sudo zcat "$out/events.jsonl.gz" | head
```

Copy the directory off the machine, then delete it (`sudo rm -r "$out"`):
exports are not removed by the event store's retention.

## If the daemon stops

nginx keeps serving: when `shriked` is not running, requests pass without
inspection and are not recorded (fail open). Start it again with
`sudo systemctl start shriked`. nginx reconnects within about a second.

While the daemon is down, `/var/log/nginx/error.log` shows when nginx
first fails to reach it, and then at most every 10 seconds per nginx
worker how many requests passed uninspected:

```
[error] ... shrike: connection 0 cannot connect to the daemon at unix:/run/shrike/shriked.sock: ...
[error] ... shrike: fail mode applied to 42 requests since 2026-12-17T12:00:00Z (daemon at unix:/run/shrike/shriked.sock): 0 timeout, 42 unavailable, 0 overloaded, 0 error
```

## If it does not work

| Symptom | Cause and fix |
| --- | --- |
| `apt install` says `shrike-nginx-1.22.1 : Depends: nginx-abi-1.22.1-7 but it is not installable` | nginx is not installed, it is nginx.org's package rather than Debian's, or the module package is for another Debian release. Install Debian's nginx, or use the module package built for this release (1.22.1 on Debian 12, 1.26.3 on Debian 13). |
| `apt install` stops with `the existing account 'shrike' ... is a login account` or `the existing group 'shrike' ... is not a system group` | Rename the account and its group as in [Before you start](#before-you-start) (`usermod -l ops shrike && groupmod -n ops shrike`), or only the group (`groupmod -n ops shrike`), then install again. |
| `nginx -t` says the module is `not binary compatible`, or `version 1022001 instead of ...` | The module was built for another nginx. Use the module package for this Debian release, and keep nginx at Debian's version. |
| `requests_total` and `events_written_total` stay at 0 | nginx does not reach the daemon and lets requests pass. Check that `id -nG www-data` lists `shrike`; reload nginx (step 2); check that `shrike on;` is in the `http` block; look for `shrike` in `/var/log/nginx/error.log`. |
| `requests_total` goes up but `events_written_total` does not | Look at `journalctl -u shriked` for event store errors, and at `shrike_events_dropped_total` in `/metrics`. Check free disk space in `/var/lib/shrike`. |
| `shriked` does not start | Read `journalctl -u shriked`. If `/etc/shrike/api-token` was deleted, the daemon cannot create it again (it may not write to `/etc`): run `sudo dpkg-reconfigure shrike`, which creates a new token and restarts the daemon. |
| `systemctl reload shriked` fails | The resource files or `shriked.yaml` have an error, and the daemon keeps the configuration it was running. `systemctl status shriked` and `journalctl -u shriked` show the errors (as does `sudo -u shrike shriked --check`). Fix the file and line each error names, then reload again. |
| `systemctl status shriked` shows `reload rejected: <error>` | The last reload through the admin API found an error in the resource files and the daemon kept the configuration it was running. Fix the file and line the error names, run `sudo -u shrike shriked --check`, then `sudo systemctl reload shriked`. |
| Streaming uploads stall, or clients that send a body slowly wait | The capture build inspects request bodies, so nginx reads the whole body before passing the request on, also under `proxy_request_buffering off`. Put `shrike off;` in locations that stream request bodies. |

## Files

| Path | Contents |
| --- | --- |
| `/etc/shrike/shriked.yaml` | Daemon settings. `sudo -u shrike shriked --check && sudo systemctl restart shriked` after a change. |
| `/etc/shrike/resources/capture.yaml` | The site, policy and engine. `sudo -u shrike shriked --check && sudo systemctl reload shriked` after a change. |
| `/etc/shrike/api-token` | The admin API token. |
| `/var/lib/shrike/` | The event store and configuration history (the API resources live there). Back it up as a whole. |
| `/run/shrike/shriked.sock` | The socket nginx connects to. |

Logs: `journalctl -u shriked`.

### Checking a change before you apply it

`sudo -u shrike shriked --check` validates `shriked.yaml`, the resource
files and the saved configuration, and builds the engines, without
changing anything. Run it as `shrike`, the account the daemon runs as, so
that a file the daemon cannot read fails here too.

- It prints `shriked: configuration ok: ...` and exits 0, or one error per
  line followed by `shriked: configuration invalid: N errors` and exits 1.
- `systemctl reload shriked` runs the same check first. When the files
  are invalid, the reload fails, the daemon keeps the configuration it
  runs, and the errors are in `systemctl status shriked` and
  `journalctl -u shriked`.
- A reload through the admin API (`POST /v1/reload`) is not checked by
  systemd. If the daemon refuses it, `systemctl status shriked` shows
  `reload rejected: <error>`; the line goes away after the next
  successful reload.

The event store keeps at most 1 GiB and 7 days of events by default
(`events.max_bytes`, `events.max_age_days`). Lab and honeypot instances
where no real user's data flows may turn redaction off with
`events: {redaction: none}` in `shriked.yaml`; never do that where real
users send requests.

## Upgrade

Install a newer pair of files the same way, from a directory that holds
only the new pair (or with the full file names), so that the glob does not
also pick up the old files. The token, the events and your
edited configuration are kept, and the daemon restarts. Reload nginx to
load the new module:

```sh
sudo apt install ./shrike_*_bookworm_amd64.deb ./shrike-nginx-1.22.1_*_bookworm_amd64.deb
sudo nginx -t && sudo systemctl reload nginx
```

### From the capture build to the release build

Install the release packages over the capture build the same way. This
removes `/etc/shrike/resources/capture.yaml` (kept as
`capture.yaml.dpkg-bak` if you had changed it; the daemon does not read
that file), so the capture site is gone. At its next start the daemon
creates the release build's defaults, because no site `default` exists
any more: site `default`, policy `default` and the engine config
`ml-default` in detect mode. From then on only flagged requests are
recorded: the release build's `/etc/shrike/shriked.yaml` replaces the
capture one, unless you had changed it (then apt asks which to keep). The
token and the recorded events are kept.
Check it as in [Install, step 3](install.md#3-check-that-it-works).

## Removal

Take the module out of nginx first, or nginx fails at its next reload:

1. Delete the `shrike on;` line (and any other `shrike` directive) from the
   nginx configuration, and delete the link from step 2:

   ```sh
   sudo rm /etc/nginx/modules-enabled/50-mod-http-shrike.conf
   ```

2. Check and reload nginx. `nginx -t` must print `syntax is ok` and
   `test is successful`:

   ```sh
   sudo nginx -t && sudo systemctl reload nginx
   ```

3. Remove the packages. `remove` keeps the configuration, the token and
   the events; `purge` deletes them too:

   ```sh
   sudo apt remove shrike-nginx-1.22.1 shrike
   # or
   sudo apt purge shrike-nginx-1.22.1 shrike
   ```
