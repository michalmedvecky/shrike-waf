# Install the internal capture package (Debian 12)

This page installs the internal capture build of Shrike on Debian 12 with
Debian's own nginx. The capture build runs in detect mode: it never blocks
a request, and it records every request, redacted, in a local event store.
It is for the benign traffic lab and the honeypot, not for production. The
packages are not published; you get the two `.deb` files from the team that
built them (`scripts/package-deb`).

| File | What it is |
| --- | --- |
| `shrike_<version>_amd64.deb` | The daemon `shriked` |
| `shrike-nginx-1.22.1_<version>_amd64.deb` | The nginx module, for Debian 12's nginx 1.22.1 |

On Debian 13 the module package is `shrike-nginx-1.26.3_...`, built on
Debian 13; everything else on this page is the same.

## 1. Install

nginx must be Debian's package (`apt install nginx`).

```sh
sudo apt install ./shrike_*_amd64.deb ./shrike-nginx-1.22.1_*_amd64.deb
```

The daemon starts at once. Check it:

```sh
systemctl status shriked
curl http://127.0.0.1:7480/healthz        # prints: ok
```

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

Then reload nginx:

```sh
sudo nginx -t && sudo systemctl reload nginx
```

Every request nginx handles now goes through `shriked` and is recorded.

## 3. See the recorded requests

Count the recorded requests (no token needed):

```sh
curl -s http://127.0.0.1:7480/metrics | grep -E '^shrike_(requests|events_written)_total'
```

The admin API needs the token in `/etc/shrike/api-token` (readable by root
only):

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7480/v1/status
```

This build has no API endpoints for events yet. To read the recorded events
or move them off the machine, export them. Client addresses are truncated,
evidence is left out, and events of the last minute are not included yet:

```sh
sudo -u shrike shriked events export --out /var/lib/shrike/export-$(date +%F) --since 24h
sudo zcat /var/lib/shrike/export-$(date +%F)/events.jsonl.gz | head
```

## If the daemon stops

nginx keeps serving: when `shriked` is not running, requests pass without
inspection (fail open). Start it again with `sudo systemctl start shriked`.

## Files

| Path | Contents |
| --- | --- |
| `/etc/shrike/shriked.yaml` | Daemon settings. Restart `shriked` after a change. |
| `/etc/shrike/resources/capture.yaml` | The site, policy and engine. `sudo systemctl reload shriked` after a change. |
| `/etc/shrike/api-token` | The admin API token. |
| `/var/lib/shrike/` | The event store and configuration history. |
| `/run/shrike/shriked.sock` | The socket nginx connects to. |

Logs: `journalctl -u shriked`.

The event store keeps at most 1 GiB and 7 days of events by default
(`events.max_bytes`, `events.max_age_days`). Lab and honeypot instances
where no real user's data flows may turn redaction off with
`events: {redaction: none}` in `shriked.yaml`; never do that where real
users send requests.

## Upgrade and removal

Upgrade by installing a newer pair of files the same way; the token, the
events and your edited configuration are kept.

```sh
sudo apt remove shrike-nginx-1.22.1 shrike   # keeps configuration and events
sudo apt purge shrike-nginx-1.22.1 shrike    # deletes them too
```

Remove the `shrike on;` line from the nginx configuration before you
remove the module package; the package removes the link from step 2.
