# Attach a daemon to a control plane

A control plane (`shrike-cp`) manages many daemons. Each daemon connects
out to it over HTTPS; the control plane never connects to a daemon.
Attached, the daemon receives configuration from the control plane and
keeps serving with its last configuration while the control plane is
unreachable. Traffic never waits for the control plane.

This page is for the host that runs `shriked`, installed as in
[Install](install.md). Installing the control plane itself is described
in its own guide (`controlplane/README.md` until then).

## Attach

1. On the control plane host, create an enrolment token. It prints the
   token once, with the lines to run on the daemon's host:

   ```sh
   sudo -u shrike-cp shrike-cp token create
   ```

2. On the daemon's host, run the lines it printed. They look like this,
   with your token and control plane address filled in:

   ```sh
   sudo install -D -m 0644 /usr/share/shrike/systemd/control-plane-link.conf \
     /etc/systemd/system/shriked.service.d/control-plane-link.conf
   printf '%s\n' 'shrk_enrol_...' | sudo install -m 0600 -o shrike -g shrike /dev/stdin /etc/shrike/enrolment-token
   sudo grep -q '^control_plane:' /etc/shrike/shriked.yaml || printf '\ncontrol_plane:\n  url: %s\n' 'https://cp.example' | sudo tee -a /etc/shrike/shriked.yaml >/dev/null
   sudo systemctl daemon-reload && sudo systemctl restart shriked
   sudo shrikectl status --wait 60s
   ```

   Line by line:

   1. Enables the systemd drop-in that lets `shriked` connect out. The
      daemon's unit otherwise allows only `localhost`.
   2. Writes the token, readable only by the daemon. It is used once, to
      enrol; the daemon then holds its own credential in
      `/var/lib/shrike/control-plane/`.
   3. Adds the `control_plane` block to `/etc/shrike/shriked.yaml`,
      unless one exists (then edit it by hand).
   4. Restarts the daemon, which enrols and connects.
   5. Waits for the link. If your `shrikectl` does not have `--wait` yet
      (it says `unexpected argument`), use this instead:

      ```sh
      for i in $(seq 60); do
        sudo shrikectl --output json status | grep -q '"state": *"connected"' && break
        sleep 1
      done
      sudo shrikectl --output json status | grep -o '"state": *"[a-z_]*"'
      ```

   Every line is safe to run twice. The token is in your shell history;
   it expires and has a limited number of uses.

3. Check on the control plane that the instance is online:
   `sudo -u shrike-cp shrike-cp instance list`.

## Check the link

```sh
sudo shrikectl --output json status | grep -o '"state": *"[a-z_]*"'
sudo shrikectl --output json status | grep -o '"code": *"[a-z_]*"'
```

The first line prints the link's `state`, the second the code of its
last error, if any (the full answer, with the error's `message`, is
`sudo shrikectl --output json status`). `state` is `connected` when the link is up. `enrolling` and `connecting`
are transient: the daemon retries on its own. `enrol_failed`,
`credential_rejected`, `unsupported_link_version` and `conflict` need you.
`last_error` keeps the most recent failure: its `code` and `message` say
what failed and what to do. The common ones:

| `last_error.code` | Fix |
| --- | --- |
| `egress_blocked` | The drop-in (line 1) is missing or too narrow. Enable it, `sudo systemctl daemon-reload && sudo systemctl restart shriked`. |
| `token_file_missing`, `token_file_permissions` | Write the token file again with line 2, restart. |
| `token_invalid`, `token_expired`, `token_used`, `secret_mismatch` | Create a new token, write it with line 2, restart. |
| `tls` | Fix the clock, `ca_file` or `url` (the message says which). |
| `network`, `proxy` | Check the route, the firewall or the proxy; the daemon retries. |
| `credential_rejected` | The control plane no longer accepts this daemon's credential (the instance was revoked or deleted). Re-enrol: on the control plane, `sudo -u shrike-cp shrike-cp token create --instance ID` (the ID from `shrike-cp instance list`; without `--instance` it becomes a new instance), write the token with line 2, restart. |
| `unsupported_link_version` | The control plane is older than the daemon. Upgrade the control plane; the daemon keeps serving meanwhile. |
| `state_dir_permissions` | `/var/lib/shrike/control-plane` belongs to another user or is not a directory. `sudo chown shrike:shrike /var/lib/shrike/control-plane && sudo chmod 0700 /var/lib/shrike/control-plane` (the message names the path), restart. |
| `conflict` | Two hosts use one credential (a cloned disk or a restored backup). Enrol one of them as a new instance (`shrike-cp token create`, then the attach lines on that host); then on the control plane `sudo -u shrike-cp shrike-cp instance clear-conflict ID` and `sudo systemctl restart shriked` on the other host. `shrike-cp instance list` shows both hosts and the ID. |

"Restart" is `sudo systemctl restart shriked`. The daemon's log:
`sudo journalctl -u shriked`.

## Options

The `control_plane` block in `/etc/shrike/shriked.yaml`; every change
needs `sudo systemctl restart shriked` (a reload does not re-read it):

```yaml
control_plane:
  url: https://cp.example          # required
  ca_file: /etc/shrike/cp-ca.pem   # trust only these CA certificates
  proxy: http://proxy.example:3128 # reach the control plane through a proxy
```

- **`ca_file`**: when the control plane's certificate is not from a CA the
  system trusts, or when a TLS-inspecting proxy or firewall on the way
  re-signs the connection (then give its CA). Without it the system CA
  store is used. TLS cannot be turned off.
- **`proxy`**: an HTTP proxy that allows `CONNECT` to the control plane's
  port. TLS stays end to end; the proxy needs no authentication (none is
  supported). `HTTPS_PROXY` and similar variables are not read.

### Narrow the IP filter

The drop-in allows connections to any address, because the control
plane's addresses can change behind its name. systemd's filter works in
both directions, so the drop-in also lets every address reach the
daemon's sockets. With the default `api.listen` on loopback that changes
nothing; if you moved `api.listen` off loopback, narrow the drop-in as
below or put a firewall in front of the admin API. To allow only some, edit
your copy, `/etc/systemd/system/shriked.service.d/control-plane-link.conf`:
replace `any` with the control plane's (or the proxy's) prefixes and your
DNS resolver's address, if it is not on loopback:

```ini
[Service]
IPAddressAllow=203.0.113.0/24 10.0.0.53
```

Then `sudo systemctl daemon-reload && sudo systemctl restart shriked`. If
the link reports `egress_blocked`, an address is missing. An edited
drop-in is yours: purging the package keeps it.

## While attached

Resources the control plane delivered are read-only on the host: a local
write to one (`shrikectl apply`, a `put` or `delete` through the API) is
refused with `409` and a message that it is read-only. Change them on the control
plane. Local resources of other names stay writable.

## Sizing and backups

The daemon's state is in `/var/lib/shrike`: the kept revisions (the last
50), the artifacts (model bundles) they use, and the event store. Plan
disk for the artifacts of the kept revisions plus the events; see the
artifacts' share with `sudo du -sh /var/lib/shrike/artifacts`.

A backup of `/var/lib/shrike` holds the daemon's control plane
credential: keep it as secret as the host. A copy restored on another
host is a clone of this instance, and the control plane reports a
`conflict` once both connect. Before starting the copy elsewhere, enrol it
as a new instance: write a new token (from `shrike-cp token create`) with
line 2 of the attach lines, then start it.

## Detach

To run the daemon on its own again, delete the `control_plane` block from
`/etc/shrike/shriked.yaml` and `sudo systemctl restart shriked`.

At that start the daemon keeps what the control plane delivered: the
delivered resources become ordinary local resources (a new revision with
cause `detach`, logged as a warning), which you change through the local
API as usual. A local resource that a delivered one of the same name had
replaced is replaced for good; earlier revisions keep it, so a rollback
brings it back. If no Site `default` is left, the log warns that requests
for other site names pass uninspected.

The drop-in and the credential stay. To attach again, add the block back
and restart: no new token is needed, and the next delivery takes over the
resources of its names again. To close the outbound filter too, delete the
drop-in and run `sudo systemctl daemon-reload && sudo systemctl restart shriked`.

`sudo -u shrike shriked --check` says what the next start will do: with
delivered resources and no block, it prints a warning line naming how
many resources the start adopts (the check still passes).

If the daemon will not attach again, also revoke the instance on the
control plane: `sudo -u shrike-cp shrike-cp instance revoke ID` (the ID
from `shrike-cp instance list`).

## Decommission

1. On the control plane, revoke the instance:
   `sudo -u shrike-cp shrike-cp instance revoke ID` (the ID from
   `shrike-cp instance list`).
2. On the host, remove the packages as in [Removal](install.md#removal)
   with `purge`: it also deletes the token file, the credential in
   `/var/lib/shrike/control-plane/` and the drop-in (unless you edited
   it).
