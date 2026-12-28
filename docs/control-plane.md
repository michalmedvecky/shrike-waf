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
   5. Waits up to 60 seconds for the link, then prints the status (see
      [Check the link](#check-the-link)). It exits `0` once the link is
      `connected`, health is `ok` and every engine is `ready`, and `1`
      otherwise.

   Every line is safe to run twice. The token is in your shell history;
   it expires and has a limited number of uses.

3. Check on the control plane that the instance is online:
   `sudo -u shrike-cp shrike-cp instance list`.

## Check the link

```sh
sudo shrikectl status
```

Expected, when the link is up (the digest is shortened here; the real one
has 64 hex digits):

```text
shriked 0.1.0 on web-01, up 3d 4h, revision 12
connectors   4 (unix)
engines      ml-default (ml): ready
control plane https://cp.example: connected, last contact 12s ago
  pending    0 events
  delivery   sha256:9f2c<...> (prod-web v4)
```

No `control plane` line means the host has no `control_plane` block.
`delivery none` means the control plane has not delivered a
configuration yet. The link state does not change the exit code of a
plain `status`.

`status --wait 60s` waits for the link and exits `1` if it is
not `connected` in time, with an error line that names the control plane
link, its state and the last error. Any other error line from `--wait`
is about health or an engine: see [Troubleshoot](troubleshoot.md).

The state, after the url, is what holds now. `enrolling` and
`connecting` are transient: the daemon retries on its own.
`enrol_failed`, `credential_rejected`, `unsupported_link_version` and
`conflict` need you. A `last error` line shows the most recent failure
and stays until a newer one, also while `connected`. Its code and
message say what failed and, where they can, the exact command:

| `last_error.code` | Fix |
| --- | --- |
| `egress_blocked` | The drop-in (line 1) is missing or too narrow. Enable it, `sudo systemctl daemon-reload && sudo systemctl restart shriked`. |
| `token_file_missing`, `token_file_permissions` | Write the token file again with line 2, restart. |
| `token_invalid`, `token_expired`, `token_used`, `secret_mismatch` | Create a new token, write it with line 2, restart. |
| `tls` | Fix the clock, `ca_file` or `url` (the message says which). |
| `network` | Check the route and the firewall to the control plane; the daemon retries. |
| `proxy` | The proxy refused or failed `CONNECT`. Allow `CONNECT` to the control plane's host and port on the proxy. |
| `protocol` | An unexpected answer. For `400` on the connection upgrade the message names the likely cause: a proxy in front of the control plane that drops the WebSocket upgrade headers or speaks only HTTP/2 to it. Fix that proxy. Otherwise report a bug. |
| `rate_limited` | Nothing: the control plane asked the daemon to slow down after failed attempts, and it retries. Fix any earlier error first. |
| `control_plane_error` | Nothing on the host: the control plane, or a proxy in front of it, answered with a server error. The daemon retries. Check the control plane. |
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

### Recognise a delivered resource

`list` shows where each resource comes from in the ORIGIN column. A
delivered resource names its config set:

```sh
sudo shrikectl policies list
```

```text
NAME  ORIGIN                    ENGINES
edge  control_plane (prod-web)  ml-default block
shop  api                       ml-default detect
```

The other origins are `api` (created through the API, including the
default resources) and `file` (from `/etc/shrike/resources/`). `show`
names the config set and the control plane above the YAML:

```text
$ sudo shrikectl policies show edge
# origin: control_plane
# config set prod-web of the control plane https://cp.example: change it there
kind: Policy
name: edge
...
```

Each delivery is one revision with cause `delivery`
(`sudo shrikectl revisions list --limit 10`).

### Change a delivered resource

Change it on the control plane, in the config set the resource names.
The host takes the new version with the next delivery.

A local change (`shrikectl apply`, `delete` or `policies set-mode`, or
`PUT`, `PATCH`, `DELETE` and `/v1/apply` through the API) is refused with `409` and
changes nothing:

```json
{"control_plane":{"config_set":"prod-web","url":"https://cp.example"},"detail":"Site \"default\" is managed by the control plane https://cp.example (config set prod-web): change it there","status":409,"title":"The resource is read-only through the API","type":"urn:shrike:problem:read-only"}
```

Local resources of other names stay writable.

### When names clash

Names are unique per kind. When two sources define the same name:

| Sources | What happens |
| --- | --- |
| Control plane and API | The delivered resource takes the place of the API one. The API resource is kept and comes back when the control plane stops defining the name, but not after a [detach](#detach). The revision lists the change as `replaced`. This is how a config set can define Site `default`. |
| Control plane and file | Refused both ways. A delivery that names a file resource is rejected, naming the file; the host keeps its configuration. A reload that brings a file resource under a delivered name fails, naming the file and the config set; at start the daemon keeps its last revision and logs the same error. Remove the resource from the file or from the config set. |
| File and API | The file wins, as in [Configure](configure.md#change-resources-through-files). |

A delivery is rejected too if it removes a resource that a local one
still uses (for example a Policy that an API Site references). The
rejection names the local resource. Change or delete it first.

### Roll back

A local rollback restores API resources only. It does not touch
delivered or file resources. An API resource from the target revision
whose name the control plane (or a file) defines now stays replaced, and
`shrikectl` lists it under `skipped`:

```text
$ sudo shrikectl revisions rollback 2
no change; revision 4 stays active
skipped, defined by a file or the control plane now:
  Policy shop
```

No `skipped` lines means nothing was held back. The daemon log has one
`info` line for each skipped name. To roll back delivered resources,
deliver an earlier version from the control plane.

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

## Upgrade and downgrade

Upgrade `shrikectl` with `shriked` or before it. The `shrike` package
installs both, so this matters only for a `shrikectl` you run from
another place.

Do not downgrade `shriked` to a version without the control plane link
once a host has had delivered resources. An older `shriked` does not
start on a state directory (`/var/lib/shrike`) that holds delivered
resources or a revision with cause `delivery` or `detach`: it reads them
as corrupt. Detaching first does not help, because those revisions stay
among the last 50. A version from before the link also refuses to start
with a `control_plane` block in `/etc/shrike/shriked.yaml`.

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
