# Configure Shrike

Shrike works with no configuration: after install it inspects every request
nginx sends it, in detect mode. It reports attacks and blocks nothing. This
page shows what you can change and how.

There are two kinds of configuration:

| What | Where | When it takes effect |
| --- | --- | --- |
| The daemon process: addresses, paths, event storage | `/etc/shrike/shriked.yaml` | After `sudo systemctl restart shriked` |
| Security behaviour: sites, policies, engine configs, exceptions | The admin API, or files in `/etc/shrike/resources/` | At once (API), or after a reload (files) |

## Talk to the admin API

The admin API listens on `127.0.0.1:7480`, on the host only. Every call
except `/healthz` and `/metrics` needs the token in `/etc/shrike/api-token`.
Only root and the `shrike` user can read it. Set two variables in your
shell, then use them in every call on these pages:

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
API=http://127.0.0.1:7480
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/status
```

The pages use `curl --json`, which needs curl 7.82 or later (Debian 12 has
7.88). It sends the body as `application/json`; with plain `-d` the API
answers `415`. Some examples use `jq` to shorten the output
(`sudo apt install jq`); it is optional.

## The default resources

A fresh install has three resources, all in detect mode:

```yaml
kind: EngineConfig
name: ml-default
engine: ml
spec:
  model: builtin:general
  sensitivity: medium
---
kind: Policy
name: default
body: {inspect: true, max_bytes: 131072}
block: {status: 403}
engines:
  - {config: ml-default, mode: detect}
---
kind: Site
name: default
policy: default
fail_mode: open
deadline_ms: 20
```

nginx sends every request as site `default` unless you set `shrike_site`,
so these three cover all traffic.

> **Before the first release.** The packages do not ship the built-in model
> yet, so the daemon cannot create these resources and logs
> `the built-in default resources cannot be built in this daemon, so they
> are not created` at every start. Check:
>
> ```sh
> curl -s -H "Authorization: Bearer $TOKEN" $API/v1/sites
> ```
>
> If it lists a Site `default` with `"origin":"file"` and
> `"policy":"capture"`, you run the internal capture package: follow
> [On the internal capture package](#on-the-internal-capture-package)
> instead.
>
> If `items` is empty, every request passes uninspected and `/healthz`
> answers `503`. Upload a model bundle as described in
> [The ML engine](ml-engine.md), then create the three resources with its
> digest (replace `sha256:<digest>`):
>
> ```sh
> curl -s -H "Authorization: Bearer $TOKEN" $API/v1/apply --json '{"resources": [
>   {"kind": "EngineConfig", "name": "ml-default", "engine": "ml", "spec": {"model": "sha256:<digest>"}},
>   {"kind": "Policy", "name": "default", "engines": [{"config": "ml-default", "mode": "detect"}]},
>   {"kind": "Site", "name": "default", "policy": "default"}
> ]}'
> ```
>
> Expected:
>
> ```json
> {"changes":[{"kind":"EngineConfig","name":"ml-default","operation":"created"},{"kind":"Policy","name":"default","operation":"created"},{"kind":"Site","name":"default","operation":"created"}],"dry_run":false,"revision":1}
> ```

### On the internal capture package

The [internal capture package](install-internal-deb.md) ships
`/etc/shrike/resources/capture.yaml`. It defines Site `default` with a
no-op engine that flags nothing. Resources from files win over the API, so
while the file is there, an API change to Site `default` answers `409` and
Policy `default` and EngineConfig `ml-default` do not exist (`404`).

To run the ML engine instead, as the other pages assume:

1. Upload a model bundle and note its digest
   ([The ML engine](ml-engine.md#use-an-uploaded-model-bundle)):

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/octet-stream' \
     --data-binary @model.swm $API/v1/artifacts
   ```

   The answer has `"ref":"sha256:<digest>"`.

2. Move the capture file aside (only `*.yaml` and `*.yml` files are
   read, so the copy is ignored) and reload:

   ```sh
   sudo mv /etc/shrike/resources/capture.yaml /etc/shrike/resources/capture.yaml.off
   curl -s -X POST -H "Authorization: Bearer $TOKEN" $API/v1/reload
   ```

   Expected:

   ```json
   {"changes":[{"kind":"EngineConfig","name":"capture","operation":"deleted"},{"kind":"Policy","name":"capture","operation":"deleted"},{"kind":"Site","name":"default","operation":"deleted"}],"dry_run":false,"revision":2}
   ```

   Note the `revision` in the answer: you need it to go back.
   From now until step 3, no site is configured and requests pass
   uninspected. Do step 3 right away.

3. Create the three resources with the digest from step 1, with the
   `/v1/apply` call shown above. Expected: three `created` changes. Then
   check:

   ```sh
   curl -s -H "Authorization: Bearer $TOKEN" $API/v1/status | jq -c '.engines'
   ```

   ```json
   [{"config":"ml-default","engine":"ml","phases":["request_headers","request_body","log"],"state":"ready"}]
   ```

The package still stores every request as an event, not only flagged
ones (`events.clean_sample_ratio: 1.0` in `/etc/shrike/shriked.yaml`). The
pages show how to filter those out.

To go back to capture mode, put the file back first and reload. The file
wins at once, so there is no moment without a site:

```sh
sudo mv /etc/shrike/resources/capture.yaml.off /etc/shrike/resources/capture.yaml
curl -s -X POST -H "Authorization: Bearer $TOKEN" $API/v1/reload
```

Then roll back to the revision that step 2 printed (`"revision"` in its
answer), which removes Policy `default` and EngineConfig `ml-default`. This
also removes exceptions created since.

## Resources

| Kind | What it does | Fields |
| --- | --- | --- |
| `Site` | Binds the site name nginx sends to a policy. | `policy`; `fail_mode` (`open` allows, `closed` answers 503 when the engines miss the deadline or fail; default `open`); `deadline_ms` (1 to 1000, default 20). These apply inside the daemon. When nginx gets no answer from the daemon at all, nginx's own `shrike_fail_mode` and `shrike_timeout` (default 50ms) apply instead ([Troubleshoot](troubleshoot.md#the-daemon-is-down)). Keep `shrike_timeout` above `deadline_ms`, so that the Site decides first. |
| `Policy` | Which engines run, in order, and how. | `engines`: a list of `{config, mode}`, mode `off`, `detect` or `block`; `block.status` (400 to 599, default 403); `body.inspect` (default `true`); `body.max_bytes` (default 131072) |
| `EngineConfig` | Settings of one engine. | `engine` (the kind, `ml`); `spec`, see [The ML engine](ml-engine.md) |
| `Exception` | Hides a field from an engine, or skips the engine, for matching requests. | `site`; `configs` (EngineConfig names); `match` (`path`, `method`, `field`); `action` (`exclude_field` or `skip_engine`); `reason`. See [Handle a false positive](false-positives.md). |

Names are lower case letters, digits and `-`, up to 63 characters. A
request for a site name that does not exist uses site `default`.

`mode: detect` records what the engine finds and lets the request pass.
`mode: block` also blocks it. See [Go from detect to block](detect-to-block.md).

## Change resources through the API

Every change is checked as a whole before it is activated. If anything is
wrong, nothing changes and the API answers `422` with the reason (see
[Troubleshoot](troubleshoot.md#a-change-is-rejected-with-422)). Every
change that is activated gets a new revision number.

Read a resource, then replace it whole with `PUT`:

```sh
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/sites/default
curl -s -X PUT -H "Authorization: Bearer $TOKEN" $API/v1/sites/default \
  --json '{"kind": "Site", "name": "default", "policy": "default", "deadline_ms": 30}'
```

Expected, with your own revision number:

```json
{"changes":[{"kind":"Site","name":"default","operation":"updated"}],"dry_run":false,"revision":11}
```

The collections are `/v1/sites`, `/v1/policies`, `/v1/engine-configs` and
`/v1/exceptions`. `GET` on a collection lists it, `PUT` and `DELETE` on
`/<collection>/<name>` change one resource. A field you leave out of a
`PUT` takes its default.

To change several resources at once, send them together to `/v1/apply`.
They are activated together, or not at all. Add `?dry_run=true` to check
a change without activating it:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/apply?dry_run=true" --json '{"resources": [
  {"kind": "Policy", "name": "default", "engines": [{"config": "ml-default", "mode": "detect"}]}
]}'
```

The answer lists what would change. `"changes":[]` means the resource is
already like that.

Two people changing the same resource: each `GET` returns an `ETag`
header. Send it back as `If-Match` with the `PUT`; if someone changed the
resource meanwhile, the API answers `412` and changes nothing.

## Revisions and rollback

List the revisions, newest first. The daemon keeps the last 50:

```sh
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/revisions | jq -c '.items[] | {revision, cause, changes}'
```

```text
{"revision":3,"cause":"write","changes":[{"kind":"Policy","name":"default","operation":"updated"}]}
{"revision":2,"cause":"label","changes":[{"kind":"Exception","name":"event-01ma20vj2rsynzm2q3fj84z7ep-form-82a3537f","operation":"created"}]}
{"revision":1,"cause":"apply","changes":[{"kind":"EngineConfig","name":"ml-default","operation":"created"},{"kind":"Policy","name":"default","operation":"created"},{"kind":"Site","name":"default","operation":"created"}]}
```

`GET $API/v1/revisions/<n>` shows every resource as it was in revision
`n`. To go back to it:

```sh
curl -s -X POST -H "Authorization: Bearer $TOKEN" $API/v1/revisions/2/rollback
```

```json
{"changes":[{"kind":"Policy","name":"default","operation":"updated"}],"dry_run":false,"revision":4}
```

A rollback is itself a new revision, so you can roll it back too. It
restores everything created through the API, exceptions included: rolling
back to a revision older than an exception removes that exception. It does
not touch resources defined in files.

## Change resources through files

Instead of the API you can keep resources in YAML files in
`/etc/shrike/resources/`, for example from configuration management. Every
`*.yaml` and `*.yml` file there is read, in name order. Separate several
resources in one file with `---`. The format is the one shown in
[The default resources](#the-default-resources).

```yaml
# /etc/shrike/resources/shop.yaml
kind: Policy
name: shop
engines:
  - {config: ml-default, mode: block}
---
kind: Site
name: shop
policy: shop
```

Then reload. Either command works:

```sh
sudo systemctl reload shriked
curl -s -X POST -H "Authorization: Bearer $TOKEN" $API/v1/reload
```

The API answers what changed:

```json
{"changes":[{"kind":"Policy","name":"shop","operation":"created"},{"kind":"Site","name":"shop","operation":"created"}],"dry_run":false,"revision":5}
```

If a file is invalid, nothing changes: the API call answers `422`, and
`systemctl reload` logs the error (`journalctl -u shriked`).

Resources from files show `"origin":"file"` in the API and cannot be
changed through it:

```json
{"detail":"Site \"shop\" is defined in /etc/shrike/resources/shop.yaml; edit the file and reload","file":"/etc/shrike/resources/shop.yaml","status":409,"title":"The resource is read-only through the API","type":"urn:shrike:problem:read-only"}
```

Use one way per resource. If a file and the API define a resource with the
same name, the file takes its place and the daemon logs an error (an `info`
line when it is one of the default resources). The API version is kept and
comes back when the file goes and you reload.

## The daemon settings: `shriked.yaml`

Every setting has a working default, and the file may be empty. Change it
only for what you need, then run `sudo systemctl restart shriked`. An
unknown key or a wrong value stops the daemon from starting, with the line
of the error in `journalctl -u shriked`.

| Key | Default | What it does |
| --- | --- | --- |
| `instance.name` | the host name | Name shown in `/v1/status`. |
| `instance.labels` | `{}` | Your own labels, for example `{env: prod}`. |
| `events.max_bytes` | `1073741824` (1 GiB) | Disk space for stored events. The oldest go first. |
| `events.max_age_days` | `7` | How long events are kept. |
| `events.capture_body_bytes` | `8192` | How much of each request body an event stores. |
| `events.clean_sample_ratio` | `0.0` | Share of requests without findings that are stored too (0 to 1). The internal capture package sets `1.0`. |
| `events.redact_names` | `[]` | Extra parameter and header names whose values are never stored, for example `[pin, iban]`. Names containing `pass`, `token`, `secret`, `card`, `session`, `cookie` and similar are always redacted. |
| `api.listen` | `127.0.0.1:7480` | Admin API address. Keep it on loopback. |
| `api.token_file` | `/etc/shrike/api-token` | Where the API token is. |
| `api.metrics_public` | `true` | `/metrics` and `/healthz` need no token. |
| `connector.socket` | `/run/shrike/shriked.sock` | The socket nginx connects to. If you change it, set the same path in nginx with `shrike_socket unix:<path>;`. |
| `resources_dir` | `/etc/shrike/resources` | Where resource files are read from. |
| `state_dir` | `/var/lib/shrike` | Events, revisions and uploaded models. |

Example:

```yaml
instance:
  labels: {env: prod}
events:
  max_age_days: 14
  redact_names: [pin, iban]
```

The packaged service may write only to `/var/lib/shrike` and
`/run/shrike`. If you move `state_dir` or `connector.socket`, the daemon
cannot start until the service is allowed to write there too.

## Next

- [Read events](events.md)
- [Handle a false positive](false-positives.md)
- [Go from detect to block](detect-to-block.md)
