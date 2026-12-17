# The ML engine

The `ml` engine scores each request field with a small attack classifier
and reports, or blocks, requests whose score is high. It runs on the CPU
inside `shriked`; nothing leaves the host.

The packages ship a model as `builtin:general`, and the `ml-default`
config the daemon creates on its first start uses it: nothing to
configure. The daemon uses the packaged file only when its SHA-256 equals
the digest in `/usr/share/shrike/builtin-artifacts.sha256`, installed with
it. If the file or that list is missing or changed, an engine config with
`model: builtin:general` is refused with a message that starts with
`bundle.artifact: artifact builtin:general` and names the problem, and the
built-in defaults are not created; the daemon logs a line saying so at
every start (a warning unless a Site `default` exists), and
`GET /v1/artifacts/builtin:general` answers 404 with the same reason.
To find out whether the packaged files were changed, run
`cd /usr/share/shrike/artifacts && sha256sum -c ../builtin-artifacts.sha256`
(or `dpkg --verify shrike`); to restore them, run
`sudo apt install --reinstall shrike` and `sudo systemctl restart shriked`.
To use another model, upload a bundle as below.

## Use an uploaded model bundle

A model bundle is one `.swm` file. Upload it to the daemon's artifact store
and reference it by digest:

```sh
TOKEN=$(sudo cat /etc/shrike/api-token)
curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/octet-stream' \
  --data-binary @model.swm http://127.0.0.1:7480/v1/artifacts
# prints {"ref": "sha256:<digest>", ...}

curl -s -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  http://127.0.0.1:7480/v1/engine-configs/ml-default \
  -d '{"kind": "EngineConfig", "name": "ml-default", "engine": "ml",
       "spec": {"model": "sha256:<digest>"}}'
```

The daemon checks the bundle completely before it accepts the config: its
layout, its manifest, the model file, and that the model still gives the
results recorded in the bundle. A failure is answered with status 422 and a
message at `/spec/model` that starts with a stable code such as
`bundle.golden: ...`; the configuration in effect does not change.

Add the config to a policy (`mode: detect` first, `block` once the
detections look right).

## Settings

All are optional except `model`.

| Key | Default | Meaning |
| --- | --- | --- |
| `model` | (required) | `sha256:<digest>` of an uploaded bundle, or `builtin:<name>`. |
| `sensitivity` | `medium` | `low`, `medium` or `high`: which of the bundle's calibrated threshold pairs to use. `high` detects more and has more false positives. |
| `thresholds` | `null` | `{detect: 0.62, block: 0.97}` replaces the bundle's thresholds. Give either this or `sensitivity`, not both. |
| `locations` | `all` | Or a list of location kinds to score, for example `[query, form, json]`. |
| `max_windows` | `32` | The most 256-byte windows scored per request, 1 to 256. Bounds the time per request. |
| `runtime.provider` | `cpu` | Only `cpu` in this version. |
| `runtime.workers` | `auto` | Inference threads: half the CPUs, at most 8; or 1 to 64. Each worker holds its own copy of the model, so more workers than CPUs only cost memory. |

A field at or above the detect threshold is a finding; a request whose
highest field reaches the block threshold gets verdict `block`.

A request with more windows than `max_windows` is scored on the first
ones and tagged `partial_inspection`, with a `budget` finding on the first
field that was not scored. If no scored field reached the detect
threshold, the reason is `ml.budget`. **Such a request is not blocked**,
even in block mode, unless a scored field reaches the block threshold:
padding a request with many fields can hide an attack in the fields that
were not scored. Raise `max_windows` if `ml.budget` shows in the events
often; the events carry the `partial_inspection` tag and the `budget`
finding, so such requests can be found and reviewed.

When every inference thread is busy and the queue is full, the engine
answers at once with the error `overloaded`; unless a later engine
enforces a verdict, the site's fail mode applies (`open`, allow, by
default). **Under fail mode `open` such a request is let through
unscored**, so a client that keeps the engine busy gets traffic past it.
Watch `shrike_engine_errors_total` with `reason="overloaded"` and raise
`runtime.workers` if it grows.

## Built-in defaults

The daemon comes with three resources: EngineConfig `ml-default` (this
engine with `builtin:general`), Policy `default` (detect mode) and Site
`default` (every site name without a Site of its own). It creates each of
them once, through the API, at the first start that can build them, and
only if no resource of that name exists. After that they are ordinary
resources: change them with the API, and a change, a `DELETE` or a
rollback stays across restarts.

- **Customise a default** with a file in `/etc/shrike/resources/` that
  defines a resource of the same kind and name. The file takes its place;
  when the file goes (and `sudo systemctl reload shriked`), the default
  comes back as it was. A default that a file defined before it was ever
  created is created at the first start after the file goes.
- **Remove the defaults** through the API, in this order, because each one
  uses the next:

  ```sh
  TOKEN=$(sudo cat /etc/shrike/api-token)
  for path in sites/default policies/default engine-configs/ml-default; do
    curl -s -X DELETE -H "Authorization: Bearer $TOKEN" \
      http://127.0.0.1:7480/v1/$path
  done
  ```

  They are not created again.
- **Back up `/var/lib/shrike/` as a whole** (`state_dir`). The API
  resources and the record of which defaults were created are kept in its
  revision files; restoring part of it can bring back old resources or
  defaults you removed.

## Metrics

| Metric | Meaning |
| --- | --- |
| `shrike_ml_fields_total{config, outcome}` | Fields by outcome: `prefiltered` (plainly benign, not scored), `cached` (scored before), `scored`. |
| `shrike_ml_windows_per_request{config}` | Windows scored per request (both phases), for requests that needed inference. Recorded after the verdict; requests counted in `shrike_log_phase_dropped_total` are missing from it. |
| `shrike_ml_inference_duration_seconds{config}` | Time of one inference batch. |
| `shrike_ml_model_info{config, name, version, digest, gates_passed, prefilter_version}` | The bundle each config runs. `gates_passed="false"` means the model did not pass every release gate of its training run (spec 11.3); check its model card before blocking with it. `prefilter_version` is which fields the engine skips as plainly benign for this bundle: `1` scores every request path, `2` skips plain paths such as `/apps/files/`. |
