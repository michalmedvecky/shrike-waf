# The ML engine

The `ml` engine scores each request field with a small attack classifier
and reports, or blocks, requests whose score is high. It runs on the CPU
inside `shriked`; nothing leaves the host.

> **No model is packaged yet.** The packages will ship one as
> `builtin:general`. Until then an engine config with
> `model: builtin:general` is refused with
> `bundle.artifact: builtin:general: no built-in model is shipped yet`, and
> the `ml-default` config seeded on first start is skipped (the daemon logs
> why). To use the engine now, upload a model bundle as below.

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

## Metrics

| Metric | Meaning |
| --- | --- |
| `shrike_ml_fields_total{config, outcome}` | Fields by outcome: `prefiltered` (plainly benign, not scored), `cached` (scored before), `scored`. |
| `shrike_ml_windows_per_request{config}` | Windows scored per request (both phases), for requests that needed inference. Recorded after the verdict; requests counted in `shrike_log_phase_dropped_total` are missing from it. |
| `shrike_ml_inference_duration_seconds{config}` | Time of one inference batch. |
| `shrike_ml_model_info{config, name, version, digest, gates_passed, prefilter_version}` | The bundle each config runs. `gates_passed="false"` means the model did not pass every release gate of its training run (spec 11.3); check its model card before blocking with it. `prefilter_version` is which fields the engine skips as plainly benign for this bundle: `1` scores every request path, `2` skips plain paths such as `/apps/files/`. |
