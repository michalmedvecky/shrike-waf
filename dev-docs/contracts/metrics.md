# C8: metric names and labels

Status: **draft** for P3 (work package W6 #24, with W7a #23). Owner: team 1.
Consumers: team 4 (docs, dashboards later), team 5 (deployment tests,
performance runs), team 3 (serves `/metrics` in W6). It needs approval from
those leads before it counts as a contract.

Spec 6.8 is the source. This page lists every metric `shriked` exposes, with
type, unit, labels and the component that emits it. A metric not listed
here is not exposed; adding one is a change to this contract.

## Rules

- **Format.** Prometheus text exposition format 0.0.4 at `GET /metrics`
  (C3), served by `shrike-api` (W6) from the daemon's registry. Note for
  W6: 0.0.4 is required, not OpenMetrics text, so the client crate must be
  one that emits it (the Rust `prometheus-client` crate emits only
  OpenMetrics).
- **Names.** `shrike_` + `snake_case`; counters end in `_total`, durations
  are `_seconds`, sizes `_bytes` (conventions). Engine metrics are
  `shrike_<kind>_...` (C1 "Metrics lifecycle").
- **Labels come only from configuration** (spec 6.8): Site names, config
  names, engine kinds, fixed enums. Never from request data: not the site
  name a connector sent before it resolved, not paths, clients or reasons
  chosen by engines. Every label below lists its value set, so the number of
  series is bounded by configuration, not by traffic: for example
  `shrike_engine_decisions_total` has at most sites × configs × 2 modes ×
  3 verdicts series. C3 does not cap the number of Sites; an operator with
  very many Sites gets proportionally many series.
- **Series of removed resources** (a Site or EngineConfig deleted, an engine
  instance replaced). Series handles are owned by the revision's Sites and
  engine instances, as C1 sets for engine series. Transactions still running
  on the old revision keep counting into its handles; a series is removed
  when the last holder of its handle is dropped, so it disappears shortly
  after the activation that removed its resource and is never re-created by
  old transactions. A counter that comes back later starts from zero, which
  Prometheus handles as a reset.
- **No instance labels.** `instance.name` and `instance.labels` are not
  added to series; the scrape configuration adds target labels.
- **Histogram buckets for durations** (seconds, spec 6.8: 50 µs to 100 ms):
  `0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025,
  0.05, 0.1`, plus `+Inf`.

Label value sets used below:

| Label | Values |
| --- | --- |
| `site` | Names of Site resources |
| `engine` | Engine kinds registered in the daemon (`ml`, `noop`) |
| `config` | Names of EngineConfig resources |
| `mode` | `detect`, `block` (an `off` entry is never called) |
| `verdict` | `pass`, `block`, `allow` |
| `action` | `allow`, `block`, `fail_open`, `fail_closed` |
| `reason` (failures) | `deadline`, `engine_error`, `overloaded` |
| `phase` | `request_headers`, `request_body` |
| `kind` (connections) | `unix`, `tcp` |

## Daemon (`shriked`, team 1)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `shrike_requests_total` | counter | `site`, `action` | Verdicts sent, by final action. |
| `shrike_unknown_site_requests_total` | counter | none | Requests whose site name resolved to no Site and no `default` Site; allowed (spec 6.3 rule 4). Not in `shrike_requests_total`, which needs a configured `site`. |
| `shrike_transaction_duration_seconds` | histogram | `site` | Receipt of the headers to the verdict, the body wait excluded (spec 3.6). |
| `shrike_failures_total` | counter | `site`, `reason` | Transactions that got the fail mode, by the failure reason. |
| `shrike_engine_decisions_total` | counter | `site`, `engine`, `config`, `mode`, `verdict` | Decisions returned, per engine entry. |
| `shrike_engine_errors_total` | counter | `site`, `engine`, `config`, `reason` | Engine calls that produced no decision (error, panic, `failed` health, deadline). The pipeline goes on after them (decision 0007), so `shrike_failures_total` alone would hide a failing engine when a later one enforces. A `deadline` is charged to the engine whose call the deadline cut; engines never called after it are not counted. |
| `shrike_engine_inspect_duration_seconds` | histogram | `engine`, `config`, `phase` | Time of one `inspect` call. |
| `shrike_engine_health` | gauge | `engine`, `config` | Health of each built instance: `2` ready, `1` degraded, `0` failed. Alert on `< 2`. |
| `shrike_engine_foreign_reasons_total` | counter | none | Decisions whose reason does not start with the engine's kind (C1 "Engine kinds"); a bug in an engine. |
| `shrike_connector_connections` | gauge | `kind` | Open connector connections. |
| `shrike_connector_protocol_errors_total` | counter | none | Connections closed for a malformed frame or a session error (spec 11.2 case 9). |
| `shrike_streams_in_flight` | gauge | none | Streams waiting for a verdict. |
| `shrike_streams_overloaded_total` | counter | none | Streams refused with `OVERLOADED` at the stream limit, before any site is known. |
| `shrike_streams_aborted_total` | counter | none | Streams the connector aborted (client gone, connector timeout). |
| `shrike_log_phase_dropped_total` | counter | none | Transactions whose `log` phase was skipped because its queue (4096, C4) was full. |
| `shrike_config_revision` | gauge | none | The active revision number. |
| `shrike_build_info` | gauge | `version`, `commit` | Always `1`. |

## Event store (`shriked`, W7a, team 1)

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `shrike_events_written_total` | counter | none | Events committed to the store. |
| `shrike_events_dropped_total` | counter | `reason`: `queue_full`, `store_error` | Events lost: the queue was full, or the batch could not be written (disk full, I/O error, store off). Spec 11.2 case 8 checks this counter. |
| `shrike_events_redaction_disabled` | gauge | none | 1 while `events.redaction` is `none` (lab and honeypot only, C7 product owner decision 5), else 0. Alert on 1 for any production instance. |

## Control plane link (`shriked`, C10, team 1)

Exposed only when `shriked.yaml` has a `control_plane` block. C10
("Metrics") is the source; the rest of its table (event batches,
tunnelled calls) is added with the features that produce them.
No label value comes from the control plane's text.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `shrike_control_plane_connected` | gauge | none | 1 while the link is up (after `hello_ack`), else 0. |
| `shrike_control_plane_connects_total` | counter | `result`: `ok`, `network`, `egress_blocked`, `tls`, `proxy`, `rejected`, `unsupported_link_version`, `control_plane_error`, `rate_limited`, `protocol` | Link attempts (TCP connect to `hello_ack`), by outcome; every value is exposed from the start. A 3xx and a `400`, `403` or `405` on the upgrade are `protocol`; `401`, and a `4001` or `4009` close before `hello_ack`, are `rejected`; a `1001` close before `hello_ack` is `control_plane_error`; a `4002` close before `hello_ack` (a newer link of this instance won the race) is `ok`. Enrolment requests are not counted. |
| `shrike_control_plane_last_contact_timestamp_seconds` | gauge | none | Unix time of the last frame received from the control plane (pongs included); 0 before the first. |
| `shrike_control_plane_deliveries_total` | counter | `outcome`: `activated`, `unchanged`, `rejected`, `failed`, `superseded` | Configuration offers answered, by `config_result` outcome; every value is exposed from the start. An offer abandoned because the link broke is not counted. |

## ML engine (`engine-ml`, W12, team 2)

Spec 9.6, with the `config` label the daemon adds to every engine series
(C1). Team 2 owns these; they are listed so that every name is in one
place.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `shrike_ml_fields_total` | counter | `config`, `outcome`: `prefiltered`, `cached`, `scored` | Fields by how they were handled. |
| `shrike_ml_windows_per_request` | histogram | `config` | Windows scored per request, both phases together, observed once per request that needed inference, in the `log` phase; buckets `1, 2, 4, 8, 16, 32`. It undercounts when the `log` phase queue is full: those requests are counted in `shrike_log_phase_dropped_total` instead. |
| `shrike_ml_inference_duration_seconds` | histogram | `config` | Time of one inference batch; the duration buckets above. |
| `shrike_ml_model_info` | gauge | `config`, `name`, `version`, `digest`, `gates_passed`: `true`, `false`; `prefilter_version`: `1`, `2` | Always `1`; `digest` is `sha256:<hex>` (C1 point 11). `gates_passed` is the bundle manifest's `evaluation.gates_passed` (C6, [model-bundle.md](model-bundle.md)); alert on `shrike_ml_model_info{gates_passed="false"} == 1` to find a model that missed a release gate of spec 11.3. `prefilter_version` is the manifest's `prefilter_version`, the prefilter the instance applies (C6). |

## Process

Linux only (the MVP's platforms). The standard process metrics of the
Prometheus client, unprefixed:
`process_resident_memory_bytes`, `process_virtual_memory_bytes`,
`process_cpu_seconds_total`, `process_open_fds`, `process_max_fds`,
`process_start_time_seconds`. The memory gate and scenarios P6 and P7 of
spec 11.4 read resident memory, and these names are what existing
dashboards and alerts expect.

## What is not a metric

- **Connector-side failures** (no daemon, timeout in nginx, spec 8.4) are
  visible in nginx through `$shrike_action` in the access log, not here:
  when the daemon is down it cannot count them.
- **The local API** (requests, failed authentications) has no metrics in
  the MVP. Failed authentication is rate limited (C3) and logged.

## Mapping from the current code

`crates/shriked/src/stats.rs` holds the counters W5 already keeps; nothing
is exposed yet (the registry is a no-op until W6).

| `Stats` field | Metric | Change needed in W6 |
| --- | --- | --- |
| `allow`, `block`, `fail_open`, `fail_closed` | `shrike_requests_total{action}` | Add the `site` label. Stop counting unknown-site requests here. |
| `failures_deadline`, `failures_engine_error` | `shrike_failures_total{reason}` | Add the `site` label. |
| `failures_overloaded` | `shrike_failures_total{reason="overloaded"}` and `shrike_streams_overloaded_total` | Split: the field counts both stream-limit refusals and fail modes today. |
| `unknown_site` | `shrike_unknown_site_requests_total` | |
| `connections` | `shrike_connector_connections{kind}` | Split by listener. |
| `streams_in_flight` | `shrike_streams_in_flight` | |
| `protocol_errors` | `shrike_connector_protocol_errors_total` | |
| `aborted` | `shrike_streams_aborted_total` | |
| `observers_dropped` | `shrike_log_phase_dropped_total` | Renamed: operators know the `log` phase, not the observer. |
| `foreign_reasons` | `shrike_engine_foreign_reasons_total` | |

## Decisions taken in this draft

For the lead to confirm. Each adds to or interprets spec 6.8.

1. `config` label added to `engine_decisions_total` and
   `engine_inspect_duration_seconds`, so two configs of one engine kind can
   be told apart (spec 6.8 has `engine` only).
2. New `shrike_engine_errors_total`: engine failures that did not end in the
   fail mode are otherwise invisible (decision 0007).
3. Unknown-site requests have their own counter and are not in
   `shrike_requests_total`, whose `site` label must come from configuration.
4. `shrike_events_dropped_total` gets a `reason` label: a full queue and a
   full disk need different fixes.
5. `shrike_engine_health` encodes the state as `2`/`1`/`0` with the spec's
   labels, rather than one series per state.
6. Five counters the daemon already keeps are exposed
   (`shrike_streams_overloaded_total`, `shrike_streams_aborted_total`,
   `shrike_connector_protocol_errors_total`, `shrike_log_phase_dropped_total`,
   `shrike_engine_foreign_reasons_total`); each answers an operator
   question that spec 6.8's set cannot (failure cases 9, P6 shedding, a
   buggy engine).
7. Standard `process_*` metrics, for the memory gate and soak runs.
8. `connector_connections{kind}` values are `unix` and `tcp`, the two
   listeners of C4.
9. `shrike_ml_model_info` gets a `gates_passed` label (added with C6, PR
   #91, approved there by the team 1, 3 and 5 leads): a bundle that missed
   a release gate still loads (C6 B11), and this is how an operator or the
   control plane sees it, without an admin API field or a config knob. Its
   value comes from the bundle, so cardinality stays bounded. Spec 9.6
   gains the label.
10. `shrike_ml_model_info` gets a `prefilter_version` label (PR #128, issue
    #114): the engine supports several prefilter versions and applies the
    bundle's, so two instances with the same model name can prefilter
    differently. Its values are the supported versions, so cardinality
    stays bounded. Spec 9.6 gains the label.
