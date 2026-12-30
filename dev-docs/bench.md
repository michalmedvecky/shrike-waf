# Benchmark (spec 11.4: P1 to P5)

How the link between the nginx module and `shriked` is measured, and how to
reproduce it. Owner: team 1 (tool, scenarios), team 5 (machines, runs).
Tool: [crates/shrike-bench](../crates/shrike-bench/README.md). Driver:
[scripts/bench](../scripts/bench). Results:
[bench-results/](bench-results/).

## Method

Spec 11.4: `shrike-bench` sends load at a constant rate, measures latency
without coordinated omission, and reports added latency as the difference
to scenario P1 at the same rate.

- **Open loop.** Request `n` is due at `start + n / rate`. Due requests
  wait for a free keepalive connection (128 by default, over 2 generator
  threads); latency runs from the due time to the last byte of the
  response. A stall anywhere therefore counts against every request it
  delayed, as in wrk2. The time from send to response (`service_us`) is
  recorded beside it to tell generator queueing from server time.
- **Warm-up, then measure.** 10 s warm-up (sent, not measured), then 60 s
  measured. Requests that fail, were never sent, or got no response within
  2 s of their **due** time are errors (a request answered quickly after
  waiting in the generator's queue is still late); latency percentiles
  cover 2xx responses of the measured part.
- **Sustained.** A server that falls behind the rate shows as a backlog
  answered after the window. Each run records its drain time: how long
  after the last request was due the last response came. The report
  requires at most 100 ms, and shows p99.99 beside it. The achieved rate in
  a run file counts only responses that arrived inside the window.
- **Repeats.** Each scenario runs 3 times, interleaved (P1, P2, P1, P2, P1,
  P3, then again), so that drift on a shared host hits every scenario
  alike. A figure in the report is the median over the repeats of each
  run's percentile; the per-run values are in `report.json`.
- **Added latency** = scenario minus P1 at the same rate and body size.
  Every P2 and P3 rate has its own P1 run.
- **Every request through the daemon.** nginx logs `$status
  $shrike_action $shrike_reason` for every request; `X.server.json` holds
  the counts of each run. A run is valid only if nginx logged exactly the
  requests that were due, all 200, with no `[alert]`, `[emerg]` or `[crit]`
  line in its error log, and, in P2 and P3, every one with action `allow`
  and no reason (so no fail-open, no daemon-side failure such as
  `deadline`, and no request that bypassed the module); in P1, none
  inspected. A missing `X.server.json` makes the run invalid. A gate passes
  only if every run of its scenario and of its P1 baseline is valid and
  error-free; `scripts/bench smoke` applies the same checks.

| Scenario | nginx | Daemon resources | Requests | Rates (rps) |
| --- | --- | --- | --- | --- |
| P1 | module not loaded | none | as the scenario it is the baseline for | 20,000 and 40,000 GET; 10,000 POST 4 KiB |
| P2 | module loaded, `shrike on` | no-op engine, `phases: [request_headers]`, mode `detect` | GET `/` | 20,000 (latency gate), 40,000 (sustained, no errors) |
| P3 | module loaded, `shrike on` | no-op engine, `phases: [request_headers, request_body]`, `body: {inspect: true, max_bytes: 131072}` | POST `/`, 4096-byte form body | 10,000 |

Gates (spec 11.4): P2 added latency at most 0.1 ms median and 0.5 ms at the
99th percentile at 20,000 rps, and 40,000 rps sustained without errors; P3
at most 0.2 ms median and 1 ms at the 99th percentile at 10,000 rps. The
report checks each gate also for zero errors, valid runs (above), a valid
P1 baseline, and a drain of at most 100 ms.

### Setup and knobs

nginx proxies to the stub upstream over keepalive HTTP/1.1
(`keepalive 1024`, `keepalive_requests` unlimited, also for clients, so no
connection is re-opened during a run). The access log is buffered (64 KiB,
flushed every second) in every scenario, P1 included. `scripts/bench`
writes the whole `nginx.conf`; it is in the run directory on the host under
test.

| Knob | Value | Why |
| --- | --- | --- |
| `shrike_timeout` (`BENCH_SHRIKE_TIMEOUT`) | `1s` | The default 50 ms would turn latency into fail-open, which would hide it; the benchmark measures latency, and counts fail-open separately. |
| `worker_processes` (`BENCH_NGINX_WORKERS`) | `auto` | The default deployment; nginx and `shriked` share the host's cores. |
| Site `deadline_ms` (`BENCH_DEADLINE_MS`) | default (20 ms); 1000 ms in the smoke | The no-op engine takes no time; a deadline miss shows as a daemon reason and makes the run invalid. The smoke runs a debug `shriked` on shared CI runners, where a 20 ms stall is not a code defect. |
| `shrike_connections` | default (1 per worker) | One connection carries up to 4,096 streams. |
| Generator connections, threads | 128, 2 | Enough connections for these rates; whether requests left on time shows in `service_us` against `latency_us`. (`max_queue` includes the warm-up, so it does not answer this.) |

## ML scenarios (P4, P5, memory gate)

The same method, with the ML engine instead of the no-op engine and a
replayed request set instead of one fixed request (work package W14,
first slice; P6 and P7 come later).

- **Request set.** `shrike-bench load --requests FILE.jsonl` replays one
  request per line, round robin: request `n` of the run sends line
  `n mod count`, at the same open-loop rate. The format is the `request`
  object of the training pipeline's records, the input of `ml-replay`
  (method, target, headers, body, `body_state`; `_base64` keys for bytes
  that are not UTF-8). `Content-Length` is recomputed and hop-by-hop
  headers are dropped, so every request reaches the stub upstream on the
  same keepalive connection. `Host` becomes the run's `--host`, so the
  engine scores that value, not the recorded one: harmless for latency,
  but it is one value the cache sees for every request. The rest is sent as
  recorded. The run file records the set's file name, SHA-256, line count,
  distinct requests (as sent) and mean request size.
- **Baseline.** P1 replays the **same** set at the same rate, so added
  latency compares like with like. The report pairs them by the set's
  SHA-256, never by file name: two different sets both called `p4.jsonl`
  never pair, and a P4 group without a P1 of its set fails its gate with
  "no P1".
- **Variants.** `--variant NAME` labels a run, such as the model bundle it
  used. Each variant is its own row and its own gate, against the one P1
  baseline: two bundles measured in one session, interleaved, compare
  directly.
- **Daemon.** `scripts/bench server-start DIR P4 ...` with `BENCH_BUNDLE`
  set places the bundle in the daemon's artifact store under its digest
  and runs EngineConfig `ml` (`model: sha256:<digest>`, sensitivity
  `medium`) in mode `detect`, with the default body limit, as the default
  policy does. The bundle goes through every load check of contract C6;
  `server-start` fails unless `shrike_ml_model_info` shows its digest.
- **Admin port.** For P2 to P5 `shriked`'s admin API listens on
  `127.0.0.1:17480` (`BENCH_API_PORT` overrides it), where `server-start`
  and `server-stop` read `/metrics`. A port already in use shows as
  `shriked did not start` or `no metrics from shriked`.
- **ML counters.** `server-start` reads `/metrics` once the daemon is
  ready, `server-stop` again after nginx has quit, and `server-counts`
  writes the difference as `ml` (C8): `shrike_ml_fields_total` by outcome
  (`prefiltered`, `cached`, `scored`), the count and sum of
  `shrike_ml_windows_per_request` (requests that needed inference, windows
  they used) and `shrike_log_phase_dropped_total` (the windows histogram
  undercounts when the log phase drops), with the bundle's digest as
  `bundle`. The report shows, per P4 and P5 row, the share of fields
  prefiltered, cached and scored, windows per request, the set's distinct
  requests, the requests sent and the bundle.
- **Valid run.** As for P2 and P3, except that a reason may be logged: in
  detect mode a detection is still allowed. A deadline miss, an
  `overloaded` or an engine error shows as `fail_open` and makes the run
  invalid.
- **Memory gate.** `server-stop` reads `shriked`'s peak resident memory
  (`VmHWM`) just before stopping it; `server-counts` adds it as
  `shriked_peak_rss_kib`. The P4 gate requires it in every run and at most
  300 MB as spec 11.4 writes it: 300,000,000 bytes, 286.1 MiB (the spec
  writes MiB where it means MiB). The report applies it to every variant;
  the release gate is the run of the bundle that ships as the default
  (spec 11.4, "with the default model").

| Scenario | Daemon resources | Requests | Rate (rps) | Gate |
| --- | --- | --- | --- | --- |
| P1 | none | the P4 (or P5) request set | 5,000 (500) | baseline |
| P4 | ML engine, `BENCH_BUNDLE`, detect, `medium` | the benign requests of the test split, one pass | 5,000 | added ≤ 1 ms p50, ≤ 3 ms p99; peak memory ≤ 300 MB (286.1 MiB); cached share the set's own |
| P5 | the same | requests that each need the full 32 windows | 500 | valid, error-free runs (no deadline failure); every request scored with 32 windows, no field from the cache, at least as many distinct requests in the set as were sent |

### The P4 request set

Spec 11.4: "replay of a sample of the benign test set". The split files
hold extracted records (fields and windows), not requests; the requests are
in the ingest output, by record id. `training/scripts/bench_set.py` joins
the two, read-only, and writes every benign test request as ingest recorded
it, in split order:

```sh
python3 -I training/scripts/bench_set.py WORK p4-benign-test.jsonl
# {"distinct_scored_values": ..., "one_pass_seconds": ..., "requests": ..., ...}
```

`scripts/check pipeline` tests it on the pipeline fixtures.

**One pass, not a sample size.** On a recent pipeline run the benign test
split had 16,852 requests and 11,747 distinct scored values (19,865 over
all fields). The score cache holds 65,536 fields, so the whole split fits:
on a second pass over the set nearly every scored field is a cache hit,
and P4 would measure the cache rather than the model. No split is large
enough to avoid that at the default timing (5,000 rps × 70 s = 350,000
requests; the benign train split alone has 63,848 distinct scored values,
and train, validation and test together are only marginally above
65,536), and a cache-off switch would be a knob the product does not
have. So P4 sends each line of the set **at most
once**:

- `scripts/bench ref` shrinks warm-up and duration in proportion for a
  replayed set smaller than the run, with 5% to spare: for 16,852 requests
  at 5,000 rps, 0.46 s of warm-up and 2.74 s measured, 16,000 requests per
  run, about 13,700 measured.
- The cache then answers only what the set itself repeats within a pass
  (user agents, cookies of a session): the realistic mix the spec asks
  for. A daemon that has run for hours holds more of those values, so a
  one-pass share is a lower bound and the latency a conservative one.
- 13,700 samples give each run's p99 from about 137 slower requests. Use
  at least `BENCH_REPEATS=5` for P4: the gate takes the median over
  repeats of each run's percentile.

**Enforced by the report.** The P4 gate has a check "cached share is the
set's own": every run sends no more requests than its set has lines (one
pass), or its cached share is at most 5 points above the mean share of the
one-pass P4 runs of the same set and bundle in the same report. A longer
run without such a reference fails the gate, so a figure that is mostly
cache hits cannot pass.

**For longer P4 runs** the benign test set itself has to be larger: at
least `5,000 × (warm-up + duration)` requests, 350,000 at the default
timing. That is a data request to team 2 (a larger held-out benign
capture), not a bench change.

### The P5 request set

Every request must need the full 32 windows (`max_windows`, spec 9.1) and
reach the model, so:

- at least `rate × (warmup + duration)` **distinct** requests: 35,000 at
  500 rps and the default 10 + 60 s. A replay past the set's size repeats
  requests, and the cache answers the repeats;
- every field the prefilter does not clear under the bundle's prefilter
  version has a value no other request has (no cache hit), and their
  windows add up to exactly 32: for example four query values of 1,409 to
  1,600 bytes (8 windows each), short names and a plain path, which
  prefilter version 2 clears (under version 1 the path is scored too, and
  its windows count toward the 32);
- no other scored field: `Host` is rewritten to `bench.test`, which both
  prefilter versions clear; add no headers the prefilter does not clear.

The report checks all of it from the counters (`windows_requests` equal to
the requests sent, `windows_sum` 32 times that, `cached` 0, no log-phase
drop, distinct requests at least the requests sent), so a set that does
not meet it fails P5 rather than passing it.

`shrike-bench p5-set` writes a synthetic set of this shape: four query
values of 1,450 random letters and digits (no payloads), a plain path and
single-letter names, from a fixed seed. Before it writes a request, it
runs that request through shrike-core's normaliser, the prefilter of
`--prefilter` (default 2) and the window count, with the `Host` header the
load generator sends. It refuses to write a set unless every request
uses exactly 32 windows and every scored value is distinct. The set is
synthetic, so unlike the P4 set it may go to any bench host (AGENTS.md
principle 5). For a bundle of prefilter version 2, at 500 rps with the
default 10 + 60 s and some margin:

```sh
target/release/shrike-bench p5-set --count 40000 --out p5.jsonl   # ~1 s, 234 MB
```

The bench smoke run (`scripts/check bench-smoke`) uses the same command
for a small set and the fixture bundle. Under prefilter version 1 the path
is scored too, so the command refuses; a bundle of that version needs a
set of another shape.

### Provenance and the reference run

A run on the reference pair, with two bundles paired in one session:

```sh
BENCH_ML=1 BENCH_REPEATS=5 BENCH_REQUESTS=p4-benign-test.jsonl \
  BENCH_BUNDLES="A=a.swm E=e.swm" [BENCH_P5_REQUESTS=p5.jsonl] \
  scripts/bench ref OUTDIR
```

It fetches ONNX Runtime on the build host (`scripts/fetch-onnxruntime`),
copies the bundles to host A and the request sets to host B (as
`p4.jsonl`, `p5.jsonl` and `<NAME>.swm`), and runs, per repeat: P1 on the
P4 set, P4 for each bundle, then the same for P5 if a P5 set is given.
The request sets and bundles stay outside the repository. What was
measured is recorded by content:

- `OUTDIR/inputs.sha256`: the SHA-256 of each request set and bundle, with
  the name it was given (`BENCH_BUNDLES` name, original file name);
- each run file: its set's SHA-256 (`requests.sha256`);
- each server file: the bundle's digest (`bundle`);
- the report: both, per row (`requests.sha256`, `bundles`).

A bundle's digest is its artifact reference (`sha256:<hex>`, spec 6.6), so
release evidence names exactly the model that was measured.

## Machines

The spec's reference machine is an x86-64 VM with 8 dedicated vCPUs with
AVX2 and 16 GB for nginx and `shriked`, and a second VM on the same network
for the load generator and the stub upstream. Gate runs use a pair of
Hetzner Cloud CCX33 servers made to that spec, created for the run and
deleted after it ([infra/hetzner](../infra/hetzner/README.md)):

- `shrike-ref-a`: builds the binaries, then runs nginx and `shriked`.
- `shrike-ref-b`: `shrike-bench load` and `upstream`.

The first runs used a smaller pair of VMs on one shared KVM host (4
pinned vCPUs, 8 GB); their results are indicative only
([2026-12-07](bench-results/shrike-ref-pair/2026-12-07/README.md)). Every
results directory names its machines and records their description
(`machine-*.txt`: CPU, vCPUs, memory, kernel, steal time, nginx version).

## Reproduce

### Smoke run on one host (CI)

```sh
scripts/check nginx         # builds the debug module, runs the e2e tests
scripts/check bench-smoke   # P1 to P3 at 200 rps through nginx and shriked
```

It checks correctness only: no errors, every request in the access log
with status 200, no fail-open, every P2 and P3 request allowed by the daemon
with no failure reason. CI runs it in the `nginx connector (nginx)` job. It
never checks a gate: shared runners say nothing about latency.

### Gate run

From the product owner's development laptop, on a commit (uncommitted
changes are not deployed):

```sh
scripts/infra run gate --yes   # -> dev-docs/bench-results/hetzner-ccx33-nbg1/<date>/
```

It creates the pair, runs `scripts/bench ref` against it, writes the
results and deletes the pair, also when a step fails
([infra/hetzner](../infra/hetzner/README.md)). About 40 minutes.

### Full run on any pair of hosts

`scripts/bench ref` is what the gate run calls. It works on any two x86-64
Ubuntu 24.04 hosts that the workstation reaches by SSH. It uses the SSH
host names `shrike-ref-a` and `shrike-ref-b` (user, key and jump host from
`~/.ssh/config`); any `user@host` works through `BENCH_HOST_A` and
`BENCH_HOST_B`, and `BENCH_SSH_OPTS` adds options to every ssh call (for
example `-i KEY -J JUMP`).

```sh
scripts/bench ref [OUTDIR]   # default dev-docs/bench-results/shrike-ref-pair/<date>/
```

It builds `shriked`, `shrike-bench` and the release module on host A
(`cargo build --release`, `scripts/check nginx-release`), first installing
the toolchain of `rust-toolchain.toml` with a pinned, checksummed
`rustup-init` if the host has no `~/.cargo`. It copies the binaries to
`~/bench` on both hosts, waits until both hosts have a load average below
0.5 (at most 5 minutes), starts the stub upstream on host B, runs every
scenario 3 times, and writes the run files, access-log counts, machine
descriptions and `report.md`/`report.json`. About 30 minutes.

Environment overrides: `BENCH_HOST_A`, `BENCH_HOST_B`, `BENCH_SSH_OPTS`,
`BENCH_ADDR_A`, `BENCH_ADDR_B` (the addresses the two hosts reach each
other on; by default each host's first address), `BENCH_BUILD_HOST`
(another host to build on; default host A), `BENCH_BUILD_JOBS` (default:
every CPU of the build host; use 2 on a host with 4 GiB, where the linker
runs out of memory), `BENCH_BUILD_ENV` (shell assignments run on the build
host before building), `BENCH_REPEATS`, `BENCH_WARMUP`, `BENCH_DURATION`,
`BENCH_FORCE`.
Host A needs a C toolchain, libclang and the pcre2, zlib and openssl
headers (the gate run's servers install them at boot); on a host without
the -dev packages set `NGINX_CC_OPT`, `NGINX_LD_OPT` and
`BINDGEN_EXTRA_CLANG_ARGS` as in tests/e2e/README.md.

Nothing else may run on the two hosts during a measurement. The hosts'
own timers (sysstat every 10 minutes, apt, fwupd) still run; the
interleaving and the median over repeats damp them.

### By hand, on any pair of hosts

```sh
# host B
shrike-bench upstream --listen 0.0.0.0:8081
# host A (repository layout, or set BENCH_NGINX, BENCH_MODULE, BENCH_SHRIKED)
scripts/bench server-start /tmp/sb P2 0.0.0.0:8080 HOST_B:8081
# host B
shrike-bench load --target HOST_A:8080 --rate 20000 --scenario P2 --out p2.json
# host A
scripts/bench server-stop /tmp/sb && scripts/bench server-counts /tmp/sb > p2.server.json
# anywhere, with the P1 run at the same rate
shrike-bench report --markdown report.md p1.json p2.json
```

## When a gate is missed

Do not tune endlessly (plan, touchpoint 3). Profile once: during a separate
run of the failing scenario, run `scripts/bench cpu-split 20` on the host
under test. It prints the host's CPU split (user, system, interrupts,
idle, steal) and the vCPUs used by the nginx workers and by `shriked`, so
that the CPU cost per request of the module and of the daemon can be
compared with P1. Record the finding in the results directory and report
it to the team 1 lead, who takes it to the product owner (spec 16.4:
profiling, a shared-memory transport, or adjusting the gate). The first
run on the old VM pair has an example
([2026-12-07](bench-results/shrike-ref-pair/2026-12-07/README.md)).
