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
  that are not UTF-8). `Host` becomes the run's `--host`,
  `Content-Length` is recomputed and hop-by-hop headers are dropped, so
  every request reaches the stub upstream on the same keepalive
  connection; the rest is sent as recorded. The run file records the
  set's file name, size and mean request size.
- **Baseline.** P1 replays the **same** set at the same rate, so added
  latency compares like with like. The report pairs them by file name.
- **Variants.** `--variant NAME` labels a run, such as the model bundle it
  used. Each variant is its own row and its own gate, against the one P1
  baseline: two bundles measured in one session, interleaved, compare
  directly.
- **Daemon.** `scripts/bench server-start DIR P4 ...` with `BENCH_BUNDLE`
  set places the bundle in the daemon's artifact store under its digest
  and runs EngineConfig `ml` (`model: sha256:<digest>`, sensitivity
  `medium`) in mode `detect`, with the default body limit, as the default
  policy does. The bundle goes through every load check of contract C6.
- **Valid run.** As for P2 and P3, except that a reason may be logged: in
  detect mode a detection is still allowed. A deadline miss, an
  `overloaded` or an engine error shows as `fail_open` and makes the run
  invalid, so P5's gate ("no deadline failures") is a valid, error-free run.
- **Memory gate.** `server-stop` reads `shriked`'s peak resident memory
  (`VmHWM`) just before stopping it; `server-counts` adds it as
  `shriked_peak_rss_kib`. The P4 gate requires it in every run and at most
  300 MiB.

| Scenario | Daemon resources | Requests | Rate (rps) | Gate |
| --- | --- | --- | --- | --- |
| P1 | none | the P4 (or P5) request set | 5,000 (500) | baseline |
| P4 | ML engine, `BENCH_BUNDLE`, detect, `medium` | a sample of the benign test set | 5,000 | added ≤ 1 ms p50, ≤ 3 ms p99; peak memory ≤ 300 MiB |
| P5 | the same | requests that each need the full 32 windows | 500 | no deadline failure (valid, error-free runs) |

A run on the reference pair, with two bundles paired in one session:

```sh
BENCH_ML=1 BENCH_REQUESTS=benign-sample.jsonl \
  BENCH_BUNDLES="A=a.swm E=e.swm" [BENCH_P5_REQUESTS=p5.jsonl] \
  scripts/bench ref OUTDIR
```

It fetches ONNX Runtime on the build host (`scripts/fetch-onnxruntime`),
copies the bundles to host A and the request sets to host B, and runs,
per repeat: P1 on the P4 set, P4 for each bundle, then the same for P5 if
a P5 set is given. The request sets and bundles stay outside the
repository; the results directory records their file names.

The P5 request set is not generated here yet: it must defeat the
prefilter and the score cache in every field, which depends on the
model's prefilter version, so team 2 supplies it with the bundles.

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
