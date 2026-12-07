# Link benchmark (spec 11.4, P1 to P3)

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
  measured. Requests that fail, time out (2 s) or were never sent are
  errors; latency percentiles cover 2xx responses of the measured part.
- **Repeats.** Each scenario runs 3 times, interleaved (P1, P2, P1, P2, P1,
  P3, then again), so that drift on a shared host hits every scenario
  alike. A figure in the report is the median over the repeats of each
  run's percentile; the per-run values are in `report.json`.
- **Added latency** = scenario minus P1 at the same rate and body size.
  Every P2 and P3 rate has its own P1 run.
- **Fail-open count.** nginx logs `$status $shrike_action $shrike_reason`
  for every request. A valid run has no `fail_open` (or `fail_closed`)
  action and no `[alert]`, `[emerg]` or `[crit]` line in nginx's error log;
  the report counts them per scenario (`X.server.json`).

| Scenario | nginx | Daemon resources | Requests | Rates (rps) |
| --- | --- | --- | --- | --- |
| P1 | module not loaded | none | as the scenario it is the baseline for | 20,000 and 40,000 GET; 10,000 POST 4 KiB |
| P2 | module loaded, `shrike on` | no-op engine, `phases: [request_headers]`, mode `detect` | GET `/` | 20,000 (latency gate), 40,000 (sustained, no errors) |
| P3 | module loaded, `shrike on` | no-op engine, `phases: [request_headers, request_body]`, `body: {inspect: true, max_bytes: 131072}` | POST `/`, 4096-byte form body | 10,000 |

Gates (spec 11.4): P2 added latency at most 0.1 ms median and 0.5 ms at the
99th percentile at 20,000 rps, and 40,000 rps sustained without errors; P3
at most 0.2 ms median and 1 ms at the 99th percentile at 10,000 rps. The
report checks each gate also for zero errors, zero fail-open and an
achieved rate of at least 99 % of the target.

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
| Site `deadline_ms` | default (20 ms) | The no-op engine takes no time; a deadline miss would show as a daemon reason in the counts. |
| `shrike_connections` | default (1 per worker) | One connection carries up to 4,096 streams. |
| Generator connections, threads | 128, 2 | Enough connections that a request rarely waits for one at these rates (see `max_queue`). |

## Machines

The spec's reference machine is an x86-64 VM with 8 dedicated vCPUs with
AVX2 and 16 GB for nginx and `shriked`, and a second VM on the same network
for the load generator and the stub upstream. It does not exist yet
([resources.md](resources.md)). Until it does, the runs use the ref pair:

- `shrike-ref-a` (192.168.122.31): nginx and `shriked`.
- `shrike-ref-b` (192.168.122.32): `shrike-bench load` and `upstream`.

Both have 4 pinned vCPUs and 8 GB and share memory bandwidth and caches
with other VMs on one KVM host. **Results from the ref pair are
indicative: a gate passed there is not a gate passed.** Every results
directory names its machines and records their description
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

### Full run on the ref pair

From a workstation with the agents' SSH key (resources.md), on a commit
(uncommitted changes are not deployed):

```sh
scripts/bench ref     # -> dev-docs/bench-results/shrike-ref-pair/<date>/
```

It builds `shriked`, `shrike-bench` and the release module on
`shrike-dev-u24` (`cargo build --release -j 2`, `scripts/check
nginx-release`), copies them to `~/bench` on both ref hosts, waits until both hosts
have a load average below 0.5 (at most 5 minutes), starts the stub
upstream on ref-b, runs every scenario 3 times, and writes the run files,
access-log counts, machine descriptions and `report.md`/`report.json`.
About 25 minutes. Environment overrides: `BENCH_BUILD_HOST`,
`BENCH_HOST_A`, `BENCH_HOST_B`, `BENCH_SSH_KEY`, `BENCH_SSH_JUMP`,
`BENCH_REPEATS`, `BENCH_WARMUP`, `BENCH_DURATION`, `BENCH_FORCE`,
`BENCH_BUILD_ENV` (shell assignments run on the build host before building).
Building nginx needs the pcre2, zlib and openssl headers; on a host without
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
run on the ref pair has an example
([2026-12-07](bench-results/shrike-ref-pair/2026-12-07/README.md)).
