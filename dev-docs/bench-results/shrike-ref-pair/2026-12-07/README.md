# Link benchmark, ref pair, 2026-12-07

**Machines: `shrike-ref-a` (nginx, `shriked`) and `shrike-ref-b` (load
generator, stub upstream): 4 pinned vCPUs (Xeon Silver 4210R, 2.4 GHz)
and 8 GB each, on one shared KVM host. This is not the reference machine
of spec 11.4 (8 dedicated vCPUs, 16 GB). The figures are indicative; no
gate is passed by them.**

Commit `00f37d5` (`commit.txt`): `p2/bench` on top of PRs #55, #59 and #58.
nginx 1.24.0 (Ubuntu 24.04 package) with the release module; `shriked`
release build with the no-op engine. Method: [dev-docs/bench.md](../../../bench.md).
Command: `scripts/bench ref` (3 repeats, interleaved; 10 s warm-up, 60 s
measured per run). Full table with machines: [report.md](report.md) (recomputed on
2026-12-08 with the stricter checks of the PR #67 review, from the same run
files); data:
`report.json`, one `P*.json` run file and one `P*.server.json` access-log
count per run.

## Results

Latency in microseconds from the due time; median over 3 runs.

| Scenario | Rate (rps) | Request | p50 | p99 | p99.9 | Added p50 | Added p99 | Errors | Fail-open |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P1 | 20,000 | GET | 214 | 319 | 579 | | | 0 | 0 |
| P2 | 20,000 | GET | 280 | 505 | 784 | **+66** | **+186** | 0 | 0 |
| P1 | 40,000 | GET | 210 | 977 | 1,680 | | | 0 | 0 |
| P2 | 40,000 | GET | 509 | 1,773 | 2,860 | +299 | +796 | 0 | 0 |
| P1 | 10,000 | POST 4 KiB | 245 | 348 | 640 | | | 0 | 0 |
| P3 | 10,000 | POST 4 KiB | 357 | 530 | 849 | **+112** | **+182** | 0 | 0 |

Every request of every run was answered 200 and logged; in P2 and P3 every
request was allowed by the daemon with no reason (no fail-open, no
`deadline`, none bypassing the module), in P1 none was inspected, and nginx
logged no alert: every run passes the report's access-log check. The
run-to-run spread is small: P2 at 20,000 rps had p50 278 to 282 µs and p99
461 to 514 µs over the three runs; P1 at 20,000 rps 214 to 216 µs and 317
to 324 µs.

| Gate (spec 11.4) | Limit | Here | Indicative result |
| --- | --- | --- | --- |
| P2, 20,000 rps, added median | ≤ 100 µs | 66 µs | within, 34 µs margin (a third of the gate) |
| P2, 20,000 rps, added p99 | ≤ 500 µs | 186 µs | within |
| P2, 40,000 rps sustained without errors | 0 errors, no backlog | 0 errors; every response within 0.7 ms after the window (drain); p99.99 at most 5.0 ms in any run | within |
| P3, 10,000 rps, added median | ≤ 200 µs | 112 µs | within, 88 µs margin (44 % of the gate) |
| P3, 10,000 rps, added p99 | ≤ 1,000 µs | 182 µs | within, wide margin |

These run files predate two fields: `drain_s` (the report computes it from
`elapsed_s`, `warmup_s` and `duration_s`) and `ok_in_window`. The rule
that a response later than the timeout after its due time is an error
changes nothing here: the slowest response in any run took 10.7 ms.

## Where the time goes

One CPU split on ref-a per scenario (`scripts/bench cpu-split 20` sampled
`/proc` for 20 s in the middle of a separate 30 s run; output in
`cpu-split.txt`). ref-b, the hypervisor and P1 at 20,000 rps were not
measured.

| Scenario | Rate | ref-a busy (of 4 vCPU) | nginx workers | `shriked` | CPU per request: nginx + `shriked` |
| --- | --- | --- | --- | --- | --- |
| P1 | 40,000 | 56 % | 1.97 vCPU | | 49 µs |
| P2 | 20,000 | 59 % | 1.54 vCPU | 0.66 vCPU | 77 + 33 µs |
| P2 | 40,000 | 88 % | 2.56 vCPU | 0.91 vCPU | 64 + 23 µs |
| P3 | 10,000 | 46 % | 1.09 vCPU | 0.64 vCPU | 109 + 64 µs |

- **At 40,000 rps the link costs about 40 µs of CPU per request on ref-a**
  (87 µs against 49 µs for plain proxying): about 15 µs in the nginx
  worker and 23 µs in `shriked`, roughly half of each in the kernel. There
  is no P1 split at 20,000 rps, so the 20,000 rps row has no baseline.
- **The extra latency at 40,000 rps is consistent with CPU saturation on
  ref-a** (88 % busy in P2), **but that is not shown.** P1 alone, with no
  module and no daemon, already goes from p99 319 to 977 µs between 20,000
  and 40,000 rps while ref-a is 44 % idle, so something else (ref-b, which
  runs two busy-polling generator threads and the stub upstream on 4
  vCPUs, or the shared host's network path) also shapes the tail at
  40,000 rps. ref-b was not measured.
- The load generator sent on time: the send-to-response time
  (`service_us`) is within 3 µs of the due-to-response latency at the
  median and the 99th percentile in every run. This does not cover receive
  processing or the stub upstream on ref-b.

## What this implies for the reference machine

- **The 20,000 rps median gate is uncertain there.** The margin here is
  34 µs, a third of the gate. The added latency at moderate load is mostly
  two extra hops (a socket write and a wake-up on each side), which more
  cores do not make cheaper and can make dearer (cross-core wake-ups,
  deeper idle states on a mostly idle host). The direction on the
  reference machine is unknown; only the gate run there is evidence.
- The p99 margins (over 300 µs for P2 at 20,000 rps, over 800 µs for P3)
  are wide. The P3 median margin is 88 µs.
- 40,000 rps was sustained here with zero errors and no backlog on half
  the reference machine's vCPUs. The reference machine has more headroom,
  but this is not a measurement of it.
- The gates are not missed, so the code was not profiled further. If the
  reference run misses the median gate, start with `scripts/bench
  cpu-split` on both hosts, then the system time in both processes (one
  `write` and one `read` per frame each way; batching frames per wake-up)
  and nginx's worker count against `shriked`'s runtime threads.

Gate status for W9 (#20): open until the same run exists on the reference
machine.
