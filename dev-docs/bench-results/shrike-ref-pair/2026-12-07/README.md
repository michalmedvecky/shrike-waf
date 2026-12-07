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
measured per run). Full table with machines: [report.md](report.md); data:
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
request was allowed by the daemon with no failure reason (no fail-open, no
`deadline`), and nginx logged no alert. The run-to-run spread is small:
P2 at 20,000 rps had p50 278 to 281 µs and p99 461 to 514 µs over the three
runs; P1 at 20,000 rps 214 to 216 µs and 317 to 324 µs.

| Gate (spec 11.4) | Limit | Here | Indicative result |
| --- | --- | --- | --- |
| P2, 20,000 rps, added median | ≤ 100 µs | 66 µs | within (34 µs margin) |
| P2, 20,000 rps, added p99 | ≤ 500 µs | 186 µs | within |
| P2, 40,000 rps sustained without errors | 0 errors | 0 errors, 0 fail-open, 40,000 rps achieved | within |
| P3, 10,000 rps, added median | ≤ 200 µs | 112 µs | within |
| P3, 10,000 rps, added p99 | ≤ 1,000 µs | 182 µs | within |

## Where the time goes

One CPU split on ref-a per scenario (`scripts/bench cpu-split 20` sampled `/proc` for
20 s in the middle of a separate 30 s run; output in `cpu-split.txt`):

| Scenario | Rate | ref-a busy (of 4 vCPU) | nginx workers | `shriked` | CPU per request: nginx + `shriked` |
| --- | --- | --- | --- | --- | --- |
| P1 | 40,000 | 56 % | 1.97 vCPU | | 49 µs |
| P2 | 20,000 | 59 % | 1.54 vCPU | 0.66 vCPU | 77 + 33 µs |
| P2 | 40,000 | 88 % | 2.56 vCPU | 0.91 vCPU | 64 + 23 µs |
| P3 | 10,000 | 46 % | 1.09 vCPU | 0.64 vCPU | 109 + 64 µs |

- **The link costs about 40 µs of CPU per request** at 40,000 rps
  (87 µs against 49 µs for plain proxying): about 15 µs in the nginx worker
  (module and socket writes and reads) and 23 µs in `shriked`, roughly half
  of each in the kernel (system time). At lower rates the cost per request
  is higher (less batching per wake-up). Wall-clock latency added at
  20,000 rps (66 µs) is of the same order as this CPU cost: there is no
  sign of waiting on anything but CPU and wake-ups.
- **At 40,000 rps ref-a is saturated** (88 % busy, 12 % idle across 4
  vCPUs, with nginx's 4 workers and `shriked`'s runtime competing for
  them). The +299 µs median and +796 µs p99 at 40,000 rps are queueing for
  CPU, not a limit of the link: errors and fail-open stay at zero.
- The load generator did not distort the figures: the send-to-response time
  (`service_us`) is within 3 µs of the due-to-response latency at the median
  and the 99th percentile in every run, so requests left on time.

## What this implies for the reference machine

- The reference machine has twice the vCPUs, dedicated. P2 at 40,000 rps
  needs about 3.5 vCPU at the CPU cost measured here, under half of 8: the
  CPU queueing seen at 40,000 rps here should largely disappear, and the
  20,000 rps run would leave most cores idle.
- The latency gate at 20,000 rps has a margin of 34 µs on the median and
  over 300 µs on the p99 here, on slower, shared cores. Expect the
  reference machine to do at least as well; the median is the figure to
  watch.
- P3 has wide margins (88 µs and over 800 µs).
- No profile of the code was needed: the gates are not missed. If the
  reference run misses the median gate, the first places to look are the
  system time in both processes (one `write` and one `read` per frame
  each way; batching frames per wake-up) and nginx's worker count against
  `shriked`'s runtime threads on the same cores.

Gate status for W9 (#20): open until the same run exists on the reference
machine.
