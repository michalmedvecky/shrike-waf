Measured on the reference machine of spec 11.4.

Latency in microseconds, from the time each request was due (open loop). Each figure is the median over the runs of that row (max: the largest of any run); added = row minus P1 at the same rate and body size. Drain: the longest time any run took after its window to answer what was due in it. Log check: every request logged by nginx with status 200 and no alert, and allowed by the daemon with no reason (P2, P3) or not inspected (P1).

| Scenario | Rate (rps) | Request | Runs | p50 | p99 | p99.9 | p99.99 | max | Added p50 | Added p99 | Errors | Fail-open | Drain (ms) | Log check |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P1 | 10000 | POST 4096 B | 3 | 427 | 681 | 1672 | 6433 | 209906 |  |  | 0 | 0 | 0.5 | ok |
| P1 | 20000 | GET | 3 | 332 | 1820 | 2588 | 7113 | 218072 |  |  | 0 | 0 | 0.3 | ok |
| P1 | 40000 | GET | 3 | 418 | 882 | 1367 | 3995 | 207816 |  |  | 0 | 0 | 0.5 | ok |
| P2 | 20000 | GET | 3 | 403 | 666 | 1379 | 3988 | 216276 | +71 | -1154 | 0 | 0 | 0.8 | ok |
| P2 | 40000 | GET | 3 | 493 | 1159 | 2087 | 4594 | 212271 | +75 | +277 | 0 | 0 | 0.6 | ok |
| P3 | 10000 | POST 4096 B | 3 | 498 | 869 | 1558 | 6613 | 256714 | +71 | +188 | 0 | 0 | 0.5 | ok |

| Gate (spec 11.4) | Limit | Measured | Result |
| --- | --- | --- | --- |
| P2 at 20000 rps: added p50 | ≤ 100 µs | 71 µs | pass |
| P2 at 20000 rps: added p99 | ≤ 500 µs | -1154 µs | pass |
| P2 at 20000 rps: errors | 0 | 0 | pass |
| P2 at 20000 rps: every request through the daemon and allowed (access log) | all runs valid | 3 runs valid, fail-open 0 | pass |
| P2 at 20000 rps: P1 baseline valid | 0 errors, all runs valid | 0 errors, 0 problems | pass |
| P2 at 20000 rps: sustained: drain after the window | ≤ 100 ms | 0.8 ms (p99.99 5036 µs) | pass |
| P2 at 40000 rps: errors | 0 | 0 | pass |
| P2 at 40000 rps: every request through the daemon and allowed (access log) | all runs valid | 3 runs valid, fail-open 0 | pass |
| P2 at 40000 rps: P1 baseline valid | 0 errors, all runs valid | 0 errors, 0 problems | pass |
| P2 at 40000 rps: sustained: drain after the window | ≤ 100 ms | 0.6 ms (p99.99 5622 µs) | pass |
| P3 at 10000 rps: added p50 | ≤ 200 µs | 71 µs | pass |
| P3 at 10000 rps: added p99 | ≤ 1000 µs | 188 µs | pass |
| P3 at 10000 rps: errors | 0 | 0 | pass |
| P3 at 10000 rps: every request through the daemon and allowed (access log) | all runs valid | 3 runs valid, fail-open 0 | pass |
| P3 at 10000 rps: P1 baseline valid | 0 errors, all runs valid | 0 errors, 0 problems | pass |
| P3 at 10000 rps: sustained: drain after the window | ≤ 100 ms | 0.5 ms (p99.99 13152 µs) | pass |

## Machines

### shrike-ref-a (nginx, shriked)

```
host: shrike-ref-a
date: 2026-12-09T08:08:51Z
os: Ubuntu 24.04.5 LTS
kernel: 6.8.0-155-generic
cpu: AMD EPYC-Milan Processor
vcpus: 8
memory: 30.6 GiB
hypervisor: kvm
avx2: yes
load average: 0.25 0.12 0.04
steal: 0.00% of cpu time since boot
nginx: nginx/1.24.0 (Ubuntu)
```

### shrike-ref-b (load generator, stub upstream)

```
host: shrike-ref-b
date: 2026-12-09T08:08:52Z
os: Ubuntu 24.04.5 LTS
kernel: 6.8.0-155-generic
cpu: AMD EPYC-Milan Processor
vcpus: 8
memory: 30.6 GiB
hypervisor: kvm
avx2: yes
load average: 0.16 0.09 0.03
steal: 0.00% of cpu time since boot
nginx: nginx/1.24.0 (Ubuntu)
```

