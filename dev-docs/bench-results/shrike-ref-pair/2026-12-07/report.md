**Not the reference machine of spec 11.4**: these figures are indicative, and a gate that passes here is not a gate passed.

Latency in microseconds, from the time each request was due (open loop). Each figure is the median over the runs of that row; added = row minus P1 at the same rate and body size.

| Scenario | Rate (rps) | Request | Runs | p50 | p99 | p99.9 | max | Added p50 | Added p99 | Errors | Fail-open | Achieved rps |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| P1 | 10000 | POST 4096 B | 3 | 245 | 348 | 640 | 6595 |  |  | 0 | 0 | 10000 |
| P1 | 20000 | GET | 3 | 214 | 319 | 579 | 6690 |  |  | 0 | 0 | 20000 |
| P1 | 40000 | GET | 3 | 210 | 977 | 1680 | 10725 |  |  | 0 | 0 | 40000 |
| P2 | 20000 | GET | 3 | 280 | 505 | 784 | 9969 | +66 | +186 | 0 | 0 | 20000 |
| P2 | 40000 | GET | 3 | 509 | 1773 | 2860 | 9048 | +299 | +796 | 0 | 0 | 40000 |
| P3 | 10000 | POST 4096 B | 3 | 357 | 530 | 849 | 6044 | +112 | +182 | 0 | 0 | 10000 |

| Gate (spec 11.4) | Limit | Measured | Result |
| --- | --- | --- | --- |
| P2 at 20000 rps: added p50 | ≤ 100 µs | 66 µs | pass (indicative) |
| P2 at 20000 rps: added p99 | ≤ 500 µs | 186 µs | pass (indicative) |
| P2 at 20000 rps: errors | 0 | 0 | pass (indicative) |
| P2 at 20000 rps: fail-open | 0 | 0 | pass (indicative) |
| P2 at 20000 rps: achieved rate | ≥ 19800 rps | 20000 rps | pass (indicative) |
| P2 at 40000 rps: errors | 0 | 0 | pass (indicative) |
| P2 at 40000 rps: fail-open | 0 | 0 | pass (indicative) |
| P2 at 40000 rps: achieved rate | ≥ 39600 rps | 40000 rps | pass (indicative) |
| P3 at 10000 rps: added p50 | ≤ 200 µs | 112 µs | pass (indicative) |
| P3 at 10000 rps: added p99 | ≤ 1000 µs | 182 µs | pass (indicative) |
| P3 at 10000 rps: errors | 0 | 0 | pass (indicative) |
| P3 at 10000 rps: fail-open | 0 | 0 | pass (indicative) |
| P3 at 10000 rps: achieved rate | ≥ 9900 rps | 10000 rps | pass (indicative) |

## Machines

### shrike-ref-a (nginx, shriked)

```
host: shrike-ref-a
date: 2026-12-07T18:41:55Z
os: Ubuntu 24.04.5 LTS
kernel: 6.8.0-151-generic
cpu: Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz
vcpus: 4
memory: 7.7 GiB
hypervisor: kvm
avx2: yes
load average: 0.26 0.40 0.19
steal: 0.00% of cpu time since boot
nginx: nginx/1.24.0 (Ubuntu)
```

### shrike-ref-b (load generator, stub upstream)

```
host: shrike-ref-b
date: 2026-12-07T18:41:56Z
os: Ubuntu 24.04.5 LTS
kernel: 6.8.0-151-generic
cpu: Intel(R) Xeon(R) Silver 4210R CPU @ 2.40GHz
vcpus: 4
memory: 7.7 GiB
hypervisor: kvm
avx2: yes
load average: 0.19 0.41 0.20
steal: 0.00% of cpu time since boot
nginx: nginx/1.24.0 (Ubuntu)
```

