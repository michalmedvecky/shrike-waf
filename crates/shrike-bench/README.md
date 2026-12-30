# shrike-bench

Load generator, stub upstream and report for the performance method of
spec 11.4: the link benchmark (scenarios P1 to P3, work package W9) and
the replay of a request set through the ML engine (P4, P5 and the memory
gate, first slice of W14). P6 and P7 come later.

Owner: team 1, with team 5 for the runs on the reference machines. Method,
scenarios and how to reproduce: [dev-docs/bench.md](../../dev-docs/bench.md).
Results: [dev-docs/bench-results/](../../dev-docs/bench-results/).

## Commands

```sh
shrike-bench upstream [--listen 127.0.0.1:8081] [--response-bytes 3]
shrike-bench load --target HOST:PORT --rate RPS [--duration 60] [--warmup 10]
                  [--connections 128] [--threads 2] [--body-bytes 0] [--path /]
                  [--host bench.test] [--timeout-ms 2000] [--scenario NAME]
                  [--label L] [--requests FILE.jsonl] [--variant NAME]
                  [--out FILE]
shrike-bench report [--machine NAME=FILE]... [--reference-machine]
                    [--out report.json] [--markdown report.md] RUN.json...
shrike-bench p5-set --count N --out FILE.jsonl [--seed 1] [--prefilter 2]
                    [--host bench.test]
```

- `upstream` answers every HTTP/1.1 request with `200` and a fixed body.
  One thread per connection; nginx keeps a pool of keepalive connections.
- `load` sends `--rate` requests per second, open loop: request `n` is due
  at `start + n / rate` whatever happened before it, and its latency is
  measured from that due time (no coordinated omission). `--body-bytes 0`
  sends GET, more sends a POST with a form body of that size.
  `--requests` replays a request set instead, round robin (JSON Lines, the
  `ml-replay` input format; dev-docs/bench.md, "ML scenarios"), and
  `--variant` labels the run (such as the model bundle), so that the report
  keeps variants apart. Requests due
  during `--warmup` are sent but not measured. Writes one JSON run file
  (`--out`, or standard output) and a one-line summary on standard error.
- `report` groups run files by scenario, rate, body size, request set
  (by SHA-256) and variant, takes the median over repeats, subtracts P1 at
  the same rate, body size and request set, checks
  the gates of spec 11.4 and writes JSON and Markdown. Every run file
  `X.json` needs `X.server.json` beside it (nginx access-log counts from
  `scripts/bench server-counts`): a run is valid only if nginx logged
  every due request with status 200 and no alert, and, in P2 and P3, the
  daemon allowed every one with no reason (in P4 and P5, allowed; in P1,
  none inspected). For P4 and P5 the server file also carries the ML
  engine's counters over the run and the bundle's digest: P5 is gated on
  every request scored with 32 windows and nothing from the cache, and P4
  shows its cache share. A gate
  passes only with valid, error-free runs for the scenario and its P1
  baseline, and a drain of at most 100 ms. Without `--reference-machine`,
  every gate result is marked indicative.
- `p5-set` writes a synthetic P5 request set: `--count` distinct requests,
  each using exactly 32 windows under prefilter version `--prefilter`. It
  checks every request with shrike-core's normaliser, prefilter and window
  count, and refuses to write the set otherwise. It prints a JSON summary.
  See [dev-docs/bench.md](../../dev-docs/bench.md), "The P5 request set".

## Run file

| Field | Meaning |
| --- | --- |
| `scenario`, `label`, `rate`, `body_bytes`, `method` | What was sent. |
| `latency_us` | From due time to the end of the response; measured part, 2xx only: `min`, `p50`, `p90`, `p99`, `p99_9`, `p99_99`, `max`, `mean`, `count`. |
| `service_us` | The same from the send time. A gap to `latency_us` is queueing in the generator, waiting for a free connection. |
| `measured`, `total` | Outcomes of the measured part and of the whole run: `due`, `ok`, `ok_in_window` (of `ok`, those that arrived before the last request was due), `bad_status`, `io_errors`, `timeouts` (no response within `--timeout-ms` of the due time, or of the send time), `unsent`, `errors` (the sum of the four kinds). |
| `achieved_rps` | `ok_in_window` of the measured part per second. |
| `drain_s` | Time from the last due time to the last response. More than a few milliseconds means the server fell behind the rate. |
| `max_queue` | Most requests waiting for a connection at one time in one thread, warm-up included. |
| `statuses` | Non-2xx statuses and their counts. |
| `requests` | With `--requests`: `file` (name), `sha256` (of the file, the set's identity), `count` (lines), `distinct` (distinct requests as sent), `with_body`, `mean_bytes`. Otherwise `null`. |
| `variant` | `--variant`, or empty. |

## Design

- **Timing.** Each generator thread runs its own `mio` event loop over its
  share of the connections and polls with a zero timeout when the next
  request is due within 2 ms, so requests leave on time (sub-millisecond
  timers are not available through `epoll_wait` or tokio). Each thread uses
  one core fully; give the generator host enough cores.
- **Histogram.** Log-linear like HdrHistogram: values in nanoseconds,
  relative error at most 1/1024, values up to about 18 minutes.
- **HTTP.** Keepalive HTTP/1.1, one request per connection at a time (no
  pipelining), `Content-Length` or chunked responses.
- **Dependencies.** `mio`, `serde_json`, `sha2` and `shrike-core` (its
  base64 decoder), all already in the workspace.

## Tests

```sh
cargo test -p shrike-bench          # histogram, HTTP, load against the stub, report
scripts/check bench-smoke           # P1 to P3 through real nginx and shriked (Linux; after scripts/check nginx)
```
