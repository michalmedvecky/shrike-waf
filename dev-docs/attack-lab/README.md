# Attack lab (developer notes)

Team 5 with team 2. The runbook and the user-facing description are in
[labs/attack/README.md](../../labs/attack/README.md); the infrastructure, cost
and credentials in [infra/hetzner/README.md](../../infra/hetzner/README.md).
This file records the design decisions, the labelling scheme, and the open
questions for team 2.

## Why these choices

- **No egress, proven, not assumed.** The lab exists to be attacked, so its
  isolation is checked, not trusted. It has no public interface; its only
  route to the internet is through the bastion's NAT during `setup`, torn
  down before any attack traffic is sent, and the containers are sealed
  (`DOCKER-USER`, host `INPUT`) before the first one starts. The images are
  pulled before the route closes, as the honeypot pulls its images before
  its egress filter closes ([dev-docs/honeypot.md](../honeypot.md)). The
  containment check uses positive controls (TCP to nginx, an ICMP echo on
  the bridge) so that a probe that is merely broken cannot pass as
  "blocked"; then every probe (TCP, ICMP, raw UDP DNS and IPv6 to the
  internet, the metadata service, the bastion's private address, the host's
  sshd and admin API) must fail, from both tool containers and from the
  host. `setup` runs it before the lab is ready and `record` runs it again
  before sending traffic; `run attack` asserts that the bastion forwards
  nothing any more. Any failure stops the run. Dead-man timers power both
  servers off if the laptop goes away.

- **Same recording path as the benign lab.** The capture build records
  through nginx exactly as in the benign lab, and `shriked events export`
  writes the C7 format, so W10 ingest reads the export unchanged. The lab
  adds sidecar files (`ground-truth.jsonl`, `excluded-windows.jsonl`,
  `lab-commit.txt`); it does not change the export format.

- **Labels outside the request.** A request must not carry its own label, or
  the model could learn the label marker instead of the attack. The driver
  runs the tools one at a time and records each run's window (tool, class,
  target, host, start, end) in the sidecar. An event is labelled by the
  window its capture `time` falls in **and whose host is its Host**, so a
  request to another application (a vhost probe, a straggler) is never
  labelled by the wrong window. GNU `timeout -s KILL` and a kill of every
  leftover process end each run before its window closes; the fail-open
  check's probes are excluded by their own window. A header stripped before
  recording was considered and rejected: a stripping bug would put it in
  training data, and a time window cannot. The tools' own headers are a
  label proxy of a different kind. The adapter replaces every User-Agent
  value with one of the benign lab's browser strings, chosen by request
  content so duplicates stay duplicates. The rest of the header shape (the
  set and order of names, `Accept`, `Accept-Encoding`, `Connection`) still
  differs by tool: a known limitation, to be measured and removed in #111.

- **Held out by target application, and by tool where decision 0006 says
  so.** Spec 10.4 wants attack tools, families and applications absent from
  training in the test set. The lead decision on #107 holds out by target
  application (DVWA, Juice Shop, WebGoat and the sink train; Mutillidae II
  and a second sink instance test), which replaced the per-tool `lab-*`
  placeholders. The held-out tools (sqlmap, evaluation only, for sqli;
  dalfox for xss; ZAP, one scan labelled `other_attack`, so attack versus
  benign only until it runs per class, #108; nuclei's unreviewed tag runs)
  run only against Mutillidae II, and the
  adapter drops them from the train sources whatever their target, so the
  rule does not depend on the driver. The ground truth keeps the tool, so
  detection can be reported per tool and per target.

- **Coverage of every class.** The interactive tools exercise the real
  applications deeply, but their class coverage depends on the app. To
  guarantee all eight classes, the sink has one route per class and the
  driver replays a pinned payload list against each with `ffuf`; SSRF, LDAP
  and NoSQL injection fold into `other_attack` (spec 9.2 has no class for
  them). The sink is not exploitable: only the request is recorded.

- **Licences.** Recording the requests a tool sends at runtime is our own
  data (decision 0006 rule 4), licence `own`. The product owner allowed
  training on the recordings of commix, XSStrike, SSTImap and ghauri on
  2026-12-11, sqlmap evaluation only, and of nikto (GPL-2.0) on
  2026-12-12; nikto's own data files are not copied. Lead note: nikto is
  not a held-out tool, so its recordings on the training targets feed
  `attack-lab`. Most of the lab's `other_attack` requests are nikto's, so
  `split`'s cap per (tool, class) keeps it from dominating that class. The
  tools and payload lists are pinned in `labs/attack/tools/Dockerfile` and
  in the manifest `generators`.

## Manifest sources

`training/data/manifest.yaml` has four sources, all `origin: local`,
`licence: own`, recorded with redaction off (C7), each listing the runs it
reads (`runs`):

| Source | kind | split | public_model | targets |
| --- | --- | --- | --- | --- |
| `attack-lab` | attack | auto | true | DVWA, Juice Shop, WebGoat, sink (training tools only) |
| `attack-lab-test` | attack | test | false | Mutillidae II, sink-test (all tools) |
| `attack-lab-benign` | benign | auto | true | the training targets |
| `attack-lab-benign-test` | benign | test | false | the held-out targets |

The adapter is `AttackLabExport` in
`training/shrike_training/adapters.py`, with unit tests in
`training/tests-pipeline/test_attack_lab.py`.

## Decisions on #107 and what is still open

Decided by the team-2 and team-5 leads on #107:

1. **Source scheme:** hold out by target application, as above; the tool is
   held out where decision 0006 requires it.
2. **Label noise:** an attack-labelled request in which the prefilter flags
   no field is not trained, neither as benign nor as attack; `evaluate`
   reports these as a separate count: #110 (team 2).
3. **Volume skew:** `split` caps training rows per (tool, class) with a
   deterministic sample and records the cap in `stage.json`: #110 (team 2;
   the record ids carry the tool, `<source>/<run>/<tool>/<event>`).
   Rebalancing the driver for SSTI and XXE: #108.
4. **Rule 4:** decided by the product owner on 2026-12-11 (decision 0006),
   and for nikto on 2026-12-12.
5. **Response status:** events carry none, so a 5xx burst cannot be
   attributed: #109 (team 1).

Still open:

- **Window-level labels for attack requests (#102).** An attack request's
  label belongs to the request, not to a particular field; decision 2 above
  settles which requests are trained, and `train` still decides how their
  windows are labelled. The `payload_fields: null` convention of #102
  applies.
- **Dedup of tool runtime values (#93, dedup.py).** sqlmap's and ghauri's
  random table aliases and sleep values are not folded by the deduplicator
  yet.
- **The held-out sink** shares every path with the training sink, so W10's
  deduplication leaves it little beyond the baseline and the XXE posts.
  Different payload lists per instance would make it measure something.

## Run 20261211T115127Z (2 h, after the #107 review)

`scripts/infra run attack --yes --duration 2h` from the reviewed head: a
CCX33 lab and a CX23 bastion in nbg1, about 2 h 20 min in all. Containment
passed in `setup` (positive controls and every probe, from both tool
containers and the host), from the laptop (no resolver, no route, no public
address), and again before any traffic; the bastion's forwarding was off
(`ip_forward` 0, no NAT rule, FORWARD policy DROP, no `sysctl.d` file). The
fail-open check passed halfway under full tool load (p99 at most 61 ms,
during the hang). The upload went to `recordings/attack/20261211T115127Z/`
(lab commit in `lab-commit.txt`); everything was destroyed and
`scripts/infra reap --dry-run` showed nothing left. It is the only run the
test sources list, and one of two the training sources list (the other is
20261218T073226Z, below); the earlier runs (the first 2 h run and the
debugging runs, made with older drivers) are not read.

296,000 events (16 MB gzip): 290,349 in a ground-truth window with their
own host, 5,645 in the excluded fail-open window, none in a window of
another host, 6 in no window (7 rounds, 391 runs; no run left a process
behind; 27 runs ended by `timeout -s KILL`). Per intended class:
other_attack 165,601, sqli 83,876, cmdi 15,064, xss 12,862, traversal
7,540, ssti 2,184, benign 2,160, xxe 1,062. Per tool: nikto 155,381 (train
108,772, held-out 46,609), ghauri 47,236, sqlmap 31,572, nuclei-tags 30,544,
commix 6,162, ZAP 5,706, ffuf 4,774, XSStrike 4,055, baseline 2,160, nuclei
DAST 1,607, the XXE posts 840, dalfox 312. Per target: Mutillidae II
153,084, WebGoat 73,174, Juice Shop 55,120, sink 3,167, sink-test 3,167,
DVWA 2,637. The held-out tools appear only with split `test`.

W10 on the DGX Spark (`ingest`, then `extract`, this branch's adapter after
the second review: User-Agent chosen by request content, hosts enforced):

| Source | ingested | written after dedup | windows | label conflicts |
| --- | --- | --- | --- | --- |
| `attack-lab` | 23,886 | 4,548 | 21,355 | 0 |
| `attack-lab-test` | 155,531 | 44,394 | 211,729 | 3,497 |
| `attack-lab-benign` | 1,440 | 211 | 862 | 0 |
| `attack-lab-benign-test` | 720 | 130 | 509 | 0 |

`attack-lab` read 23,886 events and left out 108,772 nikto events (pending
the product owner, before the 2026-12-12 decision) and no held-out-tool
event (the driver no longer sends any to a training target); no window
broke the hosts rule and no event was for another host. Written records per class, train / test: sqli 4,006 /
24,541, xss 158 / 2,195, cmdi 141 / 4,280, ssti 125 / 203, other_attack 66 /
11,795, traversal 51 / 1,346, xxe 1 / 34, benign 211 / 130. With the
User-Agent chosen by request content, equal requests stay duplicates: an
earlier adapter that chose it by event id wrote 7,689 / 83,776 attack and
495 / 303 benign records from the same run, most of them copies that differed
only in that header.

What this run shows, for the next ones:

- **The training side is thin** now that the held-out tools, nuclei's tag
  runs and nikto stay out of it: 4,548 distinct attack records, almost all
  ghauri's SQL injection, and one XXE record. The test side is ten times
  larger. Rebalancing the driver (more training-tool runs and injection
  points, the sink's lists, SSTI and XXE, per-class ZAP runs) is #108; the
  product owner's answer on nikto changes `other_attack` by itself (written
  before the 2026-12-12 decision, which lets nikto train).
- **Label conflicts are gone on the training side** (0, from 5,477 in the
  first run, where nikto and nuclei's tag runs sent the same probes under
  several classes); 3,497 remain on the test side for the same reason.
- **The benign baseline** gives 211 and 130 distinct records; the benign
  lab remains the main benign source.
- **Header fingerprints** other than User-Agent remain (#111).
- **Responses:** the summary still cannot attribute 5xx answers under load
  (#109).

The first 2 h run (2026-12-11 morning, the PR's earlier head) produced
360,751 events with dalfox and ZAP against training targets and nuclei's
tag runs in training; the review found that, and it is not read.

Cost: about $2.50 for all runs of this PR (the debugging runs included).

## Run 20261218T073226Z (2 h, commix on the training sink)

Recorded by the product owner from lab commit 7f479f0, the first with
`COMMIX_TRAIN` (#214). It feeds **training only** (`attack-lab`,
`attack-lab-benign`); the test sources stay on 20261211T115127Z, so models
trained with and without it are compared on one test set.

255,748 events: 251,463 in a ground-truth window with their own host, 4,279
in the excluded fail-open window, 6 in no window (6 rounds, 354 runs). The
containment and fail-open checks passed. The export's SHA-256 matches its
manifest.

Training records after dedup and the caps (1,000 per tool and class):

| Tool, class | Before | With the run | What changed |
| --- | ---: | ---: | --- |
| commix, cmdi | 23 | 760 | 737 new, from the sink |
| ghauri, sqli | 1,000 | 1,000 | at the cap; 178 swapped |
| nikto, other_attack | 1,000 | 1,000 | at the cap; 6 swapped |
| nuclei, xss | 34 | 49 | 15 new |
| XSStrike, xss | 66 | 69 | 3 new |
| ffuf, XXE posts, nuclei's other classes | 390 | 390 | none: the same requests again |
| benign baseline | 208 | 208 | none: the same requests again |

All cmdi training records together go from 578 to 1,315. A second run of
the same driver otherwise adds almost nothing, because the tools repeat
themselves: new training data needs new injection points, not more rounds.

**Six of nikto's random paths** in this run (a 60-character path, a
`/nikto-test-<random>.html`) fold to the dedup key of a test record and
would have removed those six records from test. `split` now leaves such a
training record out instead (`left_out_for_test`).

**Effect** (decision 0011, main against main plus this run; per-seed tables
in the PR that added the run). commix detection on Mutillidae at 3.10% FPR
goes from 14 to 99% across five seeds to 90 to 99%. The primary metric on
the per-template basis gains 4.2 pp on the four comparable seeds, 2.9 pp
over all five trained. Almost all of it is commix: without commix's
requests, detection of all attacks at 3.10% FPR moves by 0.7 pp and 0.2 pp.
commix is held out by target only, so this is not general cmdi robustness.
