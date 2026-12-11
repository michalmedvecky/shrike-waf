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
  down before any attack traffic is sent. The images are pulled before that
  route closes, as the honeypot pulls its images before its egress filter
  closes ([dev-docs/honeypot.md](../honeypot.md)). The containment check uses
  a positive control (a tool container must reach nginx on the lab network)
  so that a probe that is merely broken cannot pass as "blocked"; then every
  probe to the internet, the metadata service and DNS must fail, from a
  container and from the host. `setup` runs it before the lab is ready and
  `record` runs it again before sending traffic; either failing stops the
  run.

- **Same recording path as the benign lab.** The capture build records
  through nginx exactly as in the benign lab, and `shriked events export`
  writes the C7 format, so W10 ingest reads the export unchanged. The lab
  adds one sidecar file (`ground-truth.jsonl`); it does not change the export
  format.

- **Labels outside the request.** A request must not carry its own label, or
  the model could learn the label marker instead of the attack. The driver
  runs the tools one at a time and records each run's window (tool, class,
  target, start, end) in the sidecar. An event is labelled by the window its
  capture `time` falls in. A header stripped before recording was considered
  and rejected: a stripping bug would leak it into training, and a time
  window cannot. The guard gap keeps windows disjoint, so a label is never
  ambiguous.

- **Held out by target application.** Spec 10.4 wants attack tools, families
  and applications absent from training in the test set. The brief asks for
  the hold-out to be by target application, so that the test applications are
  never trained on. The driver attacks the training targets (DVWA, Juice
  Shop, WebGoat, the sink) and the held-out targets (Mutillidae II, a second
  sink instance), and the adapter routes every event to the train or test
  source by its target. The ground truth also keeps the tool, so a per-tool
  hold-out can still be built later (below).

- **Coverage of every class.** The interactive tools exercise the real
  applications deeply, but their class coverage depends on the app. To
  guarantee all eight classes, the sink has one route per class and the
  driver replays a pinned payload list against each with `ffuf`; SSRF, LDAP
  and NoSQL injection fold into `other_attack` (spec 9.2 has no class for
  them). The sink is not exploitable: only the request is recorded.

- **Licences.** Recording the requests a tool sends at runtime is our own
  data (decision 0006 rule 4), licence `own`. sqlmap is the exception its own
  authors' reading of its licence creates: it is run only against the
  held-out targets (`attack-lab-test`, split test), never into training. The
  tools and payload lists are pinned in `labs/attack/tools/Dockerfile` and in
  the manifest `generators`.

## Manifest sources

`training/data/manifest.yaml` gains four sources, all `origin: local`,
`licence: own`, recorded with redaction off (C7):

| Source | kind | split | public_model | targets |
| --- | --- | --- | --- | --- |
| `attack-lab` | attack | auto | true (PROPOSAL) | DVWA, Juice Shop, WebGoat, sink |
| `attack-lab-test` | attack | test | false | Mutillidae II, sink-test |
| `attack-lab-benign` | benign | auto | true | the training targets |
| `attack-lab-benign-test` | benign | test | false | the held-out targets |

The adapter is `AttackLabExport` in
`training/shrike_training/adapters.py`, with unit tests in
`training/tests-pipeline/test_attack_lab.py`.

## Open questions for team 2

1. **Aggregate vs. per-tool sources.** The manifest already had per-tool
   `lab-*` entries (hold-out by tool: ghauri/nuclei train, sqlmap/ZAP test).
   The four new sources hold out by target instead, which the brief asked
   for. Both are expressible from the same recording, because the ground
   truth keeps both the tool and the target. The team-2 lead should decide
   which scheme the public model uses; the `lab-*` entries have no adapter
   yet, so only the aggregate sources are read today. Issue #22.

2. **Window-level labels for attack requests (#102).** An attack *request*'s
   label belongs to the request, not to a particular field, so `train` must
   decide how its windows are labelled (multiple-instance loss, or only the
   fields the current model or the CRS flags). The ground truth gives the
   class per request; it does not say which field carries the attack. The
   `payload_fields: null` convention of #102 applies.

3. **Dedup of tool runtime values (#93, dedup.py).** sqlmap's and ghauri's
   random table aliases and sleep values are not folded by the deduplicator
   yet; the first real capture is the input to tune that.

4. **Volume and variety.** `expected_requests` for the benign baselines is a
   planning estimate; W10 measures the real figures on the first ingest.
   Record them here, as `dev-docs/benign-lab/` does.

## First run

Record the first full run's figures here after it lands (request counts per
class, tool and target; the containment and fail-open results), as
`dev-docs/benign-lab/` does for the benign lab.
