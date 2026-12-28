# Developer documentation

Written and maintained by the teams (see [AGENTS.md](../AGENTS.md)).

- `contracts/`: interfaces between teams. Changing one needs approval from
  every dependent team lead.
- `decisions/`: one short file per decision: context, decision, consequences.
  Name files `NNNN-short-title.md`.
- `resources.md`: infrastructure and resources available to the teams.
- `pipeline.md`: how the policy pipeline runs engines, deadlines, failures
  and exceptions (team 1).
- `daemon.md`: how `shriked` serves connectors, activates configuration
  and keeps revisions (team 1).
- `control-plane.md`: how `shrike-cp` is built: packages, store,
  configuration, enrolment and the choices C10 left open (team 3).
- `packaging.md`: the Debian and Ubuntu packages (release and internal
  capture build), how they are built and tested (team 5, with team 1).
- `benign-lab/`: summaries of the benign lab's captures (team 5; the lab
  itself is `labs/benign/`).
- `models/`: reports of real training runs, one per model (team 2; the
  pipeline is `training/`).
- `ml/`: design notes of team 2 that need other teams' review before any
  run.

Each team may add its own folder, for example `dev-docs/daemon/`.
