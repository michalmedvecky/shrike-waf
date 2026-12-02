# Resources

Owned by team 5 (DevOps and test). Lists what the teams can use and how to
request more. Never put credentials here; record where they are kept instead.

## Available

| Resource | Purpose | Access | Notes |
| --- | --- | --- | --- |
| GitHub-hosted runners `ubuntu-24.04` (x86-64) and `ubuntu-24.04-arm` (ARM64) | CI: fmt, lint, test, licence and advisory checks | Automatic for every pull request and push to `main` | Free for this public repository. Not for performance numbers (shared hardware). |
| Product owner's MacBook (Apple silicon, macOS) | Development by agents over Remote Control | Product owner's sessions only | Not Linux: the nginx module, packaging and end-to-end tests cannot run here. |

## Requested, not yet available

Requested from the product owner at the start of P0 (plan, section 7).
Work that needs them is ordered so it does not block on them.

| Resource | Needed by | For | Status |
| --- | --- | --- | --- |
| 3 dev VMs: Debian 12, Debian 13 or Ubuntu 24.04; 4 vCPU, 8 GB; SSH for agents | P2 (W5, W8) | Linux builds, nginx module, end-to-end tests (X3) | Requested 2026-12-02 |
| 2 reference VMs: 8 dedicated vCPUs with AVX2, 16 GB, same network, nothing else running | P2 (W9) | Performance gates of spec 11.4 | Requested 2026-12-02 |
| Self-hosted runner registration on the reference VMs and the DGX Spark | P2 | Nightly performance and ARM64 performance runs (X5) | Waiting for the VMs |
| DGX Spark job access and an encrypted volume for live data | P4 (W10) | Training, spec 10.5 | Requested 2026-12-02 |
| Isolated network with no egress | P2 (attack lab) | Recording attack traffic for W10 | Requested 2026-12-02 |

Self-hosted runners are only ever used for trusted workflows (pushes to
`main`, schedules, and manual runs), never for pull requests from forks.

## Requesting a resource

Open an issue labelled `team:5` saying what you need, why, and by when.
Team 5 provides it or escalates to the product owner.
