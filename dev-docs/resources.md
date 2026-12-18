# Resources

Owned by team 5 (DevOps and test). Lists what the teams can use and how to
request more. Never put credentials here; record where they are kept instead.

## Available

| Resource | Purpose | Access | Notes |
| --- | --- | --- | --- |
| GitHub-hosted runners `ubuntu-24.04` (x86-64) and `ubuntu-24.04-arm` (ARM64) | CI: fmt, lint, test, licence and advisory checks; the Debian and Ubuntu packages (`packages.yml`: build, install tests in privileged systemd containers, keyless signing of release drafts, [decision 0014](decisions/0014-keyless-package-signing.md)) | Automatic for every pull request and push to `main`; packages also nightly, by hand and for `v*` tags | Free for this public repository. Not for performance numbers (shared hardware). Packages run here, not on the self-hosted runner #185 mentioned: the repository is public (a self-hosted runner must never run pull request code), arm64 runners are free, the runner is fresh per job (privileged containers leave nothing behind), and there is no machine to hold or patch. |
| Product owner's laptop (Apple silicon, macOS) | Development by agents over Remote Control | Product owner's sessions only | Not Linux: Linux builds, packages and end-to-end tests run in CI; benchmarks, labs and the x86-64 golden check run on ephemeral Hetzner servers (next row). |
| Ephemeral Hetzner Cloud servers ([infra/hetzner](../infra/hetzner/README.md)) | Gate runs (`run gate`, builds on its own host), benign and attack labs, x86-64 golden check of a model export (`run verify`) | `scripts/infra` from the product owner's laptop | Created per run and deleted after it |
| Jump host `coppenhagen` | SSH jump host to the honeypot (and to the retired VMs) | The product owner's account, from the laptop | Stays: the honeypot accepts SSH only from its address ([honeypot.md](honeypot.md)) |

### Retired VMs

Nothing in the repository depends on these VMs any more (2026-12-18):
builds and package tests moved to CI, the gate run builds on its own
Hetzner host, the capture packages come from CI's artifact, and the x86-64
golden check runs with `scripts/infra run verify`. They were idle from
2026-12-14 on; the product owner may switch them off. Kept here as a
record of what the 2026-12-07 results ran on.

All x86-64 with AVX2, on one KVM host and one bridge (`192.168.122.0/24`).
User `shrike` with passwordless sudo, key-only SSH, no Rust installed (the
repository pins its own toolchain). The agents' private key and the jump
host account live on the product owner's development laptop; ask the
product owner for access.

| Name | IP | OS | vCPU | RAM | Disk | Internet | Use |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `shrike-dev-d12` | .34 | Debian 12 | 4 | 4 GiB | 60 GB | yes | Builds and e2e tests |
| `shrike-dev-d13` | .35 | Debian 13 | 4 | 4 GiB | 60 GB | yes | Builds and e2e tests |
| `shrike-dev-u24` | .33 | Ubuntu 24.04 | 4 | 4 GiB | 60 GB | yes | Builds and e2e tests |
| `shrike-ref-a` | .31 | Ubuntu 24.04 | 4, pinned | 8 GiB | 40 GB | yes | Benchmarks: nginx and `shriked` |
| `shrike-ref-b` | .32 | Ubuntu 24.04 | 4, pinned | 8 GiB | 40 GB | yes | Benchmarks: load generator and stub upstream |
| `shrike-lab` | .36 | Debian 12 | 2 | 4 GiB | 100 GB | **no** | Attack lab; reachable only from the dev VMs and the hypervisor |

Known limits:

- **The ref pair is smaller than the reference machine of spec 11.4** (4
  instead of 8 vCPU, 8 instead of 16 GB) and shares memory bandwidth and
  cache with other VMs on the host. Use it to build and tune `shrike-bench`
  and for indicative numbers. Benchmark results always name the machine; a
  gate passed here is not a gate passed on the reference machine.
- Dev VMs have 4 GiB RAM: limit parallel Rust builds (`cargo build -j 2`)
  or add swap if the linker runs out of memory.
- `shrike-lab` has no time source (its clock drifts) and can still resolve
  DNS through the hypervisor.

### SSH access

While they still run, the VMs are reached by hand with one
`~/.ssh/config` block per VM, with your own key path and your own name for
the jump host:

```
Host shrike-ref-a
    HostName 192.168.122.31
    User shrike
    IdentityFile ~/.ssh/<agents key>
    IdentitiesOnly yes
    ProxyJump <hypervisor>
# the same for shrike-ref-b (.32), shrike-dev-u24 (.33), shrike-dev-d12 (.34), ...
```

## Requested, not yet available

| Resource | Needed by | For | Status |
| --- | --- | --- | --- |
| Reference machine to spec 11.4 (8 dedicated vCPUs with AVX2, 16 GB, nothing else running) | P2 (W9 gate run) | Performance gates P2, P3 | Available on demand: Hetzner CCX33 pair via `scripts/infra run gate` (first run 2026-12-09, results in dev-docs/bench-results/hetzner-ccx33-nbg1/) |
| DGX Spark job access and an encrypted volume for live data | P4 (W10) | Training, spec 10.5 | Requested 2026-12-02 |
| Ephemeral Hetzner Cloud machines, created per run and destroyed after: reference pair (2 × CCX33) for the gate run, benign lab, attack lab without public IP, Object Storage for recordings ([infra/hetzner](../infra/hetzner/README.md), [#68](https://github.com/michalmedvecky/shrike-waf/issues/68)) | P2 (W9 gate run), X13, attack lab (#22) | Reference machine to spec 11.4; traffic recording | Project `shrike-dev` and bucket `shrike-dev` (nbg1) exist; credentials received 2026-12-09 and checked with a read-only plan. Nothing is created until the product owner gives the go for a run. About $20 a month at the usage in #68. Credentials stay in the product owner's `hcloud.env` and `s3.env` outside the repository |
| Honeypot: one long-lived Hetzner CX23 (Debian 12, nbg1) with decoy web applications on a spare domain, own firewall, no private network ([dev-docs/honeypot.md](honeypot.md), [#54](https://github.com/michalmedvecky/shrike-waf/issues/54)) | X14 | Real internet attack traffic, recorded by the capture build | Product owner's go for one week (2026-12-10); code ready, **not created yet** (`scripts/infra honeypot up --yes` after review). About €5–6 a month. DNS records added by hand in Google Cloud DNS; the domain and the jump host address are kept in the owner's `honeypot.env`, the OpenTofu state in `$SHRIKE_INFRA_ENV_DIR/honeypot/`, neither in the repository |

Self-hosted runners are only ever used for trusted workflows (pushes to
`main`, schedules, and manual runs), never for pull requests from forks.

## Requesting a resource

Open an issue labelled `team:5` saying what you need, why, and by when.
Team 5 provides it or escalates to the product owner.
