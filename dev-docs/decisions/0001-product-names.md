# 0001 Product and component names

Status: proposed, pending confirmation by the product owner (plan section 8,
item 2). Everyone uses these names until the product owner changes one.

## Context

The specification was written before the product was named Shrike and used
the working names Smart WAF, `wafd`, `smartwaf_` and so on. Crates, packages,
paths, metrics and nginx directives must be named before code exists, because
renaming them later breaks configurations and dashboards.

## Decision

| Was (spec) | Is |
| --- | --- |
| Smart WAF | Shrike |
| repository `smart-waf` | `shrike-waf` |
| `wafd`, `wafd.yaml` | `shriked`, `shriked.yaml` |
| `wafctl` | `shrikectl` |
| `wafcp` | `shrike-cp` |
| packages `smartwaf`, `smartwaf-nginx-<ver>` | `shrike`, `shrike-nginx-<ver>` |
| system user and group `smartwaf` | `shrike` |
| `/etc/smartwaf/`, `/var/lib/smartwaf/`, `/run/smartwaf/`, `/usr/share/smartwaf/` | `/etc/shrike/`, `/var/lib/shrike/`, `/run/shrike/`, `/usr/share/shrike/` |
| socket `/run/smartwaf/wafd.sock` | `/run/shrike/shriked.sock` |
| metric prefix `smartwaf_` | `shrike_` |
| nginx module `ngx_http_smartwaf_module`, directive `smartwaf on\|off`, directives and variables `smartwaf_*` | `ngx_http_shrike_module`, `shrike on\|off`, `shrike_*` |
| crates `waf-core`, `waf-proto`, `waf-bench` | `shrike-core`, `shrike-proto`, `shrike-bench` |
| OpenTofu resources `smartwaf_*` | `shrike_*` |

Unchanged: `engine-ml`, `engine-noop` and the other engine crate names, and
the protocol magic `SWAF` (section 5.3; it reads as "Shrike WAF" and is owned
by team 1 under W2).

## Consequences

- The spec in `dev-docs/spec/spec.md` uses these names.
- Every new identifier follows [the conventions](../conventions.md).
- A later rename is a breaking change for operators and needs the product
  owner.
