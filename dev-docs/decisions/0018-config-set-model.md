# 0018 Config sets: one object with a selector, conflicts refused

Status: **accepted** (team 3 lead, 2026-12-28). Owner: team 3. Affects
team 4 (OpenTofu provider, web UI).

## Context

Spec 15.5 assigns config sets to instances "by label selector", and spec
15.7 lists two provider resources, `shrike_config_set` and
`shrike_config_set_assignment`. C10 ("Configuration delivery") says the
control plane "merges config sets, resolves their conflicts", without a
rule, and gives a 4 MiB bundle limit without saying what happens over
it. The first `shrike-cp configset` commands need a model the fleet API
and the provider can keep.

## Decision

1. **One object per config set:** `{name, selector, resources}`, the
   selector either `all` or label equalities. The fleet API replaces it
   in full (declarative, as a Terraform resource is). There is no
   separate assignment entity. "A put without a selector keeps the
   selector" is a convenience of the CLI for existing sets only; a new
   set needs `--selector` or `--all`.
2. **Conflicts are refused, not resolved.** Two sets defining the same
   kind and name for one instance give that instance no new bundle; it
   keeps its current delivery. This is what "resolves" in C10 means for
   this control plane. A bundle over 4 MiB is treated the same way.
3. **A change that would cause either is refused.** A config set put or
   delete that would move any instance from `ready` or `none` to
   `conflict` or `too_large` changes nothing and names the instances.
   A `hello` whose new labels cause it cannot be refused: it is logged
   at `warn` and shown by `instance list`.
4. **The empty selector selects nothing**; selecting every instance takes
   an explicit `all`.
5. **`version` counts resource changes only** (C10 `ConfigSetVersion`); a
   selector change keeps it. An `etag`, a hash of the version and the
   selector, changes with either and is for the fleet API's concurrency
   control (`If-Match`).
6. **Labels are asserted by the instance** (enrolment, then every
   `hello`). Config sets are therefore **not a confidentiality boundary
   between enrolled instances**: any enrolled credential can claim any
   labels and receive the sets they select. Operators must not put
   secrets meant for one group into sets that other instances must not
   see. Labels pinned on the control plane are a possible later change.

## Consequences

- Team 4's provider has one fleet resource, `shrike_config_set`, with a
  `selector` block; spec 15.7's `shrike_config_set_assignment` goes away.
  The spec text is updated by its owner.
- An operator can never create a conflict by a config set change; the
  only way into `conflict` is an instance changing its own labels.
- Selector-only edits do not change any bundle's `config_sets` versions;
  re-offers compare bundle digests only, never versions.
- Until labels can be pinned, the docs say that config sets must not
  carry secrets that some enrolled instances may not see.
