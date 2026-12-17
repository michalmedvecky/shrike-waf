# Learning to protective

**Not available yet.** Shrike cannot report site coverage or switch a
site between learning and protective yet; the API and the `sites`
commands for it come in a later release. Do not try to emulate it with
`apply` or `set-mode`.

Tell the user:

> Shrike cannot switch this site from learning to protective yet. Until
> then the site keeps its current mode. If you want requests blocked now,
> the engine can go from detect to block instead, which I can prepare with
> a dry run first.

Offer [detect-to-block](detect-to-block.md) only if the user wants it.

When it lands (design, for reference): `sites coverage SITE`, report
coverage and whether it still grows week on week (no fixed threshold),
then `sites set-state SITE protective --dry-run`, ask, `--yes`; verify for
one hour against the hour before. Undo: `sites set-state SITE learning`.
