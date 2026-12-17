# Shrike AI skill

An [Agent Skill](https://agentskills.io) that lets an AI agent install,
check and tune Shrike on a host with nginx, through `shrikectl`. Design:
[dev-docs/ux/ai-skill.md](../dev-docs/ux/ai-skill.md). What the agent's
model may see: [decision 0013](../dev-docs/decisions/0013-agent-model-sees-decisions-and-counts-only.md).

The skill is `shrike/`: `SKILL.md` plus one file per procedure. It holds no
scripts; redaction, confirmation and rollback are in `shrikectl`.

## Install into an agent

Copy the `shrike/` folder into the agent's skills folder:

| Agent | Folder |
| --- | --- |
| Claude Code, for one user | `~/.claude/skills/shrike/` |
| Claude Code, for one project | `.claude/skills/shrike/` |
| Others supporting Agent Skills | the agent's skills folder |

```sh
mkdir -p ~/.claude/skills && cp -r skill/shrike ~/.claude/skills/
```

Then give the agent's user access to `shrikectl`, redacted only, with the
sudoers drop-in (the skill's `procedures/install.md` asks for it; the file
ships with a later package). If the agent's user has full passwordless
`sudo` instead, also deny it, in the agent's own permission settings:

- reading `/var/lib/shrike`, `/var/log/nginx` or `/etc/shrike/api-token`
  (`cat`, `tail`, `head`, `grep`, `less`, `zcat`, ...);
- `journalctl` (the `shriked` and `nginx` units);
- `sqlite3` and `shriked events export`;
- `curl` to `127.0.0.1:7480` other than `/healthz`;
- `shrikectl` without `--output redacted` right after it.

In Claude Code these go in `permissions.deny`. Prefix rules cannot catch every
spelling (the last item least of all); the sudoers drop-in is the real
boundary.

## Status

`shrikectl` today has `status`, `engines`, `events list|show|summary|label`,
the resource nouns, `policies set-mode`, `apply -f`, `reload`, `revisions`
and `artifacts`. Not yet: `events summary --group-by field` and two-level
grouping, the `--flag` filter, a distinct-clients count, the sudoers
drop-in, and learning to protective (teams 2 and 3). Procedures mark these
*(not yet)* and give the command to use until then.
