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
sudoers drop-in (the skill's `procedures/install.md` asks for it). If the
agent's user has full passwordless `sudo` instead, also deny it, in the
agent's own permission settings: reading `/var/lib/shrike`,
`/var/log/nginx`, `/etc/shrike/api-token`, and running `sqlite3` and
`shriked events export`.

## Status

`shrikectl` lands in steps: `status` first, the other commands in later
PRs. Procedures mark each command that is not available yet with
*(not yet)*; the agent then says so and points the user to the operator
guide in `docs/`. Learning to protective waits for the API (teams 2 and 3).
The sudoers drop-in ships with a later `shrike` package.
