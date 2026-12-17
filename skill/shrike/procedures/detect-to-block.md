# Detect to block

Never start this on your own initiative. Blocking legitimate users is the
costliest WAF mistake.

1. State and the revision to return to:

   ```sh
   sudo shrikectl --output redacted status
   ```

   Note REV (the current revision).
2. Preflight *(not yet)*:

   ```sh
   sudo shrikectl --output redacted policies set-mode block --dry-run
   ```

   With several engines it fails and names them: ask the user which one,
   then add `--config NAME`. Show the preflight: would-block events per
   row, reason, field kind, clients.
3. Recommend handling likely false-positive rows first
   ([false-positive](false-positive.md)). For routes, the user runs the
   same command without `--output redacted` in a separate terminal.
4. Say the undo, then ask:

   > Switch policy default, config ml-default, to block? Undo:
   > `sudo shrikectl revisions rollback REV`, or
   > `sudo shrikectl policies set-mode detect`.

5. On the user's yes *(not yet)*:

   ```sh
   sudo shrikectl --output redacted policies set-mode block --yes
   ```

   Note SWITCHED (the time) and the undo it prints.
6. Verify for 10 minutes *(not yet)*:

   ```sh
   sudo shrikectl --output redacted events summary --group-by reason --action block --since SWITCHED --until NOW
   sudo shrikectl --output redacted status
   ```

   Compare each reason's block rate with its would-block rate in the
   preflight (7 days, so divide by 1008 per 10 minutes). A reason that
   blocks clearly more often, or any `fail_closed`: stop and propose the
   undo. Rows of two different summaries do not match; for "which route",
   the user looks in a separate terminal.
7. Report: revision, mode, block counts per reason, the undo.

Undo: [undo](undo.md). By hand:
[docs/detect-to-block.md#switch-back](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/detect-to-block.md#switch-back).
