# Detect to block

Never start this on your own initiative. Blocking legitimate users is the
costliest WAF mistake.

1. State, modes and the revision to return to:

   ```sh
   sudo shrikectl --output redacted status
   sudo shrikectl --output redacted policies show default
   date -u +%Y-%m-%dT%H:%M:%SZ
   date -u -d '7 days ago' +%Y-%m-%dT%H:%M:%SZ
   ```

   Note REV (`revision` in `status`), the policy's engine entries with
   their config and mode, the engine kind (from `status`, `engines[].engine`), NOW and WEEK (the two times, as
   literals). With several entries, ask the user which one (CONFIG) and
   add `--config CONFIG` to every `set-mode` below. Another policy: add
   `--policy NAME`.
2. Preflight: what would have been blocked in the last 7 days. Use the
   entry's engine kind (KIND), such as `ml`:

   ```sh
   sudo shrikectl --output redacted events summary --group-by reason --action allow --engine KIND --since WEEK --until NOW
   ```

   These are allowed events with a detection, by reason: an upper bound
   of what block mode would stop. Show the counts per reason. Distinct
   clients per reason *(not yet)*: say you cannot count them.
   (`set-mode block` prints its own preflight only in human mode, in the
   user's terminal.)
3. Recommend handling likely false-positive reasons first
   ([false-positive](false-positive.md)). For routes, the user runs, in a
   separate terminal:

       sudo shrikectl events summary --group-by path --action allow --reason REASON --since WEEK --until NOW

4. Dry run:

   ```sh
   sudo shrikectl --output redacted policies set-mode block --dry-run
   ```

   Show `changes`. Its `revision` is the one active now (REV). Say the
   undo, then ask:

   > Switch policy default, config CONFIG, to block? Undo:
   > `sudo shrikectl --output redacted policies set-mode detect --yes`, or
   > `sudo shrikectl --output redacted revisions rollback REV --yes`.

5. On the user's yes:

   ```sh
   sudo shrikectl --output redacted policies set-mode block --yes
   date -u +%Y-%m-%dT%H:%M:%SZ
   ```

   Note the new `revision` and SWITCHED (the printed time). The redacted
   output prints no `undo:` line; the undo is the one you said in step 4.
6. Wait 10 minutes: run `sleep 600` in one shell call (set its timeout
   above 10 minutes), or ask the user to come back in 10 minutes and say
   "check". Then, with NOW2 the time printed first:

   ```sh
   date -u +%Y-%m-%dT%H:%M:%SZ
   sudo shrikectl --output redacted events summary --group-by reason --action block --since SWITCHED --until NOW2
   sudo shrikectl --output redacted events list --action fail_closed --since SWITCHED --until NOW2 --limit 5
   sudo shrikectl --output redacted status
   ```

   Compare each reason's block count with its preflight count (7 days, so
   divide by 1008 per 10 minutes). A reason that blocks clearly more
   often, any `fail_closed` event, or `status` exit `1`: stop and propose
   the undo. For "which route", the user looks in a separate terminal.
7. Report: revision, mode, block counts per reason, the undo.

Undo: [undo](undo.md). By hand:
[docs/detect-to-block.md#switch-back](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/detect-to-block.md#switch-back).
