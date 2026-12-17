# Undo

1. Find the revision before the change. Every write printed it (`undo:
   ...`); otherwise *(not yet)*:

   ```sh
   sudo shrikectl --output redacted revisions list
   ```

   Confirm with the user which change to undo: cause and time of each
   revision after it.
2. Blocking hurts users right now: the narrow, fast fix is back to detect
   *(not yet)*.

   ```sh
   sudo shrikectl --output redacted policies set-mode detect --dry-run
   ```

   Show it, ask, then the same command with `--yes` instead of
   `--dry-run`.
3. Otherwise roll back *(not yet)*:

   ```sh
   sudo shrikectl --output redacted revisions rollback REV --dry-run
   ```

   Show what changes. Warn: a rollback also removes exceptions created
   after REV. Ask, then the same command with `--yes` instead of
   `--dry-run`.
4. A single label *(not yet)*: `sudo shrikectl --output redacted events label ID
   none` (removes only that label's exceptions). Dry-run and ask first.
5. Verify: `sudo shrikectl --output redacted status` shows the mode and
   revision you expect. Tell the user the new revision; a rollback is a
   revision too, so it can be undone the same way.

By hand: [docs/configure.md#revisions-and-rollback](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/configure.md#revisions-and-rollback).
