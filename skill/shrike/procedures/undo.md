# Undo

1. Find the revision before the change: the dry run's `revision`, or an
   `undo:` line from the user's terminal (add `sudo` and `--output
   redacted` before you run it); otherwise:

   ```sh
   sudo shrikectl --output redacted revisions list
   ```

   Confirm with the user which change to undo: cause and time of each
   revision after it.
2. Blocking hurts users right now: the narrow, fast fix is back to detect.

   ```sh
   sudo shrikectl --output redacted policies set-mode detect --dry-run
   ```

   Add `--config CONFIG` if the policy has several engine entries. Show
   it, ask, then the same command with `--yes` instead of `--dry-run`.
3. Otherwise roll back:

   ```sh
   sudo shrikectl --output redacted revisions rollback REV --dry-run
   ```

   Show what changes. Warn: a rollback also removes exceptions created
   after REV. Ask, then the same command with `--yes` instead of
   `--dry-run`.
4. A single label: `sudo shrikectl --output redacted events label ID
   none` (removes only that label's exceptions). Dry-run and ask first.
5. Verify: `sudo shrikectl --output redacted status` shows the revision
   you expect, `sudo shrikectl --output redacted policies list` the mode. Tell the user the new revision; a rollback is a
   revision too, so it can be undone the same way.

By hand: [docs/configure.md#revisions-and-rollback](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/configure.md#revisions-and-rollback).
