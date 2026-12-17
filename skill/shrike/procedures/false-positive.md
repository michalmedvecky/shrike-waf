# Handle a false positive

A label `legit` creates an exception that hides one field on one route
from the engine. The user decides what is legitimate; you cannot see the
value.

1. Find candidates (skip if you came from [explain-block](explain-block.md)
   with an id). Print the time first and use it as the literal UNTIL;
   SINCE is UNTIL minus the window (default 24 hours):

   ```sh
   date -u +%Y-%m-%dT%H:%M:%SZ
   sudo shrikectl --output redacted events summary --group-by reason --action allow --since SINCE --until UNTIL
   sudo shrikectl --output redacted events summary --group-by path --action allow --reason REASON --since SINCE --until UNTIL
   ```

   In detect mode, `--action allow` with a reason means "would block". In
   block mode use `--action block` instead. Point at likely rows: many
   events in one row, middling scores, one class. Grouping by field
   (`--group-by path,field`), the `--flag would_block` filter and distinct
   clients per row are *(not yet)*.
2. Ask the user to look and pick one event:

   > Row N: E events, all REASON. Please look in a separate terminal (not
   > here, so the values stay out of my context):
   >
   >     sudo shrikectl events summary --group-by path --action allow --reason REASON --since SINCE --until UNTIL
   >     sudo shrikectl events list --action allow --reason REASON --path PATH --since SINCE --until UNTIL
   >     sudo shrikectl events show ID
   >
   > If the value is normal input, type back one event id from that row.
   > I will label it legitimate, which adds an exception for that field
   > on that route.

   No id, or "not sure": stop. Nothing changes.
3. Dry run, show it, and say the undo:

   ```sh
   sudo shrikectl --output redacted events label ID legit --dry-run
   ```

   The exception shows as `{path}` and `{name}`. Ask the user to check
   route and field with the same command, without `--output redacted`, in
   their terminal. Say: "Undo:
   `sudo shrikectl --output redacted events label ID none`." Ask for a
   yes.
4. On the user's yes, the same command without `--dry-run`, then print
   the time:

   ```sh
   sudo shrikectl --output redacted events label ID legit
   date -u +%Y-%m-%dT%H:%M:%SZ
   ```

   Note LABELLED (the printed time) and the `revision`. The redacted
   output prints no `undo:` line; the undo is the one you said in step 3.
   If the dry run or the label exits 1 with a `validation-failed` problem
   whose `errors` point at `/create_exception`, the flagged field's name
   is not stored (a withheld body) and nothing changed. You cannot write
   this exception: it needs the field's real name. Tell the user to follow
   [When the flagged field's name is not stored](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/false-positives.md#when-the-flagged-fields-name-is-not-stored)
   in their own terminal, then stop. Do not fall back to `skip_engine`.
5. Wait 10 minutes: run `sleep 600` in one shell call (set its timeout
   above 10 minutes), or ask the user to come back in 10 minutes and say
   "check". Print the time again (NOW) and run the step 1 commands with
   `--since LABELLED --until NOW`. Report the rows; you cannot tell
   routes apart, so ask the user to run the same command in their
   terminal and say whether the route is gone. If it is still flagged,
   propose the undo.
6. Do not propose block mode in the same step. Suggest it later, after
   verification, if the user asks.

Undo: `sudo shrikectl --output redacted events label ID none` (removes
exactly the exceptions this label created). If the user ran the label in
their own terminal, its `undo:` line lacks `sudo` and `--output
redacted`: add both before you run it. By hand:
[docs/false-positives.md#undo](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/false-positives.md#undo).
