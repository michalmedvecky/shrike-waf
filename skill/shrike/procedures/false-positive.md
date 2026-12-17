# Handle a false positive

A label `legit` creates an exception that hides one field on one route
from the engine. The user decides what is legitimate; you cannot see the
value.

1. Find candidates (skip if you came from [explain-block](explain-block.md)
   with an id) *(not yet)*:

   ```sh
   sudo shrikectl --output redacted events summary --group-by path,field --flag would_block --since SINCE --until UNTIL
   ```

   In block mode use `--action block` instead of `--flag would_block`.
   Point at likely rows: many clients, middling scores, one class.
2. Ask the user to look and pick one event:

   > Row N: E events, all REASON in one KIND field, from C clients, scores
   > S1 to S2. Please look in a separate terminal (not here, so the values
   > stay out of my context):
   >
   >     sudo shrikectl events summary --group-by path,field --flag would_block --since SINCE --until UNTIL
   >     sudo shrikectl events list --flag would_block --reason REASON --since SINCE --until UNTIL
   >     sudo shrikectl events show ID
   >
   > If the value is normal input, type back one event id from that row.
   > I will label it legitimate, which adds an exception for that one
   > field on that one route.

   No id, or "not sure": stop. Nothing changes.
3. Dry run, show it, and say the undo *(not yet)*:

   ```sh
   sudo shrikectl --output redacted events label ID legit --dry-run
   ```

   The exception shows as `{path}` and `{name}`. Ask the user to check
   route and field with the same command, without `--output redacted`, in
   their terminal. Say: "Undo: `sudo shrikectl events label ID none`."
   Ask for a yes.
4. On the user's yes, the same command without `--dry-run`. Note the
   time (LABELLED) and the revision it prints.
5. Verify after 10 minutes, with the step 1 command and
   `--since LABELLED` and a new `--until`. Report the rows; you cannot
   tell routes apart, so ask the user to run the same command in their
   terminal and say whether the route is gone. If it is still flagged,
   propose the undo.
6. Do not propose block mode in the same step. Suggest it later, after
   verification, if the user asks.

Undo: `sudo shrikectl --output redacted events label ID none` (removes
exactly the exceptions this label created). By hand:
[docs/false-positives.md#undo](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/false-positives.md#undo).
