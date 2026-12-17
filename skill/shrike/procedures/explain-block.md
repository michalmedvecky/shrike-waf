# Explain a block

1. Find the event.
   - The user has the transaction id from the block page: that is the
     event id.
   - Otherwise ask when it happened, then *(not yet)*:

     ```sh
     sudo shrikectl --output redacted events list --action block --since SINCE --until UNTIL
     ```

     If the user types a client address, add `--client ADDRESS`. If
     several events remain, ask the user to pick the id in a separate
     terminal with the same command without `--output redacted`.
2. Read it *(not yet)*:

   ```sh
   sudo shrikectl --output redacted events show ID
   ```

3. Report the decision: site, config, engine, mode, verdict, reason,
   score, field kind, revision. Say which config blocked it.
4. Ask the user to judge the value:

   > Please look in a separate terminal (not here, so the values stay out
   > of my context):
   >
   >     sudo shrikectl events show ID
   >
   > Is the flagged field normal input? Answer yes or no.

5. Yes: continue with [false-positive](false-positive.md), with this id.
   No: nothing changes; the block was correct.
