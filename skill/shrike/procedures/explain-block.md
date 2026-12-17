# Explain a block

1. Find the event.
   - The user has the transaction id from the block page: that is the
     event id.
   - Otherwise ask roughly when it happened, then:

     ```sh
     sudo shrikectl --output redacted events list --action block --since SINCE --until UNTIL
     ```

     If one event is listed, take its id. If several are, never ask for
     the client's address or the URL. Ask the user to pick the id in a
     separate terminal and type back only the id:

     > Please run this in a separate terminal (not here, so addresses
     > stay out of my context), and type back only the event id:
     >
     >     sudo shrikectl events list --action block --since SINCE --until UNTIL --client ADDRESS
     >
     > Replace ADDRESS with the client's IP address (or a range such as
     > 203.0.113.0/24); you can also add `--path /some/prefix`.

     If the user types an address or URL here anyway, do not use it or
     repeat it; ask for the id.
2. Read it:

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
