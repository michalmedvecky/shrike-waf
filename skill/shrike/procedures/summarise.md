# Summarise

1. Fix the window. Default: the last 24 hours.

   ```sh
   date -u +%Y-%m-%dT%H:%M:%SZ        # UNTIL; SINCE = UNTIL minus the window
   sudo shrikectl --output redacted status
   sudo shrikectl --output redacted policies list
   ```

2. Counts by action and by reason, then rows for the top reason:

   ```sh
   sudo shrikectl --output redacted events summary --group-by reason --since SINCE --until UNTIL
   sudo shrikectl --output redacted events summary --group-by reason --action block --since SINCE --until UNTIL
   sudo shrikectl --output redacted events summary --group-by reason --action fail_open --since SINCE --until UNTIL
   sudo shrikectl --output redacted events summary --group-by reason --action fail_closed --since SINCE --until UNTIL
   sudo shrikectl --output redacted events summary --group-by path --reason REASON --since SINCE --until UNTIL
   ```

3. Report, short:
   - total events; blocked; detected but allowed (would block); any
     `fail_open` or `fail_closed`; each engine entry's mode (from
     `policies`);
   - per reason: count;
   - for the top reason, per row: events. Name rows by number only.
     Distinct clients and field per row are *(not yet)*.
   - Point out likely false positives: one row with many events, middling
     scores, one attack class. Offer [false-positive](false-positive.md).
4. For routes, give the user the same command for a separate terminal:

   > To see which route each row is, run this in a separate terminal (not
   > here, so request data stays out of my context):
   >
   >     sudo shrikectl events summary --group-by path --reason REASON --since SINCE --until UNTIL

Nothing changes here, so there is no undo.
