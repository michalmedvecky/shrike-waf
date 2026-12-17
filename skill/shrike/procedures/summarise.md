# Summarise

1. Fix the window. Default: the last 24 hours.

   ```sh
   date -u +%Y-%m-%dT%H:%M:%SZ        # UNTIL; SINCE = UNTIL minus the window
   sudo shrikectl --output redacted status
   ```

2. Counts by reason, then rows for the top reason *(not yet)*:

   ```sh
   sudo shrikectl --output redacted events summary --group-by reason --since SINCE --until UNTIL
   sudo shrikectl --output redacted events summary --group-by path,field --reason REASON --since SINCE --until UNTIL
   ```

3. Report, short:
   - total events; `block` vs `would_block`; any `fail_open` or
     `fail_closed` (from `status`);
   - per reason: count;
   - for the top reason, per row: events, distinct clients, field kind.
     Name rows by number only.
   - Point out likely false positives: one row, many clients, middling
     scores, one attack class. Offer [false-positive](false-positive.md).
4. For routes, give the user the same command for a separate terminal:

   > To see which route each row is, run this in a separate terminal (not
   > here, so request data stays out of my context):
   >
   >     sudo shrikectl events summary --group-by path,field --reason REASON --since SINCE --until UNTIL

Nothing changes here, so there is no undo.
