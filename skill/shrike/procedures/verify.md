# Verify

1. Status:

   ```sh
   sudo shrikectl --output redacted status
   ```

   Exit `0`: ready. Exit `1`: not ready; report the message and open
   [docs/troubleshoot.md](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/troubleshoot.md) at the matching section.
2. Ask the user for one URL that nginx serves (default
   `http://localhost`). Note the time, then send one ordinary request and
   one synthetic attack. Both are yours, so you may see them.

   ```sh
   T=$(date -u +%Y-%m-%dT%H:%M:%SZ); echo $T
   curl -s -o /dev/null -w '%{http_code}\n' "http://localhost/"
   curl -s -o /dev/null -w '%{http_code}\n' "http://localhost/?id=1'%20OR%20'1'='1"
   sleep 2
   sudo shrikectl --output redacted events list --since $T --min-score 0.5
   ```
   *(`events list`: not yet)*
3. Expect one event with a reason such as `ml.sqli`: flag `would_block`
   in detect mode, or action `block` (and `403` from curl) in block mode.
   No event: wait a few seconds and list again. Still none, or no reason
   on any decision: the site may run the capture package's no-op engine;
   see [docs/configure.md#on-the-internal-capture-package](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/configure.md#on-the-internal-capture-package).
4. Report: version, revision, each engine and its mode, the two HTTP
   codes, the attack event's id, reason and flag.

Nothing changes here, so there is no undo.
