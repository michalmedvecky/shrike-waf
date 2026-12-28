# Verify

1. Status:

   ```sh
   sudo shrikectl --output redacted status
   ```

   Exit `0`: ready. Exit `1`: not ready; report the message and open
   [docs/troubleshoot.md](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/troubleshoot.md) at the matching section.
   Its `journalctl`, log and `curl` commands are for the user: give them
   to the user for their own terminal and ask what they show.

   Then check recent revisions:

   ```sh
   sudo shrikectl --output redacted revisions list --limit 10
   ```

   If any has `cause` `start_repair`, the daemon left out resources that
   no longer validated when it started, so protection may still be
   partial, even if later revisions exist. Tell the user its revision
   number (REPAIR) and ask them to run `sudo shrikectl revisions show
   REPAIR` in their own terminal: the `deleted` entries under `changes`
   name what was left out. Ask whether those resources have been fixed
   since. Do not change modes until they have.
2. Ask the user for one URL that nginx serves on this host, such as
   `https://www.example.com/` (default `http://localhost/`); call it URL.
   Print the time and keep it as a literal (T); shell variables do not
   survive between your shell calls:

   ```sh
   date -u +%Y-%m-%dT%H:%M:%SZ
   ```

   Then send one ordinary request and one synthetic attack to URL. Both
   are yours, so you may see them. Write the printed time in place of T:

   ```sh
   curl -s -o /dev/null -w '%{http_code}\n' "URL"
   curl -s -o /dev/null -w '%{http_code}\n' "URL?id=1'%20OR%20'1'='1"
   sleep 2
   sudo shrikectl --output redacted events list --since T --min-score 0.5
   ```

   If URL already has a query string, use `&id=` instead of `?id=`.
   Never read `/metrics` or other admin API paths with `curl`; only
   `/healthz` is allowed (SKILL.md, "Privacy").
3. Expect one event with a reason such as `ml.sqli`: flag `would_block`
   in detect mode, or action `block` (and `403` from curl) in block mode.
   No event: wait a few seconds and list again. Still none, or no reason
   on any decision: the site may run the capture package's no-op engine;
   see [docs/configure.md#on-the-internal-capture-package](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/configure.md#on-the-internal-capture-package).
4. Modes, for the report:

   ```sh
   sudo shrikectl --output redacted policies list
   ```

5. Report: version, revision, connected connectors and each engine's
   state (from `status`), each engine entry's mode (from `policies`), the
   two HTTP codes, the attack event's id, action, reason and score.

Nothing changes here, so there is no undo.
