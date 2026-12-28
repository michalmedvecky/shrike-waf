# Verify

1. Status:

   ```sh
   sudo shrikectl --output redacted status
   ```

   Exit `0`: ready. Exit `1`: not ready; report the message and open
   [docs/troubleshoot.md](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/troubleshoot.md) at the matching section.
   Its `journalctl`, log and `curl` commands are for the user: give them
   to the user for their own terminal and ask what they show.

   Then the control plane link, from the same output. No `control_plane`
   field: the host has no link (the default); go on. Otherwise read only
   `control_plane.state` and `control_plane.last_error.code` (`url` and
   the error message are left out on purpose). The exit code says
   nothing about the link.

   - `state` `connected`: report "linked". A `last_error` then is an
     old one; report its code as past.
   - `state` `enrolling` or `connecting`: wait for it:

     ```sh
     sudo shrikectl --output redacted status --wait 60s
     ```

     Exit `0`: linked, health `ok` and every engine `ready`. Exit `1`
     can also mean failed health or an engine that is not ready, so read
     the problem `type` on stderr. Only
     `urn:shrike:problem:not-connected` is the link; its `detail` names
     the state and code, for example
     `{"detail":"the control plane link is enrol_failed; last error token_file_missing at 2026-12-28T14:15:08.652Z; see journalctl -u shriked","title":"The control plane link is not connected","type":"urn:shrike:problem:not-connected"}`;
     go on as below. Any other `type`: handle it as an exit `1` of the
     first status command above, not as a link failure.
   - Any other `state`: find the code in the table
     in [docs/control-plane.md, "Check the link"](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/control-plane.md#check-the-link)
     and give the user its "Fix" line. Ask them to read the full
     message in their own terminal, not through you, since it names the
     exact command to run:

     ```sh
     sudo shrikectl status
     ```

     The message, the url and the instance id stay with the user; do
     not ask them to paste these. Ask only whether they fixed it and
     restarted `shriked`, then run
     `sudo shrikectl --output redacted status --wait 60s`. Requests are
     inspected whatever the link does, so go on with the next step.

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

5. Report: version, revision, connected connectors, each engine's state
   and the link's state and error code (from `status`), each engine
   entry's mode (from `policies`), the two HTTP codes, the attack event's
   id, action, reason and score.

Nothing changes here, so there is no undo.
