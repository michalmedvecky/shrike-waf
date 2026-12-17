# Install

The install steps live in the operator guide, which is tested. Run only
its sections 1 and 2 as written; this page replaces the rest (section 3
reads the admin API with `curl`, section 4 reads the token and request
data, both forbidden to you by SKILL.md, "Privacy").

1. Check the host. Report what you find; stop if a check fails.

   ```sh
   . /etc/os-release && echo "$ID $VERSION_ID"   # Debian 12 or 13
   nginx -v 2>&1                                 # Debian's own nginx
   systemctl is-active shriked                   # already installed?
   ```

   If `shriked` is already active, go to [verify](verify.md).
2. Open the install page that applies, from
   [docs/README.md](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/README.md). Today that is the
   [internal capture package](https://github.com/michalmedvecky/shrike-waf/blob/main/docs/install-internal-deb.md): not for
   production. Say so to the user and ask whether to go on.
3. Run the page's sections "1. Install" and "2. Enable the module in
   nginx", nothing else. Ask before each of these, one at a time:
   - `sudo apt install ...` (installs packages, starts a daemon),
   - editing `/etc/nginx/nginx.conf` (show the one line you add),
   - the `ln -s` that enables the module snippet (show the exact command),
   - `sudo nginx -t && sudo systemctl reload nginx` (the user's web
     server; run `nginx -t` first and stop if it fails).

   Any `journalctl` line in section 1 is for the user's own terminal, not
   for you.

   Skip sections "3. Check that nginx reaches the daemon" and "4. Read the
   recorded requests": [verify](verify.md) replaces them. If anything
   fails and the page's "If it does not work" table points to
   `journalctl`, `/var/log/nginx` or `/metrics`, do not run it: give the
   user the command for their own terminal and ask them what it says,
   in their words, without pasting request data.
4. Offer agent access *(not yet: the file ships with a later package)*.
   Tell the user:

   > To let me run `shrikectl` without your password, install the drop-in
   > `/usr/share/shrike/sudoers/shrike-agent` with your user name in it.
   > It lets this user run `shrikectl --output redacted` as root: read
   > redacted data **and change WAF policy** without a password. I still
   > ask you in chat before every change.
   >
   >     sudo visudo -cf FILE && sudo install -m 0440 FILE /etc/sudoers.d/shrike-agent

   Never install it yourself. Check with
   `test -f /usr/share/shrike/sudoers/shrike-agent && echo present`. If it
   is not present (today), skip this step: print commands for the user to
   run instead (SKILL.md, "Running commands").
5. Run [verify](verify.md).

Undo: the "Removal" section of the install page.
