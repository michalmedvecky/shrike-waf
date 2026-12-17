# Install

The install steps live in the operator guide, which is tested; follow it,
do not improvise. This page adds only the checks and the questions.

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
3. Follow the page. Ask before each of these, one at a time:
   - `sudo apt install ...` (installs packages, starts a daemon),
   - editing `/etc/nginx/nginx.conf` (show the one line you add),
   - `sudo nginx -t && sudo systemctl reload nginx` (the user's web
     server; run `nginx -t` first and stop if it fails).
4. Offer agent access *(not yet: the file ships with a later package)*.
   Tell the user:

   > To let me run `shrikectl` without your password, install the drop-in
   > `/usr/share/shrike/sudoers/shrike-agent` with your user name in it.
   > It lets this user run `shrikectl --output redacted` as root: read
   > redacted data **and change WAF policy** without a password. I still
   > ask you in chat before every change.
   >
   >     sudo visudo -cf FILE && sudo install -m 0440 FILE /etc/sudoers.d/shrike-agent

   Never install it yourself. If the file does not exist, skip this step:
   print commands for the user to run instead (SKILL.md, "Running
   commands").
5. Run [verify](verify.md).

Undo: the "Removal" section of the install page.
