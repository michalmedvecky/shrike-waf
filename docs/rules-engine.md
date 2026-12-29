# The rules engine

The `rules` engine checks a few fixed facts about a request that the ML
model does not see. It runs beside the ML engine, in **detect mode only**:
it records what it finds and never blocks a request.

| Reason | What it flags | The finding names |
| --- | --- | --- |
| `rules.redirect_fetch` | A redirect or fetch parameter (see below) whose value is a URL to a loopback, private, link-local or cloud metadata address, or with a non-web scheme (`file:`, `gopher:`, `javascript:` and the like), when the request's own `Host` is public. Also an absolute URL to another site, in every one of these names except `url`. | the parameter (`query`, `form`, `json`, `multipart`); class `redirect_fetch_internal` or `redirect_fetch_external` |
| `rules.script_upload` | An uploaded file, or a file-name parameter (`filename`, `name`, `newname`, `dest` and the like), whose file name ends in a server-side script extension: `.php`, `.php7`, `.phtml`, `.phar`, `.jsp`, `.jspx`, `.asp`, `.aspx`, `.ashx`, `.asmx`, `.cfm`, `.cfml`, `.cgi`, `.sh`. | the upload's part name (`multipart_filename`), or the parameter (`query`, `form`, `json`, `multipart`) |
| `rules.loader_variable` | A query, form, JSON or multipart parameter **name** that is a dynamic-loader or interpreter variable: `LD_*`, `DYLD_*`, `PHPRC`, `PERL5OPT`, `PYTHONPATH`, `NODE_OPTIONS` and 22 more, in exact case. | the parameter name (`query_name`, `form_name`, `json_name`, `multipart_name`) |

In a value that is a URL, only what follows the host counts as the file
name: `dest=http://x.sh` is not flagged by `rules.script_upload`, because
`.sh` there ends a host name, while `dest=http://x.test/shell.php` is.

## Redirect and fetch parameters

`rules.redirect_fetch` reads 19 parameter names, ignoring case:
`checkout_url`, `continue`, `dest`, `destination`, `go`, `image_url`,
`next`, `redir`, `redirect_uri`, `redirect_url`, `redirect`, `return_path`,
`return_to`, `return`, `returnTo`, `rurl`, `target`, `url`, `view`. A
nested name counts by its last key: `user[return_to]` and `a.b[0].next`
are read too.

- **Internal targets** are flagged only when the request's `Host` is
  public: a global IP address, or a name under a public suffix such as
  `shop.example.com`. On an intranet host such as `app.internal`, or a lab
  host such as `shop.test`, links to private addresses are normal and pass.
- **Another site** means another registrable domain: `next=https://login.example.com/`
  on `www.example.com` passes, `next=https://evil.com/` is flagged.
- **A URL's host is read as a browser reads it:** percent-encoding is
  decoded once, and look-alike forms are mapped to ASCII, so
  `http://127%2e0%2e0%2e1/`, `http://ｌｏｃａｌｈｏｓｔ/` and
  `http://169。254。169。254/` are internal targets.
- **The `Host` it reads** is the request's own `Host` header, as the web
  server passes it. Behind a reverse proxy that is the `Host` the proxy
  sends upstream. `X-Forwarded-Host` is not read.

### The public suffix list

Which names are public, and which registrable domain a host belongs to,
come from the [Public Suffix List](https://publicsuffix.org/). `shriked`
reads the first of these files that holds a valid list:

1. `/usr/share/publicsuffix/public_suffix_list.dat`, the system's copy:
   Debian and Ubuntu package `publicsuffix`, Fedora `publicsuffix-list`.
   It is updated with the system.
2. `/usr/share/shrike/public_suffix_list.dat`, a pinned copy installed with
   the `shrike` package.

To use the system's copy, which is updated more often, install it and
restart `shriked`:

```sh
sudo apt install publicsuffix
sudo systemctl restart shriked
```

`shriked` reads the list once, at start: a list installed or updated
later is used after the next restart. At start and at each config apply,
the log names the list used, with its version:

```text
public suffix list loaded for rule R1 path=/usr/share/publicsuffix/public_suffix_list.dat version=2026-12-23_14-22-00_UTC ...
```

If neither file holds a valid list, the log says
`no public suffix list: rule R1 flags nothing`. `rules.redirect_fetch`
then flags nothing; the other rules work as before.

**Licence.** The list is licensed under the Mozilla Public License 2.0,
separately from Shrike (Apache-2.0). The package installs it unmodified, as
a separate file, and its licence text is in `/usr/share/doc/shrike/copyright`.

It has no settings. On a fresh install the daemon creates EngineConfig
`rules-default` and runs it in Policy `default` after `ml-default`:

```yaml
kind: EngineConfig
name: rules-default
engine: rules
spec: {}
```

## Read what it found

A match is recorded as an event with the `would_block` flag and the rule as
its reason. List them:

```sh
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?reason=rules.redirect_fetch"
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?reason=rules.script_upload"
curl -s -H "Authorization: Bearer $TOKEN" "$API/v1/events?reason=rules.loader_variable"
```

A legitimate request that a rule flags is handled like any other false
positive: [Handle a false positive](false-positives.md).

## Detect mode only

A policy that puts a `rules` engine in mode `block` is refused with `422`:

```json
{"kind":"Policy","message":"engine kind rules runs in mode detect only (decision 0019); use detect or off","name":"default","path":"/engines/1/mode"}
```

Mode `off` turns it off. Switching the ML engine to block mode
([Go from detect to block](detect-to-block.md)) does not change it.

## After an upgrade

An install that existed before this engine gets EngineConfig
`rules-default` at the next start, but its Policy `default` is not
changed, so the engine does not run there yet. To run it, append it to the
policy's engine list. This reads the policy and writes it back with one
entry more, so its `body` and `block` settings and the ML engine's mode
stay as they are:

```sh
curl -s -H "Authorization: Bearer $TOKEN" $API/v1/policies/default \
  | jq -c '.engines += [{"config": "rules-default", "mode": "detect"}]' \
  | curl -s -X PUT -H "Authorization: Bearer $TOKEN" $API/v1/policies/default --json @-
```

Expected: `{"changes":[{"kind":"Policy","name":"default","operation":"updated"}],...}`.
If the policy already lists `rules-default`, the API answers `422`
(the config appears more than once) and changes nothing.
