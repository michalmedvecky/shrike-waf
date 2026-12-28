# The rules engine

The `rules` engine checks a few fixed facts about a request that the ML
model does not see. It runs beside the ML engine, in **detect mode only**:
it records what it finds and never blocks a request.

| Reason | What it flags | The finding names |
| --- | --- | --- |
| `rules.script_upload` | An uploaded file, or a file-name parameter (`filename`, `name`, `newname`, `dest` and the like), whose file name ends in a server-side script extension: `.php`, `.php7`, `.phtml`, `.phar`, `.jsp`, `.jspx`, `.asp`, `.aspx`, `.ashx`, `.asmx`, `.cfm`, `.cfml`, `.cgi`, `.sh`. | the upload's part name (`multipart_filename`), or the parameter (`query`, `form`, `json`, `multipart`) |
| `rules.loader_variable` | A query, form, JSON or multipart parameter **name** that is a dynamic-loader or interpreter variable: `LD_*`, `DYLD_*`, `PHPRC`, `PERL5OPT`, `PYTHONPATH`, `NODE_OPTIONS` and 22 more, in exact case. | the parameter name (`query_name`, `form_name`, `json_name`, `multipart_name`) |

In a value that is a URL, only what follows the host counts as the file
name: `dest=http://x.sh` is not flagged, because `.sh` there ends a host
name, while `dest=http://x.test/shell.php` is.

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
