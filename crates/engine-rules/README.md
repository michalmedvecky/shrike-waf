# engine-rules

Structural rules beside the ML model, as decision 0019 specifies
([dev-docs/decisions/0019-structural-rules-before-m3.md](../../dev-docs/decisions/0019-structural-rules-before-m3.md)).
Engine kind `rules`, always built into `shriked`. User docs:
[docs/rules-engine.md](../../docs/rules-engine.md).

Owner: team 1 (engine and placement); team 2 owns the rule definitions and
their measurement (#202).

| Rule | Reason | Matches |
| --- | --- | --- |
| R2 script upload | `rules.script_upload` | A `multipart_filename`, or the value of a `query`, `form`, `json` or `multipart` parameter whose name is a file name's (`labels.FILE_NAME`), that ends in a script extension (`labels.SCRIPT_FILE`). |
| R3 loader variable | `rules.loader_variable` | A `query_name`, `form_name`, `json_name` or `multipart_name` that starts with `LD_` or `DYLD_`, or is one of the 28 names of `LOADER_NAMES`. Exact case. |

R1 (redirect and fetch parameters) is not built: it needs the public suffix
list, whose licence (MPL-2.0) waits for the product owner.

- **Same patterns as training.** `labels.SCRIPT_FILE` and
  `labels.FILE_NAME` (`training/shrike_training/labels.py`) are ported
  exactly, as hand-written byte matchers (no regex dependency); the tests
  pin them to the spans Python's `re` gives. A parameter's name is the
  name field right before its value, as in `labels.carries_payload`, so a
  JSON value's name is its key, not its path.
- **One deviation:** in a value that is an absolute or protocol-relative
  URL, only what follows the host is a file name, so
  `dest=http://interact.sh` is not R2 (`.sh` is a top-level domain there).
- **Detect mode only.** A match is `block` with score 1.0, the first
  match's rule as reason, and one finding per matching field (at most 16).
  The policy entry is in mode `detect`, so it is recorded as `would_block`.
  `shriked` refuses mode `block` for kind `rules`; a rule moves to block by
  its own PR (0019 rule 2).
- **No config** (0019 rule 6): the `spec` must be empty.
- **Fail open, bounded:** no error path, no waiting, one pass over the
  fields new in each phase.

```sh
cargo test -p engine-rules
cargo bench -p engine-rules --bench rules
```
