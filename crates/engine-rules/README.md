# engine-rules

Structural rules beside the ML model, as decision 0019 specifies
([dev-docs/decisions/0019-structural-rules-before-m3.md](../../dev-docs/decisions/0019-structural-rules-before-m3.md)).
Engine kind `rules`, always built into `shriked`. User docs:
[docs/rules-engine.md](../../docs/rules-engine.md).

Owner: team 1 (engine and placement); team 2 owns the rule definitions and
their measurement (#202).

| Rule | Reason | Matches |
| --- | --- | --- |
| R1 redirect and fetch | `rules.redirect_fetch` | A `query`, `form`, `json` or `multipart` value under one of the 19 names of decision 0015 (last key segment, ASCII case ignored). **Internal** (class `redirect_fetch_internal`): a URL to a loopback, private, link-local or metadata host, or a non-web scheme, when the request's `Host` is public. **External** (`redirect_fetch_external`): an absolute URL to another registrable domain, in every name but `url`. Module `r1`. |
| R2 script upload | `rules.script_upload` | A `multipart_filename`, or the value of a `query`, `form`, `json` or `multipart` parameter whose name is a file name's (`labels.FILE_NAME`), that ends in a script extension (`labels.SCRIPT_FILE`). |
| R3 loader variable | `rules.loader_variable` | A `query_name`, `form_name`, `json_name` or `multipart_name` that starts with `LD_` or `DYLD_`, or is one of the 28 names of `LOADER_NAMES`. Exact case. |

- **R1 is 0015's recommended variant** (0019): registrable domains, and
  internal targets only from a public `Host`. A URL to an internal host is
  never external: from an intranet `Host` it passes. A URL's host is
  percent-decoded once and IDNA-mapped (fullwidth ASCII, ideographic dots,
  circled letters and digits, ignored code points) before it is classified
  (#265); a host a client would refuse after that is not flagged. The `Host` is the
  request's own header (#202), never `X-Forwarded-Host`.
- **Public suffix list** (module `psl`): read at run time, unmodified, from
  `/usr/share/publicsuffix/public_suffix_list.dat` (the system's), then
  `/usr/share/shrike/public_suffix_list.dat` (the pinned copy in
  [`third_party/publicsuffix`](../../third_party/publicsuffix/README.md),
  MPL-2.0, approved by the product owner on 2026-12-29). Our own parser
  (punycode for Unicode rules), no crate: the crates embed their own copy.
  Each build logs the list's path, version and commit. Without a valid
  list R1 flags nothing (fail open).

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
