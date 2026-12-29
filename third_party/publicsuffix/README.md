# Public Suffix List (vendored, unmodified)

`public_suffix_list.dat` is the [Public Suffix List](https://publicsuffix.org/),
used by rule R1 of the rules engine (`crates/engine-rules`, decision 0019, #202).

- **Licence:** Mozilla Public License 2.0 ([`LICENSE`](LICENSE), from the list's
  repository). The file stays under MPL-2.0 and Shrike's code stays under
  Apache-2.0. This directory holds only the list, so MPL's file-level terms apply to
  that one file. The product owner approved the list on 2026-12-29.
- **Unmodified:** the file is byte for byte what `https://publicsuffix.org/list/public_suffix_list.dat`
  served. A test (`vendored_list_is_the_pinned_file` in `crates/engine-rules`) checks
  its SHA-256.
- **Pinned version:**

| | |
| --- | --- |
| `// VERSION:` | `2026-12-23_14-22-00_UTC` |
| `// COMMIT:` | `fb7b2f6c14cfb03225337305b59adbc9a0fadc1e` (github.com/publicsuffix/list) |
| SHA-256 | `1e517643606d13f3eff2f0b10e76e2617a257784f0737cd1e75e11134b6b52c7` |

**How the daemon uses it.** Nothing is compiled in. At run time, `shriked` reads the
first valid list among these:

1. `/usr/share/publicsuffix/public_suffix_list.dat`, the system's copy (Debian and
   Ubuntu package `publicsuffix`, Fedora `publicsuffix-list`);
2. `/usr/share/shrike/public_suffix_list.dat`, this file as the `shrike` package
   installs it.

It logs the path, version and commit of the list it loaded. Without a list, R1 flags
nothing. See [docs/rules-engine.md](../../docs/rules-engine.md).

**Updating.** Download the file from the URL above, without changes. Then update the
table above and the SHA-256 in the test, in one pull request.
