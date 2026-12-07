# C5: normaliser output and Python bindings

Status: draft for P2 (work package W3, issue #16). Owner: team 1. Consumer:
team 2 (ML engine at runtime, training pipeline through the bindings).

Section 3.2 of the [spec](../spec/spec.md) is the source of truth for the
normalised view. This page records every choice the spec leaves open, so
that the view is the same in the daemon, in the ML engine and in training
(spec 10.1), and so that ambiguous input is handled as written down (spec
12.1). The implementation is `shrike_core::normaliser` in
[`crates/shrike-core`](../../crates/shrike-core/README.md); the Python module
is in [`bindings/python`](../../bindings/python/README.md). Both pass the
golden vectors in [`testdata/normaliser/`](../../testdata/normaliser/README.md),
which pin every rule below.

The field types (`Field`, `LocationKind` and its numeric ids,
`NormalisedView`, `FieldRef`, `NORMALISER_VERSION`) are contract C1
([core.md](core.md)). This page is about what goes into them.

Items marked **(gap fill)** add something the spec does not say. They need
the architect's confirmation (spec 14.4) before C5 is final; until then they
bind the implementations as written here.

## Version

`NORMALISER_VERSION` is **1**. It is raised on any change to the output for
any input: a field added, removed, reordered, named or decoded differently,
or a different `partial_parse`. Model bundles record it, and the ML engine
refuses a bundle trained with another version (spec 9.3). Each golden vector
carries the version it was written for, and the tests fail when it differs.

## The view

A view is a list of fields and the `partial_parse` flag. Each field has a
location kind, a name, the raw bytes and the decoded bytes. All four are
bytes, never text.

### Order

1. One `path` field, always, even when the path is empty.
2. For each query parameter, in order: a `query_name` field, then a `query`
   field.
3. For each request header in received order: nothing if the header is
   skipped, `cookie` fields if it is a `Cookie` header, otherwise one
   `header` field.
4. The body's fields (below), when the body state is `complete` or
   `truncated` and the body is not empty.

The view built when only the headers are known is therefore a prefix of the
view built after the body arrives (C1 rule for W3). A field's position
identifies it within a view.

### Names

| Kind | Name | Raw | Decoded |
| --- | --- | --- | --- |
| `path` | empty | the target up to the first `?` | decoded path |
| `query_name` | decoded parameter name | raw parameter name | decoded parameter name |
| `query` | decoded parameter name | raw value | decoded value |
| `header` | decoded header name, original case | raw value | decoded value |
| `cookie` | decoded cookie name | raw value | decoded value |
| `form_name`, `form` | as `query_name`, `query` | | |
| `json_name` | path of the key, such as `user.name` | the key as written, escapes included | decoded key |
| `json` | path of the string, such as `user.tags[0]` | the string as written, escapes included, without the quotes | decoded string |
| `multipart` | decoded `name` parameter of the part | text part: the content; file part: the `filename` parameter | decoded |
| `body_raw` | empty | the body, or the data past a limit | decoded |

Names longer than 1024 bytes (`FieldRef::MAX_NAME_BYTES`) are cut as C1
describes and set `partial_parse`. Values are never cut.

### Decoding

`decode(kind, raw)` gives every field's decoded bytes; for every field,
`decode(field.kind, field.raw) == field.decoded`. Steps, in order:

1. `json` and `json_name` only: JSON string escapes are resolved; `\uXXXX`
   becomes UTF-8, a surrogate pair one character. A lone surrogate escape is
   kept literally (six bytes) and sets `partial_parse`, because parsers
   disagree on it. **(gap fill)**
2. `query`, `query_name`, `form`, `form_name` only: every `+` becomes a
   space (spec rule 2). This happens **once**, before percent-decoding, so
   `%2B` decodes to `+` and stays `+`. **(gap fill)**
3. Every kind: percent-decoding, repeated until a round decodes nothing, at
   most three rounds (spec rule 1). `%` not followed by two hex digits is
   kept literally; `%u0041` (IIS) is not an escape. **(gap fill: percent-
   decoding applies to every kind, including headers, cookies, JSON strings
   and the body, because spec rule 1 names no kind.)**

Nothing is case-folded or Unicode-normalised, and invalid UTF-8 is kept
(spec rule 3). Decoded bytes are never longer than raw bytes.

### Path: dot segments stay visible (issue #49)

The path is decoded like any value and nothing else: dot segments are
**never resolved**, slashes are never merged, backslashes are kept.

| Target | Decoded `path` |
| --- | --- |
| `/a/../b` | `/a/../b` |
| `/a/%2e%2e/b` | `/a/../b` |
| `/a/%252e%252e/b` | `/a/../b` |
| `/a/./b` | `/a/./b` |
| `/a%2f..%2fb` | `/a/../b` |

Why: exceptions match the normalised `path` (C3, `PathMatch`), and the
admin API rule is that a path containing a `.` or `..` segment never matches
an exception. If the normaliser resolved `/health/../admin` to `/admin`, or
`/health/%2e%2e/admin` to anything without `..`, the pipeline could not see
that the request tried to climb out of an excepted prefix, and
`prefix: /health/` would hide `/health/../admin` from the engines. With the
segments visible after decoding (encoded ones included, up to three rounds),
the pipeline (W4) applies the rule on the decoded path alone. The engines
also see the traversal itself, which is the signal the `traversal` class
needs.

The target is taken as it is: an absolute-form target
(`http://host/a?b`) gives the path `http://host/a`, which no path exception
matches; an asterisk-form target gives `*`. A fragment (`#`) is not split
off. **(gap fill)**

### Query and form parameters (gap fill)

- Pairs are separated by `&` only; `;` is part of the value.
- Empty pairs (`a=1&&b=2`, a trailing `&`) give no fields.
- The first `=` splits name and value; a pair without `=` has an empty
  value.
- Repeated parameters are all kept, in order, and do **not** set
  `partial_parse`: `a=1&a=2` and `a[]=1&a[]=2` are how ordinary forms send
  lists, and flagging them would make the flag useless as a signal.

### Headers

Skipped (`SKIPPED_HEADERS`, compared without regard to ASCII case): `Host`,
`Content-Length`, `Connection`, `Accept-Encoding`, `Transfer-Encoding`,
`Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Proxy-Connection`. They say how
the message travels, not what it asks for. **(gap fill: the spec lists the
first four "and similar transport headers")** `Content-Type` is not skipped:
it is attacker-controlled and has carried attacks.

Header names are decoded like values (C1 says names are decoded like their
value). Repeated headers give one field each.

### Cookies (gap fill)

Each `Cookie` header (HTTP/2 may send several) becomes `cookie` fields in
its place: pairs separated by `;`, spaces and tabs trimmed around names and
values, the first `=` splits, a pair without `=` is a value with an empty
name (RFC 6265bis), empty pairs are skipped. Quotes around a value are kept.
There is no plus rule.

### Body

The body kind comes from the `Content-Type` header; its media type (before
any `;`, trimmed) compares without regard to ASCII case. **(gap fill)**

| Media type | Fields |
| --- | --- |
| `application/x-www-form-urlencoded` | `form_name`, `form`, as for the query |
| `application/json`, or any `type/subtype+json` | `json_name`, `json` |
| `multipart/form-data` with a usable `boundary` | `multipart` |
| anything else, or no `Content-Type` | one `body_raw` field: the whole body |

More than one `Content-Type` header is ambiguous: the body is one `body_raw`
field and `partial_parse` is set. So is `multipart/form-data` without a
boundary, with two, with one longer than 70 bytes (RFC 2046) or with a
backslash in a quoted boundary.

A truncated body (body state `truncated`) is split as far as it goes.

#### JSON (gap fill)

- Strict RFC 8259 syntax, except that bytes at or above 0x80 inside strings
  are kept whatever they are (spec rule 3).
- Every key is a `json_name` field; every string value is a `json` field.
  Numbers, `true`, `false` and `null` are checked but give no field. Order
  is document order: a key, then its value.
- Paths join keys with `.` and add `[n]` for array elements: `a.b[0].c`; a
  string at the root has an empty name, a root array gives `[0]`. Keys are
  not escaped, so `{"a.b":"x"}` and `{"a":{"b":"x"}}` both name `a.b`.
- A repeated key within one object sets `partial_parse` (RFC 8259 says names
  SHOULD be unique, and parsers keep the first or the last); both are kept.
- Depth: at most 32 nested arrays and objects (spec rule 4). The container
  that would be the 33rd level, and everything after it, becomes one
  `body_raw` field and sets `partial_parse`.
- A syntax error (malformed JSON, trailing data after the root value, a
  truncated body) makes the data **from the start of the token where the
  error was found** to the end of the body one `body_raw` field, and sets
  `partial_parse`. A string cut by truncation is therefore still inspected
  whole. Fields before the error stay. When that data is empty (the body
  ends between tokens), no `body_raw` field is added but `partial_parse` is
  still set.

#### Multipart (gap fill)

- RFC 7578 and RFC 2046 section 5.1, strict on structure. Lines end in
  CRLF. A delimiter is `--boundary` at the start of the body or after CRLF,
  followed by `--` (the end) or optional spaces and tabs and CRLF.
- `--boundary` followed by anything else is content, not a delimiter, and
  sets `partial_parse` (parsers disagree on it).
- The preamble before the first delimiter and the epilogue after the last
  are ignored, as RFC 2046 requires.
- Each part's `Content-Disposition` gives `name` and `filename`. A part with
  `filename` is a file part: its field's value is the filename and its
  content is not inspected (spec 3.2). `filename*` counts as a filename,
  kept undecoded, and sets `partial_parse` (RFC 7578 section 4.2 says not to
  send it). Other part headers (`Content-Type`,
  `Content-Transfer-Encoding`) are ignored.
- A quoted parameter value ends at the first `"` not preceded by a
  backslash; backslashes are kept in the value and set `partial_parse`,
  because servers disagree on whether they escape.
- `partial_parse` is also set for a part without `Content-Disposition` or
  without `name` (its name is empty), a repeated `name` or `filename`, a
  disposition type other than `form-data`, and a complete body (state
  `complete`) without the close delimiter. A truncated body without it does
  not set the flag: the cut is expected and the last part's content up to
  the cut is its value.
- Broken structure (no delimiter at all, which includes bare-LF bodies; a
  part header line without a colon or folded; headers that never end) makes
  the data from the start of the broken part (its delimiter) to the end of
  the body one `body_raw` field, and sets `partial_parse`.

### Limits

- **Fields.** At most 512 fields per view (`MAX_FIELDS`, spec rule 4),
  counting the overflow field. The fields before the body take at most 511,
  so one slot is always left for the body. **(gap fill)**
- When a limit is hit, the data not yet split into fields becomes one
  `body_raw` field (the overflow field) and `partial_parse` is set (spec
  rule 4). What "the remaining data" is **(gap fill)**:
  - in the query: the rest of the query string from the first pair that did
    not fit, then each remaining non-skipped header as `name: value`, joined
    with CRLF;
  - in the headers: each remaining non-skipped header as `name: value`,
    joined with CRLF (for a `Cookie` header cut in the middle, `Cookie:`
    and the rest of its value);
  - in the body: the body from the first pair, key, string or part that did
    not fit to its end. When the fields before the body are full, the whole
    body is the last field.
- A query or form pair is added whole or not at all (it needs two slots).
- So nothing is lost for inspection by hitting a limit: every name and
  value in the target, the non-skipped headers and the body ends up in some
  field. What is left out by design is syntax (separators, JSON
  punctuation, multipart delimiters and part headers), JSON numbers and
  literals, file contents, and the multipart preamble and epilogue.
- **Work and memory.** Linear in the request size: no recursion, no
  backtracking (multipart delimiters are found with a linear-time search),
  at most three decoding passes per value, field names copied at most 1024
  bytes. Measured by `cargo bench -p shrike-core --bench normaliser`
  (`crates/shrike-core/README.md`).

### `partial_parse`

Set when, and only when, some part of the request was not split into fields
the way its format defines, or was ambiguous:

- a field limit or the JSON depth limit was hit, or a name was cut;
- the JSON body is malformed or truncated mid-token, has a lone surrogate
  escape or a repeated key;
- the multipart body is broken, or has one of the conditions listed above;
- the `Content-Type` is repeated, or a multipart boundary is unusable.

Engines may treat it as a signal; events record it (spec 6.7).

## Rust API

In `shrike_core::normaliser` (rustdoc is the reference):

| Item | Meaning |
| --- | --- |
| `normalise(&Request, &Bytes, BodyState) -> NormalisedView` | The view of a request from its parts; equal to `Transaction::parsed()` for the same request and body. Only the target, headers and body are read. |
| `decode(LocationKind, &[u8]) -> Vec<u8>` | Decodes one value as the normaliser decodes a field of that kind. |
| `MAX_FIELDS` (512), `MAX_JSON_DEPTH` (32), `MAX_DECODE_ROUNDS` (3) | The limits. |
| `SKIPPED_HEADERS` | The skipped header names, lowercase. |

Raw values and unchanged decoded values share the request's buffers
(`Bytes`); nothing is copied for a value that decoding does not change.

## Python bindings

The module `shrike_core` (CPython 3.10 or later, one abi3 build for all
versions), built from [`bindings/python`](../../bindings/python/README.md).
It calls the Rust normaliser; there is no Python reimplementation.

```python
import shrike_core

fields, partial_parse = shrike_core.normalise(
    b"POST", b"/login?next=%2F",
    [(b"Content-Type", b"application/x-www-form-urlencoded")],
    b"user=alice&pw=x", "complete")
# fields == [("path", b"", b"/login", b"/login"),
#            ("query_name", b"next", b"next", b"next"),
#            ("query", b"next", b"%2F", b"/"),
#            ("header", b"Content-Type", b"application/x-www-form-urlencoded", b"..."),
#            ("form_name", b"user", b"user", b"user"), ...]
shrike_core.decode("query", b"a+b%2527")  # b"a b'"
```

| Name | Meaning |
| --- | --- |
| `normalise(method, target, headers, body=b"", body_state="none")` | `method`, `target`, `body`: bytes. `headers`: a sequence of `(name, value)` bytes pairs in received order. `body_state`: `"none"`, `"complete"` or `"truncated"`; the body is ignored for `"none"`. Returns `(fields, partial_parse)`: a list of `(kind, name, raw, decoded)` tuples, `kind` a str from `LOCATION_KINDS`, the rest bytes; and a bool. The interpreter lock is released while the request is normalised. |
| `decode(kind, value)` | `kind`: a str from `LOCATION_KINDS`; `value`: bytes. Returns bytes. |
| `NORMALISER_VERSION` | int, equal to the Rust constant. |
| `LOCATION_KINDS` | tuple of the kind names in id order: `LOCATION_KINDS[i]` has id `i` (`LocationKind::as_u8`), the id the model's location tokens use. |
| `MAX_FIELDS`, `MAX_JSON_DEPTH` | ints. |

Errors: `ValueError` for an unknown kind or body state, `TypeError` for a
str where bytes are expected.

**Equality with Rust.** `crates/shrike-core/tests/normaliser.rs` and
`bindings/python/tests/test_golden.py` run the same golden vectors and both
must match them exactly, field for field and in `partial_parse`; CI runs
both on every pull request (`scripts/check test`, `scripts/check python`).

## Open questions for team 2

Raised on the W3 pull request; answers change this page (and, where noted,
C1) before C5 is final.

1. **Names as values.** Header names, cookie names and multipart part names
   are only field names; no field carries them as a value, so an engine
   that scores `decoded` never sees them (query, form and JSON names do
   have `*_name` kinds). Attacks in cookie names exist. Adding
   `cookie_name` (and possibly `header_name`, `multipart_name`) is a C1
   change to `LocationKind` (new ids 11 and up, append-only) and a
   normaliser version bump. Wanted for the first model?
2. **File part or text part.** Both are `multipart`; a filename and a text
   value cannot be told apart except by name. Is that enough for the
   model's location token, or is a separate kind wanted (C1 change)?
3. **JSON path ambiguity.** Keys are joined unescaped (`a.b`). Fine for
   features and exceptions, or should keys with `.`, `[` or `]` be quoted?
4. **Overflow content.** The `body_raw` overflow field mixes the rest of the
   query and `name: value` header lines. Is a single field with that
   content usable for training, or should it be split per source (which
   would need more than one overflow slot)?
5. **Python shape.** Tuples `(kind, name, raw, decoded)` with `kind` as a
   str. If the `extract` stage wants kind ids, `LOCATION_KINDS.index(kind)`
   gives them; a variant returning ids directly is cheap to add.

## Changing this contract

Any change to the output raises `NORMALISER_VERSION`, regenerates the golden
vectors and needs the approval of the team 2 lead (models must be retrained)
and the architect (spec 3.2). Additions to the Python module that do not
change existing results (new functions, such as the prefilter and windowing
of W12) need only the team 2 lead.
