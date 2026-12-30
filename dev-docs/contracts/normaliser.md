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

## Choices to confirm

Each **gap fill** adds something the spec does not say. They need the
architect's confirmation (spec 14.4) before C5 is final; until then they
bind the implementations as written.

| # | Gap fill | Section |
| --- | --- | --- |
| G1 | A lone surrogate escape in JSON is kept literally and sets `partial_parse`. | [Decoding](#decoding) |
| G2 | `+` becomes a space once, before percent-decoding, also in `query_name` and `form_name`. | [Decoding](#decoding) |
| G3 | Percent-decoding applies to every kind (headers, cookies, JSON strings, the body), since rule 1 names no kind. | [Decoding](#decoding) |
| G4 | An escape left after the third round sets `partial_parse`. | [Decoding](#decoding) |
| G5 | The target is taken as it is: absolute form stays in the path, a fragment is not split off. | [Path](#path-dot-segments-stay-visible-issue-49) |
| G6 | Query and form syntax: `&` only, empty pairs skipped, the first `=` splits. | [Query and form](#query-and-form-parameters) |
| G7 | The skip list beyond the four headers the spec names. | [Headers](#headers) |
| G8 | Cookie syntax (RFC 6265bis): `;` separators, trimming, a pair without `=` has an empty name. | [Cookies](#cookies) |
| G9 | Media type matching, and `partial_parse` for PHP-style separators, an unknown charset and any content coding. | [Body](#body) |
| G10 | JSON: strict syntax, path names, key quoting, duplicate keys, the error fallback. | [JSON](#json) |
| G11 | Multipart: strict framing, the whole-body fallback where parsers disagree, when a part counts as a file. | [Multipart](#multipart) |
| G12 | The fields before the body take at most 511 slots; what the overflow field holds. | [Limits](#limits) |
| G13 | The view reports where each field's raw bytes are in the request (spans), for event redaction (C7). | [Raw spans](#raw-spans) |

**Spec changes:** spec 3.2 rule 3 now excepts fullwidth ASCII (decision
0021, normaliser version 3).

**Divergences from the spec: none.** The first draft kept duplicate
parameters without `partial_parse`, against spec 12.1; this version follows
12.1 (team 1 lead decision on PR #56).

**Spec changes made with this contract** (approved by team 2 as the
consumer, recorded for the P2 phase report): the location kinds
`cookie_name` (11), `multipart_name` (12) and `multipart_filename` (13) are
added to spec 3.2, C1 and the admin API's `LocationKind` enum; a multipart
file part's content is inspected when parsers could disagree on whether it
is a file.

## Version

`NORMALISER_VERSION` is **3**. It is raised on any change to the output for
any input: a field added, removed, reordered, named or decoded differently,
or a different `partial_parse`. Model bundles record it, and the ML engine
refuses a bundle trained with another version (spec 9.3). Each golden vector
carries the version it was written for, and the tests fail when it differs.
Version 1 was the first review round of PR #56; no model was trained on it.
Version 3 folds fullwidth ASCII ([Decoding](#decoding) step 4, decision
0021); bundles trained on version 2 must be retrained.

## Location kind ids

| Id | Kind | Id | Kind |
| --- | --- | --- | --- |
| 0 | `path` | 7 | `json` |
| 1 | `query` | 8 | `json_name` |
| 2 | `query_name` | 9 | `multipart` |
| 3 | `header` | 10 | `body_raw` |
| 4 | `cookie` | 11 | `cookie_name` |
| 5 | `form` | 12 | `multipart_name` |
| 6 | `form_name` | 13 | `multipart_filename` |

Ids are **append-only and never reused**: a new kind takes the next id, and
an id is never renumbered or given to another kind. The training pipeline
may store ids in its datasets.

## The view

A view is a list of fields and the `partial_parse` flag. Each field has a
location kind, a name, the raw bytes and the decoded bytes. All four are
bytes, never text.

### Order

1. One `path` field, always, even when the path is empty.
2. For each query parameter, in order: a `query_name` field, then a `query`
   field.
3. For each request header in received order: nothing if the header is
   skipped, a `cookie_name` and a `cookie` field per cookie if it is a
   `Cookie` header, otherwise one `header` field.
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
| `cookie_name`, `cookie` | as `query_name`, `query` | | |
| `form_name`, `form` | as `query_name`, `query` | | |
| `json_name` | path of the key, such as `user.name` | the key as written, escapes included | decoded key |
| `json` | path of the string, such as `user.tags[0]` | the string as written, escapes included, without the quotes | decoded string |
| `multipart_name` | decoded `name` parameter of the part | raw `name` parameter | decoded `name` parameter |
| `multipart` | as `multipart_name` | the content of the part | decoded |
| `multipart_filename` | as `multipart_name` | the `filename` parameter | decoded |
| `body_raw` | empty | the body, or the data past a limit | decoded |

Names longer than 1024 bytes (`FieldRef::MAX_NAME_BYTES`) are cut as C1
describes and set `partial_parse`. Values are never cut. Header names are
not values: nginx drops header names outside the token characters by
default, so a `header_name` kind would add a field per header for almost no
signal (team 2 decision).

### Decoding

`decode(kind, raw)` gives every field's decoded bytes; for every field,
`decode(field.kind, field.raw) == field.decoded`. Steps, in order:

1. `json` and `json_name` only: JSON string escapes are resolved; `\uXXXX`
   becomes UTF-8, a surrogate pair one character. A lone surrogate escape is
   kept literally (six bytes) and sets `partial_parse`, because parsers
   disagree on it. (G1)
2. `query`, `query_name`, `form`, `form_name` only: every `+` becomes a
   space (spec rule 2). This happens **once**, before percent-decoding, so
   `%2B` decodes to `+` and stays `+`. (G2)
3. Every kind: percent-decoding, repeated until a round decodes nothing, at
   most three rounds (spec rule 1). `%` not followed by two hex digits is
   kept literally. (G3) When the third round still leaves a `%XX` escape, as
   in `%2525252e`, the escape stays and `partial_parse` is set: a backend
   that decodes once more reads something else, so a limit was hit in the
   sense of rule 4. (G4)
4. Every kind: fullwidth ASCII is folded (decision 0021). The UTF-8 of
   U+FF01 to U+FF5E becomes the ASCII byte U+0021 to U+007E, and that of
   U+3000 (ideographic space) a space. This happens **once, after the last
   percent-decoding round**:
   - `%EF%BC%9C` and `%25EF%25BC%259C` both decode to `＜`, then fold to `<`;
   - an escape that folding makes stays: `％２７` becomes `%27`, which is
     not decoded and does not set `partial_parse`;
   - a fullwidth `＋` becomes `+`, after step 2, so it stays `+`;
   - JSON escapes (step 1) resolve first, so `\uFF07` becomes `'`.

   A byte sequence folds only where a UTF-8 decoder reads that character.
   Invalid UTF-8 around it stays as bytes. Names fold with their values, so
   `ｉｄ` repeats `id` (a duplicate, which sets `partial_parse`).

Nothing else is case-folded or Unicode-normalised, and invalid UTF-8 is kept
(spec rule 3, with the exception of step 4). Raw bytes are never folded.
Decoded bytes are never longer than raw bytes.

**Residuals.** Some encodings reach the decoded value unresolved on
purpose, because only some backends resolve them: `%u002e` (IIS `%u`
escapes), overlong UTF-8 such as `%c0%ae` (decoded to the bytes `C0 AE`,
never to `.`), and `..%00` (decoded to `..` and a NUL byte). A path holding
them has no visible dot segment. The pipeline's exception check handles
these (follow-up to PR #55, issue #62); engines see the bytes.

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
| `/a/%2525252e%2525252e/b` | `/a/%2e%2e/b`, and `partial_parse` (G4) |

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
off. (G5)

### Query and form parameters

- Pairs are separated by `&` only; `;` is part of the value. (G6)
- Empty pairs (`a=1&&b=2`, a trailing `&`) give no fields. (G6)
- The first `=` splits name and value; a pair without `=` has an empty
  value. (G6)
- Repeated names are all kept, in order, and **set `partial_parse`**, as
  spec 12.1 lists duplicate parameters as ambiguous input: backends keep the
  first, the last, or all of them. Names compare as decoded bytes, case
  included; the query and the form body are counted separately. This
  includes PHP list names such as `a[]=1&a[]=2`.

Parameter pollution: ASP.NET joins repeated values with `,`, so
`a=1' /*&a=*/ OR 1=1` reaches it as one string, while the normaliser gives
two fields that are scored apart. The flag tells engines; joining values is
an engine and augmentation concern, not a normaliser one.

### Headers

Skipped (`SKIPPED_HEADERS`, compared without regard to ASCII case): `Host`,
`Content-Length`, `Connection`, `Accept-Encoding`, `Transfer-Encoding`,
`Keep-Alive`, `TE`, `Trailer`, `Upgrade`, `Proxy-Connection`. They say how
the message travels, not what it asks for. (G7: the spec lists the first
four "and similar transport headers".) `Content-Type` is not skipped: it is
attacker-controlled and has carried attacks.

Header names are decoded like values (C1 says names are decoded like their
value). Repeated headers give one field each.

### Cookies

Each `Cookie` header (HTTP/2 may send several) becomes fields in its place:
for each pair a `cookie_name` field, then a `cookie` field. Pairs are
separated by `;`, spaces and tabs are trimmed around names and values, the
first `=` splits, a pair without `=` is a value with an empty name (RFC
6265bis), empty pairs are skipped. Quotes around a value are kept. There is
no plus rule. (G8) A pair is added whole or not at all. A cookie name
repeated in one `Cookie` header or across several sets `partial_parse`
(spec 12.1).

### Body

The body kind comes from the `Content-Type` header; its media type (before
any `;`, trimmed) compares without regard to ASCII case. (G9)

| Media type | Fields |
| --- | --- |
| `application/x-www-form-urlencoded` | `form_name`, `form`, as for the query |
| `application/json`, or any `type/subtype+json` | `json_name`, `json` |
| `multipart/form-data` with one clear `boundary` | `multipart_name` with `multipart` or `multipart_filename` |
| anything else, or no `Content-Type` | one `body_raw` field: the whole body |

These make the body one `body_raw` field and set `partial_parse`:

- more than one `Content-Type` header;
- a media type that PHP reads differently: PHP (`main/SAPI.c`) cuts it at
  `;`, `,` or a space, so `application/x-www-form-urlencoded,x` and
  `multipart/form-data, boundary=b` are a form and multipart there. When the
  media type cut at `;`, `,`, space or tab differs from the one cut at `;`,
  the body is ambiguous;
- `multipart/form-data` without a boundary, with two, with one longer than
  70 bytes (RFC 2046), with a backslash in a quoted boundary, with a comma
  in an unquoted one (PHP ends it there), or with the word `boundary`
  (any case) anywhere in the value other than the one boundary parameter's
  name and value. PHP takes the first `boundary` it finds, so
  `xboundary=a; boundary=b` uses `a` there. Chrome's
  `boundary=----WebKitFormBoundary…` holds the word inside the value and is
  fine.

These set `partial_parse` and the body is split as usual, because the
bytes are not what the backend reads:

- a `charset` parameter other than `utf-8`, `us-ascii` or `iso-8859-1`
  (case-insensitive), more than one `charset`, or `Content-Type` parameters
  that do not parse. ASP.NET decodes `ibm037` (EBCDIC) bodies, a known WAF
  bypass;
- a `Content-Encoding` header with any value other than `identity`
  (`gzip`, `br`): the fields are split from the coded bytes.

A truncated body (body state `truncated`) is split as far as it goes.

#### JSON

(G10)

- Strict RFC 8259 syntax, except that bytes at or above 0x80 inside strings
  are kept whatever they are (spec rule 3).
- Every key is a `json_name` field; every string value is a `json` field.
  Numbers, `true`, `false` and `null` are checked but give no field. Order
  is document order: a key, then its value.
- Paths join keys with `.` and add `[n]` for array elements: `a.b[0].c`; a
  string at the root has an empty name, a root array gives `[0]`.
- A key that is empty or holds `.`, `[`, `]`, `"` or `\` is written as
  `["key"]`, with `"` and `\` escaped by a backslash, and without a `.`
  before it. So `{"a":{"b":1}}` names `a.b`, `{"a.b":1}` names `["a.b"]`,
  `{"":1}` names `[""]`, and `{"x":[{"y.z":1}]}` names `x[0]["y.z"]`. Field
  exceptions and findings match on names (C3 `match.field`), so the two
  shapes must not share one (team 2 decision).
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

#### Multipart

(G11)

- RFC 7578 and RFC 2046 section 5.1, strict on structure. Lines end in
  CRLF. A delimiter is `--boundary` at the start of the body or after CRLF,
  followed by `--` (the end) or optional spaces and tabs and CRLF.
- `--boundary` followed by anything else is content, not a delimiter, and
  sets `partial_parse` (parsers disagree on it).
- **Where common parsers split the body differently, the whole body becomes
  one `body_raw` field and `partial_parse` is set**, and any fields already
  split from it are dropped. PHP 8 (`main/rfc1867.c`) splits lines at LF
  with an optional CR, skips any lines until a line equal to `--boundary`
  before every part (so it reads parts after the close delimiter), and ends
  a part's content at LF followed by `--boundary`; Werkzeug also ends lines
  at CR alone; Go falls back to LF. The cases:
  - a preamble (before the first delimiter) or an epilogue (after the close
    delimiter) holding anything other than spaces, tabs, CR and LF. Clients
    do not send one;
  - `--boundary` at the start of a line that a bare LF or a bare CR ends,
    anywhere in the body, file content included: other parsers see a part
    there;
  - `--boundary` at the start of a line, followed by optional spaces and a
    bare LF or CR.
- Each part gives a `multipart_name` field, then:
  - a text part (no filename): a `multipart` field with its content;
  - a **file part** (a plain `filename` parameter, exactly one
    `Content-Disposition`, of type `form-data`, with a `name`, and nothing
    else listed below as odd): a `multipart_filename` field. Its content is
    not inspected (spec 3.2);
  - any other part with a filename (`filename*`, two `Content-Disposition`
    headers, a missing `name`, a repeated parameter, a backslash in a
    quoted value, another disposition type): a `multipart_filename` field
    and a `multipart` field with its content, since some parser reads it as
    a text field. PHP ignores `filename*` and keeps the first
    `Content-Disposition`; other parsers keep the last. The fields of one
    part are added together or not at all.
- `filename*` fills the filename, kept undecoded (RFC 7578 section 4.2 says
  not to send it). With two `Content-Disposition` headers the first gives
  the name and filename.
- A quoted parameter value ends at the first `"` not preceded by a
  backslash; backslashes are kept in the value.
- `partial_parse` is also set for: a part without `Content-Disposition` or
  without `name` (its name is empty), a repeated `name` or `filename`
  parameter, a disposition type other than `form-data`, `filename*`, a
  backslash in a quoted value, two `Content-Disposition` headers, a part
  name repeated across parts (spec 12.1), a part `Content-Type` whose
  charset is not one of those above, a part `Content-Transfer-Encoding`
  other than `7bit`, `8bit` or `binary`, and a complete body (state
  `complete`) without the close delimiter. A truncated body without it does
  not set the flag: the cut is expected and the last part's content up to
  the cut is its value.
- Broken structure (no delimiter at all; a part header line without a colon
  or folded; headers that never end) makes the data from the start of the
  broken part (its delimiter) to the end of the body one `body_raw` field,
  and sets `partial_parse`.

### Limits

- **Fields.** At most 512 fields per view (`MAX_FIELDS`, spec rule 4),
  counting the overflow field. The fields before the body take at most 511,
  so one slot is always left for the body. (G12)
- When a limit is hit, the data not yet split into fields becomes one
  `body_raw` field (the overflow field) and `partial_parse` is set (spec
  rule 4). What "the remaining data" is (G12):
  - in the query: the rest of the query string from the first pair that did
    not fit, then each remaining non-skipped header as `name: value`, joined
    with CRLF;
  - in the headers: each remaining non-skipped header as `name: value`,
    joined with CRLF (for a `Cookie` header cut in the middle, `Cookie:`
    and the rest of its value);
  - in the body: the body from the first pair, key, string or part that did
    not fit to its end. When the fields before the body are full, the whole
    body is the last field.
- A query, form or cookie pair, and the fields of one multipart part, are
  added whole or not at all.
- So nothing is lost for inspection by hitting a limit: every name and
  value in the target, the non-skipped headers and the body ends up in some
  field. What is left out by design is syntax (separators, JSON
  punctuation, multipart delimiters and part headers), JSON numbers and
  literals, the contents of unambiguous file parts, and a blank multipart
  preamble and epilogue.
- **Work and memory.** Linear in the request size: no recursion, no
  backtracking (multipart delimiters are found with a linear-time search),
  at most three decoding passes per value, field names copied at most 1024
  bytes. Measured by `cargo bench -p shrike-core --bench normaliser`
  (`crates/shrike-core/README.md`).

### `partial_parse`

Set when, and only when, some part of the request was not split into fields
the way its format defines, or was ambiguous:

- a field limit or the JSON depth limit was hit, a name was cut, or an
  escape was left after three decoding rounds;
- a query, form, cookie or multipart name is repeated;
- the JSON body is malformed or truncated mid-token, has a lone surrogate
  escape or a repeated key;
- the multipart body is broken, has a preamble or epilogue that is not
  blank, a delimiter with a bare LF or CR, or one of the part conditions
  listed above;
- the `Content-Type` is repeated, has a PHP-style media type separator, an
  unusable or ambiguous multipart boundary, or an unknown charset;
- the request has a `Content-Encoding` other than `identity`.

Engines may treat it as a signal; events record it (spec 6.7). Team 2
treats it, together with an unscored middle of a long `body_raw` field, as
a signal in W12.

## Raw spans

Added for event redaction (contract C7, PR #74): redaction replaces bytes in
the stored target, headers and body, and it must replace exactly the bytes
the normaliser attributed to a field, never search for them or parse the
request a second time (spec 12.1). (G13)

For each field, by position, the view reports a **span**:

- `source`: `target`, `header` with the header's index in received order,
  or `body`. The index counts every header as received, skipped ones
  included, so it is the same index as in an event's `headers` array;
- `raw`: the byte range of the field's raw bytes in that source (the target
  as received, the header's value, the body as received). `raw` of a field
  equals those bytes exactly.
- `value`: for `json_name` only, the range of the key's whole value as
  written: a string with its quotes, a number, `true`, `false`, `null`, an
  object or an array. JSON scalars that are not strings produce no field
  (see Limits), so this is how their bytes are found. For
  `multipart_filename` only, the range of the part's content, which is not
  a field when the part is an unambiguous file. Otherwise absent.

Fields whose bytes are not one contiguous range:

- a `header` field: the whole value of its header;
- the overflow field (Limits): the range from where it starts to the end of
  that source (for an overflow that starts in the query, the rest of the
  target); the headers it also holds keep their own header indexes;
- a field the normaliser cut (a name over 1024 bytes): the span of the
  bytes as received, before the cut.

Spans can nest: a `json_name` field's `value` span holds the spans of the
fields inside an object or array value. A consumer that replaces spans
(event redaction) replaces the outermost span and ignores the spans inside
it, so replacements never overlap.

Spans change nothing engines or models see, so adding them does not raise
`NORMALISER_VERSION`. The golden vectors gain a `span` key per field
([`testdata/normaliser/README.md`](../../testdata/normaliser/README.md));
the Rust test checks it, and the Python test checks it through
`shrike_core.spans` (added for the field-aware input's probe sets,
`dev-docs/ml/field-aware-input.md`, "Renaming rule").
Spans are built for every request, on the request path: W7a re-runs
`cargo bench -p shrike-core --bench normaliser` and reports the
difference.

## Rust API

In `shrike_core::normaliser` (rustdoc is the reference):

| Item | Meaning |
| --- | --- |
| `normalise(&Request, &Bytes, BodyState) -> NormalisedView` | The view of a request from its parts; equal to `Transaction::parsed()` for the same request and body. Only the target, headers and body are read. |
| `decode(LocationKind, &[u8]) -> Vec<u8>` | Decodes one value as the normaliser decodes a field of that kind. |
| `NormalisedView::span(i) -> FieldSpan` | The raw span of field `i` ([Raw spans](#raw-spans)). `FieldSpan` and `SpanSource` are added to C1's `normalised` module; `Field` itself is unchanged. |
| `MAX_FIELDS` (512), `MAX_JSON_DEPTH` (32), `MAX_DECODE_ROUNDS` (3) | The limits. |
| `SKIPPED_HEADERS` | The skipped header names, lowercase. |

Raw values and unchanged decoded values share the request's buffers
(`Bytes`); nothing is copied for a value that decoding does not change.

## Prefilter and windowing

What the ML engine does with a field after the normaliser: the prefilter
(spec 9.1 step 2), the windows (step 4) and the token sequences the model
reads (spec 9.2). Their rules are contract C6, the model bundle format
([model-bundle.md](model-bundle.md), "Tokens", "Windowing" and "Prefilter
version"); this
section lists only the API. They live in `shrike-core` next to the
normaliser and the Python module exposes them, so the training pipeline
builds exactly the inputs the engine scores (spec 10.1). Their golden
vectors are in [testdata/windowing](../../testdata/windowing/README.md); the
Rust tests and the Python tests run them.

In `shrike_core::prefilter` and `shrike_core::window` (rustdoc is the
reference):

| Item | Meaning |
| --- | --- |
| `Prefilter` (also at the crate root) | One prefilter version: `V1`, `V2`. `Prefilter::ALL` lists the supported versions, `from_version(u32)` and `version()` convert to and from the number a bundle's manifest records. |
| `Prefilter::clears(self, LocationKind, &[u8]) -> bool` | Whether that version clears a field of that kind and decoded value without scoring. Version 1 does not look at the kind; version 2 also clears a `path` of plain segments (C6). |
| `PREFILTER_VERSION` (2, also at the crate root) | The newest version, `Prefilter::NEWEST.version()`: the one new training data is prefiltered with. |
| `prefilter_clears(&[u8]) -> bool` | The value rule: all of version 1, and version 2 for every kind but `path`. Does not depend on the kind. |
| `path_is_plain(&[u8]) -> bool` | The path rule that version 2 adds. |
| `window::windows(&[u8]) -> Windows` | The windows the model scores, in order: an `ExactSizeIterator` of `Window` (at most 8; none for an empty value). Does not allocate and does not apply the prefilter. `Windows::total()` is the count before the head and tail selection. |
| `Window::bytes()`, `start()` | The window's 1 to 256 bytes and its offset in the value. |
| `Window::tokens(LocationKind) -> [u16; 257]` | The model input: class token, bytes, padding. |
| `WINDOW_BYTES` (256), `WINDOW_STRIDE` (192), `MAX_WINDOWS_PER_FIELD` (8), `WINDOW_HEAD` (4), `WINDOW_TAIL` (4) | The window parameters (the manifest's `window`). |
| `SEQUENCE_LENGTH` (257), `VOCABULARY_SIZE` (273), `LOCATION_CLASS_BASE` (256), `LOCATION_CLASS_COUNT` (16), `PADDING_TOKEN` (272) | The token layout (the manifest's `tokens`). |

The `max_windows` request budget (spec 9.1) is the engine's, not part of
these functions.

## Python bindings

The module `shrike_core` (CPython 3.10 or later, one abi3 build for all
versions), built from [`bindings/python`](../../bindings/python/README.md)
(decision record [0009](../decisions/0009-python-bindings.md)). It calls the
Rust normaliser; there is no Python reimplementation.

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
| `spans(method, target, headers, body=b"", body_state="none")` | The same arguments as `normalise`. Returns one tuple per field, in the order of `normalise`'s fields: `(source, header_index, raw_start, raw_end, value_start, value_end)` ([Raw spans](#raw-spans)). `source` is `"target"`, `"header"` or `"body"`; `header_index` an int for a header (its index in `headers`, skipped headers counted), else `None`; `raw_start:raw_end` the field's raw range in that source (`NormalisedView::span(i).raw`); `value_start:value_end` set only for `json_name` and `multipart_filename`, else `None`. `normalise` is unchanged. |
| `NORMALISER_VERSION` | int, equal to the Rust constant. |
| `LOCATION_KINDS` | tuple of the kind names in id order: `LOCATION_KINDS[i]` has id `i` (`LocationKind::as_u8`), the id the model's location tokens use. `LOCATION_KINDS.index(kind)` gives a field's id. |
| `MAX_FIELDS`, `MAX_JSON_DEPTH` | ints. |
| `prefilter_clears(kind, value, prefilter_version=PREFILTER_VERSION)` | `kind`: a str from `LOCATION_KINDS`; `value`: bytes, a decoded value; `prefilter_version`: an int from `PREFILTER_VERSIONS`. True when that prefilter version clears the field ([Prefilter and windowing](#prefilter-and-windowing)). |
| `tokens(kind, value, prefilter_version=PREFILTER_VERSION)` | `kind`: a str from `LOCATION_KINDS`; `value`: bytes. The model inputs of the field exactly as the engine builds them with a bundle of `prefilter_version`: `[]` when the prefilter clears the value, else one list of 257 int token ids per window the model scores (at most 8). |
| `PREFILTER_VERSION` | int, equal to the Rust constant: the newest version, and the default above. |
| `PREFILTER_VERSIONS` | tuple of ints: every supported version, oldest first. |
| `WINDOW_BYTES`, `WINDOW_STRIDE`, `MAX_WINDOWS_PER_FIELD`, `WINDOW_HEAD`, `WINDOW_TAIL` | ints: the window parameters. |
| `SEQUENCE_LENGTH`, `VOCABULARY_SIZE`, `LOCATION_CLASS_BASE`, `LOCATION_CLASS_COUNT`, `PADDING_TOKEN` | ints: the token layout. |

Errors: `ValueError` for an unknown kind, body state or prefilter version, `TypeError` for
anything but `bytes` where bytes are expected (bytes only: `str`,
`bytearray` and `memoryview` are refused).

**Equality with Rust.** `crates/shrike-core/tests/normaliser.rs` and
`bindings/python/tests/test_golden.py` run the same golden vectors and both
must match them exactly, field for field and in `partial_parse`; so do
`crates/shrike-core/tests/windowing.rs` and
`bindings/python/tests/test_windowing.py` for the prefilter and windowing
vectors, window for window and token for token; CI runs
both on every pull request (`scripts/check test`, `scripts/check python`),
the Python side on CPython 3.10 and 3.14.

## Decisions from the review

Team 2's answers to the questions raised on PR #56, accepted by the team 1
lead:

1. **Names as values:** `cookie_name` and `multipart_name` added; no
   `header_name`.
2. **File part or text part:** a separate kind, `multipart_filename`, so a
   field exception for a text part does not also hide a file part's name.
3. **JSON path ambiguity:** keys with `.`, `[`, `]`, `"` or `\` are quoted.
4. **Overflow content:** one overflow field as specified, no second slot.
5. **Python shape:** `kind` stays a str; ids are append-only (above).

## Changing this contract

Raw spans (G13) were added with C7 (PR #74), approved by the team 1 and
team 2 leads.

Any change to the output raises `NORMALISER_VERSION`, regenerates the golden
vectors and needs the approval of the team 2 lead (models must be retrained)
and the architect (spec 3.2). Additions to the Python module that do not
change existing results (new functions, such as the prefilter and windowing
of W12) need only the team 2 lead.
