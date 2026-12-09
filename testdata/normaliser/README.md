# Golden vectors for the normaliser

Requests with the exact field list the normaliser must produce for them
(spec 3.2), one file per case in `vectors/`. They pin every rule of
[contract C5](../../dev-docs/contracts/normaliser.md): the Rust normaliser
runs them in `crates/shrike-core/tests/normaliser.rs` and the Python bindings
in `bindings/python/tests/test_golden.py`, so both give the same output on
every vector. A future implementation in any language should run them too.

The files are written by `generate.py` (Python 3, standard library only).
Each case's expected fields are written out by hand in the script from the
contract, not computed by a second normaliser; only the limit cases build
their long lists with loops. Change or add cases in the script and run
`python3 testdata/normaliser/generate.py`; do not edit the JSON by hand.
`scripts/check golden`, part of `scripts/check all` and CI, regenerates the
files into a temporary directory and fails if they differ from the
committed ones.

Every parser discrepancy found later (spec 16.4, "evasion through parser
differences") becomes a new case here.

## Format: `vectors/<name>.json`

```json
{
 "name": "path-dot-dot-encoded",
 "description": "encoded dot segments decode to visible dot segments (issue #49)",
 "normaliser_version": 1,
 "request": {
  "method": "GET",
  "target": "/a/%2e%2e/b",
  "headers": [["User-Agent", "curl/8"]],
  "body": "",
  "body_state": "none"
 },
 "partial_parse": false,
 "fields": [
  {"kind": "path", "kind_id": 0, "name": "", "raw": "/a/%2e%2e/b", "decoded": "/a/../b"}
 ]
}
```

| Key | Meaning |
| --- | --- |
| `name` | The file name without `.json`. |
| `description` | What the case shows. |
| `normaliser_version` | The `NORMALISER_VERSION` the case was written for. A test fails when it differs from the implementation's: raising the version means regenerating the vectors. |
| `request.method`, `request.target` | Bytes. |
| `request.headers` | List of `[name, value]` byte pairs, in received order. |
| `request.body` | Bytes; empty when there is none. |
| `request.body_state` | `none`, `complete` or `truncated` (C1 `BodyState`). The body is ignored for `none`. |
| `partial_parse` | The expected flag. |
| `fields` | The expected fields, in order. `kind` is the location kind name, `kind_id` its fixed numeric id (C1 `LocationKind::as_u8`, shared with the model's location tokens); `name`, `raw` and `decoded` are bytes. |

**Spans (C5 G13, added with W7a).** Each field also gets a `span` key:
`{"source": "target"}`, `{"source": "body"}` or
`{"source": "header", "header": i}` (`i` the header's index in
`request.headers`, skipped headers counted), plus `"raw": [start, end]`, the
byte range of the field's raw bytes in that source, and for `json_name` and
`multipart_filename` fields `"value": [start, end]` (C5 "Raw spans"). Ranges
are half-open byte offsets. The Rust test checks spans; the Python test
ignores them until the bindings expose spans.

A test of a case checks that normalising the request gives exactly `fields`
(all five keys, and `span` in the Rust test, in order) and `partial_parse`, and that
`decode(kind, raw) == decoded` for every field. The Rust test also checks
that a transaction that gets the body after its headers view was built ends
with the same view.

## Bytes

Every byte value is one of:

- a JSON string: its UTF-8 bytes;
- `{"hex": "<hex>"}`: arbitrary bytes, for values that are not UTF-8;
- `{"repeat": "<text>", "count": n}`: the UTF-8 bytes of `<text>` repeated
  `n` times.

The generator writes a string whenever the bytes are valid UTF-8 (non-ASCII
characters as `\u` escapes, so composed and decomposed forms are visible),
and `hex` otherwise.
