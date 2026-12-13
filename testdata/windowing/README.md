# Golden vectors for the prefilter and windowing

Fields (a location kind and a decoded value) with what the prefilter and the
windowing must give for them (spec 9.1 steps 2 and 4, spec 9.2), one file per
case in `vectors/`. They pin the rules of contract C6
([model-bundle.md](../../dev-docs/contracts/model-bundle.md), "Tokens",
"Windowing" and "Prefilter version"): the Rust functions run them in
`crates/shrike-core/tests/windowing.rs` and the Python bindings in
`bindings/python/tests/test_windowing.py`, so the ML engine and the training
pipeline cut fields into exactly the same model inputs.

The files are written by `generate.py` (Python 3, standard library only).
Each case's prefilter result, window count and window byte ranges are written
out by hand in the script from the contract; only the token sequences are
built from those ranges (class token, bytes, padding). Change or add cases in
the script and run `python3 testdata/windowing/generate.py`; do not edit the
JSON by hand. `scripts/check golden`, part of `scripts/check all` and CI,
regenerates the files into a temporary directory and fails if they differ
from the committed ones.

These vectors are not the model bundle's golden vectors (`vectors.jsonl` in a
`.swm`, C6), which add the model's expected probabilities.

## Format: `vectors/<name>.json`

```json
{
 "name": "len-257",
 "description": "257 bytes: a second window of 65 bytes at 192",
 "prefilter_version": 1,
 "kind": "query",
 "value": [{"repeat": "<script>x=1;/", "count": 19}, "<script>x="],
 "length": 257,
 "cleared": false,
 "window_count": 2,
 "windows": [[0, 256], [192, 257]],
 "tokens": [
  [257,60,115,...],
  [257,49,59,...,272,272]
 ]
}
```

| Key | Meaning |
| --- | --- |
| `name` | The file name without `.json`. |
| `description` | What the case shows. |
| `prefilter_version` | The prefilter version (C6) the case's `cleared`, `windows` and `tokens` are for; the tests apply that version. Cases of version 1 whose kind is not `path` must give the same result under every version, and the tests check that too. |
| `kind` | The field's location kind name (C5). It picks the class token; the windows do not depend on it, and the prefilter only from version 2, which splits a `path` into segments. |
| `value` | The field's decoded bytes. |
| `length` | The value's length in bytes. |
| `cleared` | Whether the prefilter clears the value. |
| `window_count` | The number of windows the value is cut into before the head and tail selection (`Windows::total` in Rust), whether or not it is cleared. |
| `windows` | The windows the model scores, in order, as half-open byte ranges `[start, end]` of the value: at most 8. Empty when `cleared`. |
| `tokens` | The token sequence of each window in `windows`: 257 token ids, the class token `256 + kind id`, the window's bytes, then padding (272). Empty when `cleared`. |

A test of a case checks the prefilter result and the window count; when the
value is not cleared, that the windows of the value are exactly `windows`
(their bytes and positions) and that their token sequences are exactly
`tokens`. The Python test checks that the bindings'
`tokens(kind, value, prefilter_version)`
(prefilter, windows and tokens in one call) returns `tokens`, and that it
equals the sequences built from the `windows` ranges.

## Bytes

Every byte value is one of:

- a JSON string: its UTF-8 bytes;
- `{"hex": "<hex>"}`: arbitrary bytes, for values that are not UTF-8;
- `{"repeat": "<text>", "count": n}`: the UTF-8 bytes of `<text>` repeated
  `n` times;
- a JSON array of byte values: their bytes, concatenated.

Long values repeat a 13-byte pattern; 13 and the stride 192 have no common
factor, so a window cut at a wrong offset has different bytes.
