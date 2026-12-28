# Model bundle fixtures

Test fixtures for contract C6
([model-bundle.md](../../dev-docs/contracts/model-bundle.md)): a tiny model, a
complete valid bundle, and one invalid bundle per failing load check. The ML
engine's loader (`crates/engine-ml/tests/bundle.rs`) loads every one of them
and checks the error code; the Python checker of the training pipeline's
`bundle` stage (W11) is meant to run the same cases (C6 CI check b).

| File | What it is |
| --- | --- |
| `model.onnx` | The fixture model (5 KiB), built byte by byte by `generate.py`. |
| `vectors.jsonl` | Its golden vectors: 248 records, 242 with windows, 390 windows. Computed by `vectors.py`. |
| `valid/tiny.swm` | The complete bundle (140 KiB), written canonically as the `bundle` stage writes one (C6 "Tar layout", "Manifest"). |
| `model-format-2.onnx` | The fixture model for bundle format 2 (C6 "Format 2", the field-aware input): input `[batch, 290]`, one more embedding row (the separator). |
| `vectors-format-2.jsonl` | Its golden vectors: the values of `vectors.jsonl`, each with a name (`name_base64`), plus the 7 records C6 requires for format 2. 255 records, 249 with windows. Computed by `vectors.py`. |
| `valid/format-2.swm` | The complete format-2 bundle. |
| `invalid/<case>.swm` | One bundle per case of `cases.json`. |
| `cases.json` | Each invalid case: the C6 error code the engine must report, and what is wrong. |
| `generate.py` | Writes everything above except `vectors.jsonl`. Standard library only. |
| `vectors.py` | Writes `vectors.jsonl`. Needs `requirements.lock` and the `shrike_core` bindings. |

## The model

`tokens` int64 `[batch, 257]` to `probabilities` float32 `[batch, 8]`, opset
17, IR version 8, default domain only: a `Gather` from an 8-bit embedding
(273 × 16, `DequantizeLinear`), max and mean pooling over the sequence, an
8-bit `MatMul` (32 × 8), a bias and a `Softmax`. Each attack class has one
marker byte in the embedding (`'` sqli, `<` xss, `;` and `|` cmdi, `\`
traversal, `{` ssti, `!` xxe, `$` other_attack), so a window that contains
one scores high for that class (about 0.97 to 0.99) and plain text scores
low (0.05 to 0.15). The other dimensions are pseudo-random, and class tokens
get large values, so every byte, the class token and the padding move the
output. It is not a trained model and is never shipped.

## Golden vectors

Synthetic values from a fixed seed, covering every C6 requirement: at least
10 records per class, every location kind, more than 20 records with more
than one window and 8 longer than 1600 bytes, 6 that the prefilter clears,
non-UTF-8 bytes. `vectors.py` cuts them into windows with the `shrike_core`
bindings (the engine's own prefilter and windowing) and runs each window
through ONNX Runtime 1.31.0 (the build the engine loads), one window per
call, as the `export` stage does.

## Format 2

The format-2 model is the fixture model with a 274th embedding row, the
separator, added after the others, so it reacts to name bytes as it does to
value bytes. Names are drawn round-robin from a short list per kind; the name
kinds, `path` and `body_raw` get an empty name, as `export` writes them. The
required records cover a 40-byte name, a `query_name` field with its name (the
slot stays empty), `X-Forwarded-For`, the JSON path `a.b[0].c.d`, the name
bytes `n\xff\xfe`, and one value under `title` and `run;cmd`: `;` is the
model's cmdi marker, so the two differ far beyond the tolerance, and
`invalid/golden-format-2-names-swapped.swm` fails check 16. `vectors.py`
computes the windows with the bindings' `tokens(..., name=, format=2)`.

## Regenerating

```sh
python3 -m pip install --require-hashes --only-binary :all: -r testdata/model-bundle/requirements.lock
scripts/check model-vectors          # compare vectors.jsonl with ONNX Runtime
# after changing the model or the values in vectors.py:
PYTHONPATH=<dir with the built shrike_core module> python3 testdata/model-bundle/vectors.py
python3 testdata/model-bundle/generate.py
```

Two checks keep the files honest:

- `scripts/check golden` (part of `all` and CI) runs `generate.py` into a
  temporary directory and fails unless `model.onnx`, `cases.json`, `valid/`
  and `invalid/` are byte-identical. The script uses the standard library
  only, so the bytes do not depend on the machine or the Python version
  (checked with 3.12 and 3.14).
- `scripts/check model-vectors` (the CI `pipeline` job) recomputes
  `vectors.jsonl` and fails if any record differs or any probability is
  more than 1e-5 from the committed one. ONNX Runtime's floating point
  results may differ in the last bits between CPUs, so this one compares
  numbers, not bytes; everything derived from `vectors.jsonl` is
  byte-exact. The Rust test `runtime_agrees_with_the_generator_far_within_tolerance`
  checks the engine's own runtime against the file to 1e-4 on both CI
  architectures.

## Invalid cases

Checks 3 to 14 stop before the vectors, so those cases carry a one-line stub
`vectors.jsonl` (and, before check 14, possibly a model that would fail
later checks too: only the first failing check counts). Cases of checks 15
and 16 carry 200 short records with windows plus the cleared ones, so that
each fails only for the reason it names. Two cases are not committed: a
bundle over 64 MiB (`bundle.size`, check 2) is built by the Rust test at run
time, and `bundle.artifact` (check 1) is the artifact store's failure,
tested with the engine.

The size of the directory is 5.0 MB on disk, about 1.3 MB compressed in git:
the invalid bundles of checks 15 and 16 need 200 valid records each.
