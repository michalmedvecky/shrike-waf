# shrike_core (Python bindings)

The Python module `shrike_core`: the normaliser, the prefilter and the
windowing of [`crates/shrike-core`](../../crates/shrike-core/README.md) for
the training pipeline, so that training and serving extract the same fields
and cut them into the same model inputs (spec 10.1). Owner: team 1;
consumer: team 2. The interface is
[contract C5](../../dev-docs/contracts/normaliser.md) (the prefilter and
windowing rules are C6).

```python
import shrike_core

fields, partial_parse = shrike_core.normalise(
    b"GET", b"/search?q=1%27+OR+1%3D1", [(b"User-Agent", b"curl/8")])
for kind, name, raw, decoded in fields:
    print(kind, name, decoded)
    # The model inputs of the field: [] when the prefilter clears it, else
    # one list of 257 token ids per window. The newest prefilter version
    # (PREFILTER_VERSION) unless prefilter_version= names another one.
    sequences = shrike_core.tokens(kind, decoded)

# Where each field's raw bytes are (C5 "Raw spans"), same arguments as
# normalise: (source, header_index, raw_start, raw_end, value_start, value_end).
spans = shrike_core.spans(b"GET", b"/search?q=1", [(b"User-Agent", b"curl/8")])
```

**Bundle format 2** (field-aware input,
[field-aware-input.md](../../dev-docs/ml/field-aware-input.md); in C5 and
C6 only if arm N1 passes): `tokens(kind, decoded, prefilter_version,
name=name, format=2)` gives 290-token sequences with the field's name slot
(`name` is the C5 name from `normalise`), and `name_slot(kind, name)` the
slot's bytes. `BUNDLE_FORMATS`, `NAME_SLOT`, `SEPARATOR_TOKEN`,
`SEQUENCE_LENGTH_V2` and `VOCABULARY_SIZE_V2` are the format-2 constants.
The default stays format 1, and a `name` with format 1 is an error.

## Build and install

Needs the Rust toolchain of `rust-toolchain.toml` and CPython 3.10 or later.
One build (abi3) works on every later CPython.

```sh
python3 -m pip install ./bindings/python
```

pip builds the wheel with maturin (`pyproject.toml`) from the locked
dependencies. To build a wheel file instead, install the pinned maturin and
run it:

```sh
python3 -m pip install --require-hashes --only-binary :all: -r bindings/python/requirements-build.txt
maturin build --release --manifest-path bindings/python/Cargo.toml
```

## Test

```sh
scripts/check python
```

It runs clippy on this crate, builds the extension module, and runs
`tests/test_golden.py` and `tests/test_windowing.py` against every golden
vector in `testdata/normaliser/` and `testdata/windowing/` (the Rust tests
run the same vectors). CI runs
it on x86-64 and ARM64, and also builds and tests the maturin wheel.

## Layout

This crate is its own Cargo workspace (like `fuzz/`), so building the
daemon never needs Python. `cargo deny` checks it (`scripts/check deny`).
It adds only `pyo3` (MIT OR Apache-2.0) to what `shrike-core` uses.
