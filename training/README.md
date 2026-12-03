# training

The training pipeline and its data (spec section 10). Owned by team 2 (ML).

## What is here now

| Path | Contents |
| --- | --- |
| `data/manifest.yaml` | Every training and evaluation data source, with licence review, split and model flags (X6). |
| `data/manifest.schema.json` | JSON Schema of the manifest. |
| `data/README.md` | What each manifest field means, the rules, how to add a source. |
| `scripts/check_manifest.py` | Checks the manifest's shape and rules. CI runs it. |
| `tests/` | Tests of the checker, with one broken manifest per rule, and `make_fixtures.py`, which regenerates them. |
| `requirements-check.txt` | PyYAML, pinned by version and hash, for the checker in CI. |

No data lives in this repository, and none ever will: the manifest only
says where data comes from and how it may be used.

Run the checks:

```sh
scripts/check manifest
```

This needs Python 3 and PyYAML. To install exactly what CI uses:
`python3 -m pip install --require-hashes --only-binary :all: -r training/requirements-check.txt`.

## What comes next

- **W10, data pipeline:** stages `ingest`, `extract`, `split` and `augment`
  of spec 10.2, an isolated lab that records attack traffic through
  `shriked`, and the benign test set of at least one million requests. The
  pipeline reads only sources listed in the manifest and enforces its flags
  (`split`, `public_model`, `live_traffic`) and the obligations listed in
  `data/README.md`. `ingest` fills in `sha256` for downloads.
- **W11, model training:** stages `train`, `calibrate`, `export`,
  `evaluate` and `bundle`, and `make model`. The model card takes its
  attributions from the manifest, and the bundle records the manifest's
  hash (spec 9.3).
- **X12, private model line:** the same pipeline with `live-capture`
  included in training, on the DGX Spark only. Both models are evaluated on
  `live-capture-eval`.

The pipeline's own dependencies will be pinned in a lock file (spec 10.1).
`requirements-check.txt` covers only the checker until then.
