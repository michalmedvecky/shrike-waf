# Reference data sets for model experiments

Experiments that compare model runs (decision 0011) pin their data by SHA-256.
They train and score on byte-identical files, and every run script checks
these values before it trains. This page records the pinned sets.

The files themselves stay on the training host and never enter the repo
(spec 10.5). Both sets come from the same raw captures and sources, built by
`ingest`, `extract`, `split` and `augment --recorded-cmdi`.

## Normaliser version 3 (decision 0021)

Built from main at 60dc0f8 (#277), with `shrike_core` at
`NORMALISER_VERSION` 3. A second build from scratch gave identical files.

| File | Records | SHA-256 |
| --- | ---: | --- |
| `split/train.jsonl.gz` | 110,093 | `4c1a59db238a59a1bc41da7ae6e0d30ab4a0b455cbfd9551f7e7c7ac1c14b9ec` |
| `split/validation.jsonl.gz` | 15,102 | `b46494282f04d9a05d720dcd82a0f3ee369a52a25add7707a70234a23c2de69a` |
| `split/validation.tokens.gz` | | `2a0a3582ca4217f5bc3f7b5cc7b785be1eaf6334582867956c34e7b6bcfaff18` |
| `split/test.jsonl.gz` | 53,687 (16,852 benign) | `efa054510f5be3a93658b0f78e16c6be2f531923cc85a69716f000124e5774e9` |
| `split/test.tokens.gz` | | `5cfe228596788b3694db22ec60fa13798eefe06ee10f3ffe4d983a9deb4e59d0` |
| `augment/train.jsonl.gz` | 173,003 | `9a569b987e2b1f73b93e87fcf296b128e468a7ad0d1218b0b4f231bf635870d6` |
| `augment/train.tokens.gz` | | `a570343ea18ff97b4b68cef62aaf35d552c55137f008333e0676d32385c4ec5c` |
| `augment/test-evasion.jsonl.gz` | 5,730 | `e7a9cd2a416fb028e32be7fb215d5d740cd96b4a38afd7a7491750ea39ea1a81` |
| `augment/test-evasion.tokens.gz` | | `c1cf3b8d56faee2e5040fa522261e33b2b154ad0487f50f7caa5ae2df27642f2` |
| `augment/body-probes.jsonl.gz` | 7,650 | `24d1c3e6c718e886017971b68c00c72589625552a800c2c857efaf5f303c31a2` |
| `ingest/hard-negatives.jsonl.gz` | 18,100 | `2a113619bfff5c45c4b0ccfa8d7d7f30d3769c42cb717ac66928692cc9c6bbe9` |

**What changed from version 2.** Every difference was checked record by record:
- **Test split:** the same 53,687 records, ids and labels. **73 benign records
  differ**, all binary file uploads in `benign-lab-test`. Their `body_raw`
  happened to contain valid UTF-8 for fullwidth characters, which now fold;
  the dedup key changes with them. No attack record changes. So the test
  records are not byte-identical to version 2, but the attack side is.
- **Validation:** 24 benign `hard-negatives` binary bodies differ, for the
  same reason.
- **Hard negatives:** 2 of 18,100 `upload_text` records differ. The
  generator's body guard decodes through `shrike_core`, so folding changed
  which random body it kept.
- **Train:** besides those records, many records differ only in their
  `windows` row offsets, because the token table rows shifted.
- **Evasion subset:** 5,730 records, against 5,757 before.
  - `fullwidth` keeps 1,569 of 1,596. The other 27 now carry a payload that
    occurs in train or validation, so `augment` drops them as overlap.
  - Every `fullwidth` record changes, since it now decodes to the plain
    payload.
  - The 4,161 other variants are the same requests with the same decoded
    values. Only their `windows` offsets differ.
- **Body probes:** 661 records differ only in `probe.value_length`. A
  three-byte fullwidth character in a binary host file folds to one byte.

**The version 2 criterion 8 file** (`m218/ev.jsonl.gz`, E's evasion set) is
version 2's `augment/test-evasion.jsonl.gz`, byte for byte. On version 3, all
1,596 of its `fullwidth` records fail `replay.check_variant`, and every other
record passes. Version 3 experiments therefore use version 3's own
`augment/test-evasion.jsonl.gz` instead.

## Normaliser version 2

Used by arms E, A, A+CRS932 (#269), HN1 (#270) and W1 (#275).

| File | SHA-256 |
| --- | --- |
| `split/test.jsonl.gz` | `39ac6a177d15911d76611ade95a94b658a940c21af8cba65f37475f455b11b03` |
| `augment/test-evasion.jsonl.gz` | `4b1d83c34c8a1c0133e2677ae95c0f57dae20300d282df622d73883f5fef7ff9` |
| `augment/test-evasion.tokens.gz` | `18a27b298e78f1ff6b4e70d1ef9e3da46cccbee821a1d42cceac2c47bd1f6d38` |
| `augment/body-probes.jsonl.gz` | `1e7cfd4965c1e29b48468df3570fe35ec32578fa5e2f5ee19c1777d874eb632a` |
| `ingest/hard-negatives.jsonl.gz` (HN1, W1) | `c7299a6cb66d049012916176ba034e035bf4b500f1598acb1576fffe2d9868e7` |

Version 2 and version 3 figures are not comparable as they stand.
Comparisons across versions use the attack side of the test split, which is
identical, or the 4,161 non-fullwidth evasion requests, which are the same
requests.
