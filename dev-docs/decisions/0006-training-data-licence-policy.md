# 0006 Licence policy for training data

Status: proposed (2026-12-03, X6). Licensing and data handling are the
product owner's decisions; this record states what the data manifest assumes
until the product owner accepts or changes it.

## Context

The public model is published under Apache-2.0 and trained only on public
and synthetic data (spec 10.5.6, decision 8). Spec 10.3 requires every data
source to be listed with its licence, and a source with an unclear licence
to be used for evaluation only. It does not say how to treat copyleft data,
or traffic recorded by running GPL tools against GPL applications in our
attack lab. Whether a trained model is a derived work of its training data
is legally unsettled. None of this is legal advice.

## Decision

The data manifest (`training/data/manifest.yaml`) follows these rules; the
review procedure in `training/data/README.md` spells them out.

1. Unknown or unclear licence: evaluation only (split `test`), spec 10.3.
2. Copyleft or share-alike data (GPL, AGPL, MPL, CC BY-SA): evaluation only.
   Data under terms that forbid AI training, or whose authors read using
   their data files as creating a derived work: excluded (split `none`), or
   evaluation only.
3. Permissive data (MIT, BSD, Apache-2.0, PostgreSQL, CC BY, public
   domain): may train the public model; the model card carries every
   attribution the manifest lists.
4. The test for tool-generated data: **copying a program's data file into
   the dataset is excluded; recording the individual requests the program
   sends at runtime is our own data and allowed.** A program's licence
   governs the program and its files, not the requests it sends, and the
   responses of the target applications are discarded. So commix's payload
   list in SecLists (`command-injection-commix.txt`), sqlmap's payload files
   (directly or via SecLists' `sqlmap-risk-classified/`) and the dotdotpwn
   list in PayloadsAllTheThings are excluded, while lab recordings of
   commix, XSStrike and tplmap are ours. The exception is a tool whose
   authors claim that their output is covered (sqlmap): its recordings are
   evaluation only.
5. Derived sources inherit the restrictions of their inputs: a source that
   may train the public model draws only on sources that may train it, so
   no live, eval-only or excluded content reaches the public model through
   generated or scripted data.
6. Evaluation-only sources go to the test split only, so they influence
   neither the weights nor the calibrated thresholds.
7. FuzzDB is held out as a whole collection, and its copies are removed
   from the training collections.
8. Live traffic is retained on the Spark's encrypted volume for 180 days
   from each record's capture time, and everything derived from a record
   expires with it (`max_age_days`; arithmetic in the data README). 365
   days is the fallback if the capture sites yield too few requests.

## Consequences

- SQL injection training data from the lab comes from ghauri (MIT) and
  nuclei (MIT), not sqlmap; sqlmap becomes a held-out SQL injection tool of
  the test set, which spec 10.4 needs anyway.
- CSIC 2010, ECML/PKDD 2007, FuzzDB and the Stack Exchange dump are used
  for evaluation only, until their terms are confirmed or this policy
  changes.
- If the product owner rejects rule 4's allowance for recordings,
  `lab-commix` and `lab-xsstrike` become evaluation only (`lab-tplmap` is
  test-only already); training attack data then comes from payload lists,
  CRS tests, ghauri and nuclei, which narrows tool diversity.
- Changing the retention in rule 8 is a one-line manifest change.
