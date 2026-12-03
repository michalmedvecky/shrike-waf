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

1. Unknown or unclear licence: evaluation only (spec 10.3).
2. Copyleft or share-alike data (GPL, AGPL, CC BY-SA): evaluation only.
   Data under terms that forbid AI training, or whose authors read training
   as creating a derived work: excluded, or evaluation only.
3. Permissive data (MIT, BSD, Apache-2.0, PostgreSQL, CC BY, public
   domain): may train the public model; the model card carries every
   attribution the manifest lists.
4. Attack lab recordings are our own data, whatever the licence of the
   tools and target applications: a program's licence governs the program,
   not the requests it sends, and responses from the target applications
   are discarded. They may train the public model. The exception is a tool
   whose authors claim a broader reading of "derived work" that covers its
   output (sqlmap): its recordings are evaluation only.
5. Evaluation-only sources go to the test split only, so they influence
   neither the weights nor the calibrated thresholds.
6. Live traffic is retained on the Spark's encrypted volume for 365 days
   (`max_age_days` in the manifest).

## Consequences

- SQL injection training data from the lab comes from ghauri (MIT), not
  sqlmap; sqlmap becomes the held-out SQL injection tool of the test set,
  which spec 10.4 needs anyway.
- CSIC 2010, ECML/PKDD 2007, FuzzDB and the Stack Exchange dump are used
  for evaluation only, until their terms are confirmed or this policy
  changes.
- If the product owner rejects rule 4, the lab sources `lab-commix`,
  `lab-xsstrike` and `lab-tplmap` become evaluation only; training attack
  data then comes from payload lists, CRS tests and ghauri (MIT), which
  narrows tool diversity.
- Changing the retention in rule 6 is a one-line manifest change.
