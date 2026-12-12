# 0006 Licence policy for training data

Status: partly decided (proposed 2026-12-03, X6). Licensing and data
handling are the product owner's decisions. The product owner decided on
2026-12-07 that live traffic may calibrate the public model's thresholds
(rule 6), and on 2026-12-11 and 2026-12-12 on tool recordings under rule
4 (Consequences);
the rest of this record states what the data manifest assumes until the
product owner accepts or changes it.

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
   commix, XSStrike, SSTImap and ghauri (the product owner's decision of
   2026-12-11) and of nikto (2026-12-12) are ours. The exception is a tool whose
   authors claim that their output is covered (sqlmap): its recordings are
   evaluation only.
5. Derived sources inherit the restrictions of their inputs: a source that
   may train the public model draws only on sources that may train it, so
   no live, eval-only or excluded content reaches the public model through
   generated or scripted data.
6. Evaluation-only sources go to the test split only, so they influence
   neither the weights nor the calibrated thresholds. Live traffic never
   trains or selects the public model. The product owner decided on
   2026-12-07 that it may calibrate the public model's thresholds (the
   validation part of `live-capture`); only the threshold values reach the
   public bundle.
7. No payload collection is held out. FuzzDB is cleared for training (its
   licence holds for the selected files after a review of its third-party
   portions) because it is a collection that other lists copy, not a
   payload family. Held-out evaluation rests on held-out tools, a held-out
   target application, the evasion subset and W10's deduplication of test
   records against training. Templates of a training tool that derive from
   a held-out tool (two nuclei templates, from ZAP and sqlmap) are left
   out.
8. Live traffic is retained on the Spark's encrypted volume for at most
   180 days from each record's capture time (enough for 1M test requests,
   threshold calibration and private training at the assumed rate;
   shorter once the measured rate allows, see the data README), and everything derived from a record
   expires with it (`max_age_days`; arithmetic in the data README). 365
   days is the fallback if the capture sites yield too few requests.

## Consequences

- SQL injection training data from the lab comes from ghauri (MIT) and
  nuclei (MIT) without its sqlmap-derived template; sqlmap becomes a
  held-out SQL injection tool of the test set, which spec 10.4 needs
  anyway. ghauri's templates follow sqlmap's structure (not verbatim), so
  a second held-out SQL injection tool would be cleaner: ZAP, once it runs
  per class (#108; today its scan is labelled `other_attack` as a whole).
- CSIC 2010, ECML/PKDD 2007 and the Stack Exchange dump are used for
  evaluation only, until their terms are confirmed or this policy changes.
- Rule 4 for tool recordings: the product owner decided on 2026-12-11 that
  the model may train on recordings of the requests commix, XSStrike,
  SSTImap and ghauri send, with sqlmap evaluation only. That covers the
  attack lab's recordings of commix, XSStrike and ghauri on the training
  targets (`attack-lab`); SSTImap is not run yet, and if it is added it is
  a held-out SSTI tool until the hold-out table says otherwise. nuclei's
  XXE template, which cites w3af (GPL-2.0), is kept as a short generic
  probe under rule 4. The product owner decided on 2026-12-12 that rule 4
  applies to nikto (GPL-2.0) too: the model may train on recordings of the
  requests nikto sends at runtime; nikto's own data files (its plugin and
  test databases) are not copied into the dataset. nikto is not a held-out
  tool, so its recordings on the training targets feed `attack-lab`. Most
  of the lab's `other_attack` requests are nikto's, so `split`'s cap per
  (tool, class) keeps it from dominating that class. nuclei's tag runs over
  `http/` use templates whose origins were not traced, so they are
  evaluation only until reviewed.
- Changing the retention in rule 8 is a one-line manifest change.
