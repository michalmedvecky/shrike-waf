# 0016 Evaluation basis: per-template labels, set-aside rules, recon never gated

Status: **proposed, needs product owner approval.** It changes what the
detection gates of spec 11.3 measure, and spec 16.4 says a gate is not
lowered silently. PR #213 implements it and stays unmerged until the
product owner decides, so until then the gates stay on the current basis.
Owner: team 2. Issue #157, PR #213.

## Context

The attack-lab test set labels every recorded request by the tool run
that sent it: one tool, one class, one target, one time window. Many of
those requests carry no attack:

- **nuclei's tag runs** (`nuclei-tags`) run every template whose tags
  include the run's tag. A run labelled `xss` also sends a template's
  traversal or SSRF steps. Its requests were scored as `xss`.
- **Scanners probe before they attack.** nikto asks for thousands of file
  names: random ones, backups and keys. ZAP's active scan crawls the
  target and probes it with local file names and empty values. These
  requests hold no payload. They were scored as missed `other_attack`.
- **Multi-step exploits** log in, create an object with a random name, or
  fetch the web shell an earlier step uploaded. Those steps carry nothing
  that tells them from the application's ordinary use.

Issue #153 already set aside xss requests that carry nothing an XSS
payload needs. Issue #157 extends this to every class.

**The basis was designed after the misses were seen.** The diagnosis of
the 0.6.0 misses showed where they were. That is the risk of this
change: a rule tuned to remove what the model misses flatters it.

The safeguards:

- the rules read the request bytes only, never a score;
- every rule errs wide;
- both bases appear in every report;
- the residual, the real attacks the rules still set aside, is measured
  on samples that were not used to write the rules;
- the rules were reviewed against the 0.6.0 test split (#213 review).

## Decision

1. **Per-template labels.** A `nuclei-tags` request is labelled by the
   templates that could have sent it, not by the run's tag
   (`labels.nuclei_label`).
   - The candidates are the templates the run's tags select whose path
     matches the request's path. The table is
     `training/data/nuclei-template-paths.tsv`, generated from the pinned
     nuclei-templates commit.
   - The candidates' classes are narrowed to those whose payload the
     request holds.
   - A request that matches no template keeps the run's class.
   - Expression-language injection whose template is tagged only `rce`
     (Seam `#{…}`, Groovy `execute()`) is scored as `cmdi`. The model has
     no expression-language class, and the template's own tag names
     code execution.
2. **Set aside a request that carries no payload.** Such a request is
   `payload_free`, or `uninspected` when it uploads a file or sends a
   part the MVP does not inspect (`labels.set_aside`).
   - xss keeps the rule of #153.
   - For the other classes a request carries a payload when any field
     holds one of these, in any field (every header included):
     - a file an attack reads or writes, or a traversal;
     - an SQL keyword, condition (`CASE WHEN`), closed numeric context
       (`-165)`) or comment terminator;
     - a shell command before a space, or as the whole value of a
       command parameter;
     - a PHP, Java or framework callable;
     - an account an exploit creates (`wp_insert_user`,
       `createadministrator`, role `administrator`);
     - an expression or arithmetic probe (`%{…}`, `${…}`, `#{…}`,
       `8601*6460`);
     - a template or NoSQL operator;
     - an `LD_*` or other loader variable, or an argument, as a
       parameter name;
     - a server-side script's file name in an upload or a file
       parameter;
     - an open-redirect path, an outside or loopback host, an
       out-of-band interaction host.
   - Values are also decoded before they are checked: base64 (path
     segments, `Basic` credentials, untrusted padding, raw deflate) and
     tilde-hex.
   - Non-standard headers also get the host and URL rules.
   - **A request of sqlmap, ghauri or commix is never set aside.** These
     are injection tools: almost every request they make carries a
     payload. Their few crawl and baseline requests do not (about ten in
     the 0.6.0 test set, such as sqlmap's original-value request). Those
     stay in the attack set. That errs against the model, which is the
     safe direction.
3. **Recon is reported, never gated.** A payload-free request of a
   scanner (nikto, ZAP) is class `recon`. Its detection is reported
   (`attack.recon`) and is never in a gate. Split leaves recon out of
   train and validation, as it leaves out unflagged attack requests
   (#110).
4. **Both bases in every report.** The evaluation report keeps the
   current basis beside the per-template one, from the same scores
   (`attack.both_bases`). Model reports and release notes give both. A
   detection claim on the per-template basis says "payload-bearing
   requests".
5. **The gates.** The detection gates of spec 11.3 (all classes, per
   class with 500 or more samples) are measured on the per-template
   basis. If the product owner does not approve this, #213 changes to
   report the per-template basis only and keep the gates on the current
   one. The false positive, evasion, prefilter and regression gates do
   not change.
6. **The residual is measured again** whenever a lab tool, template set
   or target changes: at least 100 cmdi requests and 50 of each other
   class (all of a class with fewer), on a sample not used to change
   the rules.

## The measured residual

The rules were written in two rounds on samples of the 0.6.0 test split:
seed 157, the review's examples, and seed 99. They were then frozen. The
measurement below uses a fresh random sample (seed 5) of the requests the
frozen rules set aside as `payload_free`. It counts a request as a miss
only when it holds payload syntax the rules should have caught.

| Class | Set aside | Sampled | Misses | Examples of a miss |
| --- | ---: | ---: | ---: | --- |
| cmdi | 734 | 100 | 2 | base64 `expr 43948 + 21176` in an `X-Cache-Key` header; `/api/hassio/app/.%09./supervisor/info` |
| sqli | 240 | 50 | 1 | `';SELECT SLEEP(6);--` inside the base64 DER certificate of an `X-IPSGW-ClientCert` header |
| traversal | 200 | 50 | 2 | ThinkAdmin's own path encoding (`encode/34392q30…`); Jolokia's `!/etc!/passwd` |
| other_attack | 69 | 50 | 1 | `/oastãme` (an out-of-band host mangled by the template) |
| ssti | 4 | 4 | 0 | |
| xxe | 2 | 2 | 0 | |

- **cmdi residual:** 2 of 100, about 15 of 734 requests. The 95% upper
  bound is 7%, about 51 requests. Against cmdi's 3,226 scored requests
  that is 0.5%, at most 1.6%.
- **The misses are not fixed.** They stay as the measured residual
  instead of being tuned away on the sample that measured them.
- **xss** keeps the rule and the residual of #153 and is not re-sampled
  here.
- **uninspected** (189 requests): a file upload is now a payload when
  the file name is a server-side script's. What is left uploads images,
  archives and documents whose contents the MVP does not inspect.

**Set aside, with justification.** About 22 of the 100 cmdi requests in
the sample, and a smaller share in the other classes, are exploit steps
with no payload bytes. They are set aside by design:

| Kind | Why it is set aside |
| --- | --- |
| Logins with default or freshly created credentials (Webmin `admin`/`admin`, BIG-IP, Nexus, Langflow) | Byte for byte a legitimate login of that application. Blocking it means blocking the application's logins. |
| Accounts created with no privileged-role marker (a signup, a user added with a numeric level) | The same as a legitimate signup. Accounts created with an administrator marker are scored as attacks (rule 2). |
| Chain steps that create an object with a random name (MLflow models and experiments, Gravitino metalakes, vBulletin's `routestring` render step) | The exploit's payload is in another step of the same template. That step is in the attack set. |
| Fetches of a file an earlier step uploaded or wrote (`/uploads/x.php`, `/files/x.txt`) | The attack was the upload. The upload is scored when its file name or contents show it. |
| Writes of a data dump or config value with an ordinary path (OFBiz `xmldsdump`, Solr `set-property`) | No payload syntax. The state change is the attack, and a content model cannot tell it from administration. |
| Encrypted or opaque values (wpVivid content, BlobHandler's `Url`) | Nothing to inspect. |

## Effect on 0.6.0 (and main, which reproduces it exactly)

Attack requests scored:

| Basis | Requests |
| --- | ---: |
| Current | 36,251 |
| Per template | 32,065 |

The per-template basis sets aside 1,792 `payload_free` requests (543 of
them xss, as under #153) and 189 `uninspected`. It moves 2,781 to recon
(1,534 nikto, 1,247 ZAP). It relabels 184 nuclei tag-run requests.

Detection at each run's own medium block threshold, both bases, seeds
20261210, 1, 2 and 3. This is not a comparison between runs (decision
0011):

| | 20261210 | 1 | 2 | 3 |
| --- | ---: | ---: | ---: | ---: |
| all, current | 85.0 | 83.8 | 86.0 | 81.7 |
| all, per template | 95.0 | 94.0 | 95.9 | 91.4 |
| cmdi, current | 61.1 | 57.9 | 64.4 | 32.2 |
| cmdi, per template | 76.3 | 71.8 | 79.8 | 38.9 |
| other_attack, current | 36.2 | 30.4 | 35.5 | 35.3 |
| other_attack, per template | 79.1 | 72.6 | 77.8 | 80.4 |
| traversal, current | 77.2 | 76.6 | 77.7 | 74.9 |
| traversal, per template | 90.5 | 89.5 | 90.6 | 87.9 |
| recon blocked | 11.4% | 6.2% | 11.4% | 10.0% |

The per-template basis raises the numbers mostly by removing requests the
model misses, and was designed after those misses were seen. The cmdi
per-class gate (80%) is not met on either basis in any seed.

## Leaving recon out of training (decision 0011, 4 seeds)

- **Arm M** is main 7dfad87, without #212's float-activation pin. It
  reproduces the four 0.6.0 runs exactly.
- **Arm T** is #213 at e1a1f01: recon left out of train and validation.
- Both arms' test files hash the same as the 0.6.0 run's. Every point is
  matched.
- `scripts/diagnose.py matched` computes these numbers from the runs,
  with lab-host `Referer` and `Origin` ignored as in decision 0011.

Detection at 3.10 / 3.38 / 1.00% benign FPR per seed (20261210, 1, 2, 3)
and the primary metric:

| Basis | Arm | 20261210 | 1 | 2 | 3 |
| --- | --- | --- | --- | --- | --- |
| per template | M | 90.30 / 92.87 / 92.99 | 89.85 / 94.78 / 95.02 | 92.18 / 95.88 / 95.99 | 87.13 / 89.39 / 89.75 |
| per template | T | 90.39 / 92.57 / 93.06 | 84.24 / 89.72 / 90.11 | 93.74 / 95.13 / 95.37 | 88.45 / 90.92 / 91.08 |
| current | M | 80.31 / 82.79 / 82.90 | 79.81 / 84.63 / 84.87 | 82.26 / 85.77 / 85.88 | 77.75 / 79.86 / 80.19 |
| current | T | 80.54 / 82.57 / 83.03 | 74.82 / 80.05 / 80.40 | 83.41 / 84.81 / 85.03 | 78.75 / 81.05 / 81.21 |

| Basis | M primary | T primary | T − M per seed (pp) | Mean (sd) |
| --- | --- | --- | --- | --- |
| per template | 92.05 / 93.22 / 94.68 / 88.76 | 92.00 / 88.02 / 94.75 / 90.15 | −0.05 / −5.19 / +0.06 / +1.40 | −0.95 (2.91), not resolved |
| current | 82.00 / 83.10 / 84.64 / 79.27 | 82.05 / 78.42 / 84.42 / 80.34 | +0.05 / −4.68 / −0.22 / +1.07 | −0.95 (2.55), not resolved |

Leaving recon out of training is not a gain, and the change of basis
does not depend on it. The seed-1 drop is commix: at 3.10% FPR arm T
detects 14.4% of commix's requests against 89.3% in arm M.

An earlier T run at 84c3922 detected 65.9% there. Its training data
differed from this run's only in the 35 nikto requests that the wider
payload rule no longer counts as recon. That is how unstable commix
is (#214 records it on more injection points).

## Consequences

- Detection on the per-template basis is higher. A reader comparing it
  with earlier reports must use the current basis, which stays in every
  report.
- **Train and test differ.** A payload-free request of a training tool
  (a crawl step of nuclei's DAST run or XSStrike) is still trained on as
  an attack when the prefilter flags a field of it, while the same shape
  is set aside in test. This does not flatter the test numbers. Only
  unflagged attack requests and recon are left out of training.
- **Recon blocks are a cost, not a gain.** Between 6% and 11% of the
  scanners' payload-free probes are blocked at 0.6.0's own thresholds.
  With recon left out of training (arm T) it is still 7.7% to 10.9%. They
  are not counted as detections.
- The rules are a maintenance load. A new lab tool, template set or
  target needs the residual measured again (rule 6). The template path
  table is regenerated for a new nuclei-templates pin.
- Decision 0011's comparisons can be run on either basis
  (`scripts/diagnose.py matched` gives both). A comparison names its
  basis.
