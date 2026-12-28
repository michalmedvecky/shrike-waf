# 0018 Script-file uploads are reported apart from the detection gates

Status: **accepted** (lead decision, 2026-12-28). It changes what the
detection gates of spec 11.3 count. Spec 16.4 says a gate is not lowered
silently, so this record and every report state it. Owner: team 2.
Issue #226, PR #230.

**Approval.** The product owner was asked this question in the project
chat on 2026-12-28, together with decision 0019, and recommended options
were given. They did not choose between the options. They replied: work
independently towards the goals (2026-12-28, 09:53 UTC). The lead
decided under that delegation. The product owner then explicitly
approved committing this record and 0019 (2026-12-28). The delegation is
also recorded on #226.

## Context

Decision 0016 rule 2 counts a server-side script's file name in an
upload or a file parameter (`x7Hq.php`, `a.jsp`) as a payload. Such a
request is scored in its template's class, mostly cmdi. Before that
bullet existed, these uploads were set aside as `uninspected`.

The attack is the file's contents. The MVP does not inspect a multipart
file part (spec 3.2), so the engine sees only a random name with a
script extension.

On arm A's test set (main d11d3e1), applied exactly as rule 1 below
reads, these are **234 requests**, all from nuclei tag runs (#231):

| Class | Requests |
| --- | ---: |
| cmdi | 233 |
| traversal | 1 |

- A request whose file name or file parameter also carries another payload stays in its
  class. Examples are a traversal (`filename=../../wp-config.php`) or a
  URL (`dest=http://interact.sh`). 13 requests that only an R2 pattern
  match would count are therefore not on the line.
- The 233 are part of the 1,442 cmdi requests without commix (decision
  0017).
- The model detects the 234 at 2.8% at 0.02% FPR and 6.1% at each run's
  own threshold, with lab-host `Referer` and `Origin` ignored as decision
  0011 does (#231 review).
- Training on 1,176 generated script-name uploads did not teach them
  (#228). Arm C detected the script names at 8.3%, and commix fell about
  50 points against arm L, the arm without those records.

Nothing in the inspected bytes of these requests executes a command or
injects anything. A content model cannot learn them from the request.

**This is a change made after seeing the misses.** It reverses one
bullet of 0016's frozen rules. That is the move this record refuses for
payload-free steps (rule 4), so the difference is stated here: the
file's contents are never inspected by design (spec 3.2), whichever
model is trained. Payload-free steps are a judgement about bytes the
engine does read.

## Decision

1. **A new ungated line, `upload`.** On the per-template basis, an
   attack request of any class goes there instead of its class when both
   hold:
   - (a) its only payload, under 0016 rule 2, is a server-side script's
     file name in an upload or a file parameter (`labels.SCRIPT_FILE`,
     `labels.FILE_NAME`);
   - (b) it is not a request of sqlmap, ghauri or commix, as in 0016.

   The line is reported like `recon` and never gated. An xss request can
   land there only if it meets (a), which no xss request does today.
2. **The current basis does not change.** It keeps these requests in
   their classes. It is the all-inclusive view of 0016 rule 4.
3. **Both numbers in every report.** Model reports, PRs and release
   notes give:
   - the per-class values (cmdi with and without commix, decision 0017)
     with the uploads in and with them out;
   - the all-class value with the uploads in and with them out.

   The gates are measured with them out.
4. **Nothing else is set aside.** Steps with no payload syntax stay where
   0016's frozen rules put them.
   - #226 counted about 250 cmdi requests whose bytes hold no command or
     code, which 0016's wide rules keep.
   - Narrowing those rules after seeing what the model misses would
     flatter the model.
   - They are re-examined only by 0016 rule 6: on a sample not used to
     write the rules, with the result frozen before it is applied.
5. **Comparisons across this change** (decision 0011) recompute both arms
   on the same basis from their stored scores. A primary metric from
   before this record is not compared with one after it.

## Consequences

Arm A (main), 5 seeds (#231):

| | Uploads in | Uploads out |
| --- | ---: | ---: |
| cmdi without commix, 0.02% FPR | 39.8% (1,442) | 46.9% (1,209) |
| cmdi without commix, own threshold | 49.8% | 58.2% |
| all classes, 0.02% FPR | 90.41% | 91.05% |

- Per seed, cmdi without commix with the uploads out, at 0.02% FPR:
  45.2 / 47.3 / 54.9 / 39.0 / 47.9.
- Decision 0017's set falls to 1,209 requests, still above its minimum of
  500.
- The cmdi gate stays 80%, and no value above passes it.
- Traversal loses 1 request.
- The first counts in PR #230 (247 requests, 47.0%) matched any field against R2's pattern. #231 applies rule 1 as written, and this table follows #231.
- A model can no longer fail a class because of file contents it cannot
  read. It also cannot be credited for them.
- The rules of decision 0019 do not carry this change or any gate. R2's
  hits are reported on the `upload` line, and separately where they fall
  in gated classes.
