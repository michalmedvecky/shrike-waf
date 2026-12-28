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
reads, these are **247 requests**, all from nuclei tag runs:

| Class | Requests |
| --- | ---: |
| cmdi | 238 |
| other_attack | 6 |
| traversal | 3 |

- The 238 are part of the 1,442 cmdi requests without commix (decision
  0017).
- The model detects them at 2.9% at 0.02% FPR (#202). That rises to 4.0%
  if lab-host `Referer` and `Origin` are ignored, as decision 0011 does.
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

Arm A (main), 5 seeds (#202 and the #230 review recount):

| | Uploads in | Uploads out |
| --- | ---: | ---: |
| cmdi without commix, 0.02% FPR | 39.8% (1,442) | 47.0% (1,204) |
| cmdi without commix, own threshold | 49.8% | 58.3% |
| all classes, 0.02% FPR | 90.4% | 91.1% |

- Per seed, cmdi without commix with the uploads out, at 0.02% FPR:
  45.4 / 47.5 / 55.1 / 39.1 / 48.1.
- Decision 0017's set falls to 1,204 requests, still above its minimum of
  500.
- The cmdi gate stays 80%, and no value above passes it.
- Other_attack and traversal lose 6 and 3 requests.
- A model can no longer fail a class because of file contents it cannot
  read. It also cannot be credited for them.
- The rules of decision 0019 do not carry this change or any gate. R2's
  hits are reported on the `upload` line, and separately where they fall
  in gated classes.
