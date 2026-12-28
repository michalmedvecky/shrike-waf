# 0018 Script-file uploads are reported apart from the cmdi gate

Status: **accepted** (lead decision, 2026-12-28). The product owner
delegated it: on 2026-12-28 they declined to choose between the options
and asked the teams to work independently towards the goals. It changes
what a gate of spec 11.3 counts. Spec 16.4 says a gate is not lowered
silently, so this record and every report state it. Owner: team 2.
Issue #226.

## Context

Decision 0016 keeps an upload in the attack set when its file name is a
server-side script's (`x7Hq.php`, `a.jsp`), and scores it in the class of
its template, mostly cmdi. The attack is the file's contents. The MVP
does not inspect a multipart file part (spec 3.2), so the engine sees
only a random name with a script extension.

The diagnosis on #226 found:

- **254 of the 1,442 cmdi requests without commix** (decision 0017) are
  such uploads. They make up 31.7% of the misses.
- The model detects them at 6.9% at 0.02% FPR.
- Training on 1,176 generated script-name uploads (#228, arm C) moved
  this to 8.3%. It cost commix detection 42 points.

Nothing in the inspected bytes of these requests executes a command. A
content model is the wrong tool for them. Decision 0019 adds a
deterministic rule that catches them.

## Decision

1. **A new ungated line, `upload`.** An attack request is put there
   instead of its class when both hold:
   - (a) its only payload, under the rules of 0016, is a server-side
     script's file name in an upload or a file parameter;
   - (b) it is not a request of sqlmap, ghauri or commix, as in 0016.

   The extension list is the one 0016 uses (`labels.set_aside`). The
   line is reported like `recon` and never gated.
2. **Both numbers in every report.** Model reports, PRs and release
   notes give the cmdi values (with and without commix, decision 0017)
   with the uploads both in and out. The gate is measured with them out.
3. **The rule of decision 0019 is reported on the `upload` line.** It
   gets its own detection and false-positive numbers, separate from the
   model, as in 0015.
4. **Nothing else moves.** Steps with no payload syntax stay where
   0016's frozen rules put them.
   - #226 counted about 250 cmdi requests whose bytes hold no command or
     code, which 0016's wide rules keep.
   - Narrowing those rules after seeing what the model misses would
     flatter the model. That is the risk 0016 warned against.
   - They are re-examined only by 0016 rule 6: on a sample not used to
     write the rules, with the result frozen before it is applied.

## Consequences

- cmdi without commix at 0.02% FPR, arm A (main), 5 seeds: 39.8% with the
  uploads in and 46.8% with them out (#226). The gate stays 80%, and
  neither number passes it.
- The 90% gate for all attack classes loses the same 254 requests, and
  the `upload` line reports them.
- A model can no longer fail cmdi because of file contents it cannot
  read. It also cannot be credited for them.
