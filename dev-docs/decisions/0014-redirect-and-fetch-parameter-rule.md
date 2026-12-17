# 0014 Open redirect and SSRF: a parameter rule beside the model, not key-aware model input

Status: proposed by team 2 (2026-12-17, issue #190), for the team 2 lead.
Placing the rule in the request path also needs the team 1 lead, because
team 1 owns the engine interface. Owner: team 2.

## Context

The URL-valued set is 171 nuclei requests whose top field is a URL in a
query, form or JSON value (#139). The 0.6.0 model blocks 31 to 52 of them
at 3.10% FPR. Training on open redirect and SSRF payloads from
PayloadsAllTheThings (#164) raised that to 112 on average. The same data
also turned ordinary page URLs (Referer values, `page_url` form fields)
into false positives. Benign page URLs as hard negatives cancelled most of
the gain: arm C reached 81 on average, arm D 86 (#164).

The cause is that a field reaches the model without its parameter name,
so `next=https://x` and `website=https://x` look the same (#190). The
issue proposed two fixes:

1. **Key-aware input:** prefix each parameter value with its name.
2. **A deterministic rule outside the model,** on the 19 redirect and
   fetch parameters that the Open Redirect page of PayloadsAllTheThings
   documents.

## Measurements

The method is decision 0011:

- 4 seeds per arm.
- Detection is measured at matched FPR on the benign test set.
- Lab-host Referer and Origin values are ignored, and the #156 set-aside
  XSS requests are left out.
- The primary metric is the mean detection at 3.10%, 3.38% and 1.00% FPR,
  compared as paired per-seed differences against 0.6.0.

The test requests are the 0.6.0 run's, byte for byte. Option 1's token
tables differ by design; its request ids and fields were checked equal.

### Option 2, the rule

The rule fires on a field of kind query, form, JSON or multipart whose
name is one of the 19 documented names. The comparison is case-insensitive
and uses the last key segment of a nested name. The names are:

checkout_url, continue, dest, destination, go, image_url, next, redir,
redirect_uri, redirect_url, redirect, return_path, return_to, return,
returnTo, rurl, target, url, view

The rule fires when the value is one of these:

- **internal:** a URL (`scheme://`, `//`, `/\` and the like) whose host is
  loopback, private, link-local or a cloud metadata address, or a
  non-web scheme (`file:`, `gopher:`, `dict:`, `ldap:`, `php:`, `data:`,
  `javascript:` …);
- **external:** a URL whose host differs from the request's `Host`.

There are three variants:

- **A:** internal or external, in all 19 names.
- **B:** internal only.
- **C:** internal in all 19 names, and external in all names except `url`.

The rule learns nothing, so all benign splits measure its false positive
cost, not only the test split:

| | Benign test (16,852) | Benign train + validation (101,819) | Attack test hits (36,251) | URL-valued set alone (of 171) | Referer probes (96) |
| --- | --- | --- | --- | --- | --- |
| A | 0 | 754 (0.74%) | 149 | 93 | 0 |
| B | 0 | 0 | 25 | 3 | 0 |
| C | 0 | 0 | 113 | 72 | 0 |

Two findings:

- **The benign test set has no field with any of the 19 names.** Its zero
  says nothing about the rule. The train and validation splits do have
  such fields: 3,941 requests, 754 of them with a URL value.
- **All 754 false positives of A come from the `url` name.** 709 are the
  WordPress comment form's `url` (the commenter's website). 44 are the
  oEmbed endpoint's `url` query. 1 is a `/fetch` query. C drops external
  URLs in `url` and has no false positive in any benign split.

The Referer probes are 0 by construction. A Referer header is not a
parameter, and the probes' form field `page_url` is not one of the 19.

#### Combined with the 0.6.0 model by OR

A request is flagged if the model or the rule flags it. The model's
threshold is matched again so that the combination's FPR on the benign
test set stays at or below the target. Because the rule has no benign
test hits, the thresholds equal the model's own.

| Seed | 0.6.0 primary | A: primary (diff), URL set at 3.10% | C: primary (diff), URL set at 3.10% | 0.6.0 URL set at 3.10% |
| --- | --- | --- | --- | --- |
| 20261210 | 82.00 | 82.24 (+0.24), 110 | 82.17 (+0.17), 90 | 46 |
| 1 | 83.10 | 83.38 (+0.27), 114 | 83.32 (+0.22), 98 | 31 |
| 2 | 84.64 | 84.87 (+0.23), 112 | 84.81 (+0.17), 97 | 52 |
| 3 | 79.27 | 79.51 (+0.25), 113 | 79.45 (+0.19), 95 | 43 |
| Mean | | +0.25 ± 0.02, 112 | +0.19 ± 0.02, 95 | 43 |

The gain does not depend on the seed, because the rule does not.

The rule misses 78 of the 171 whatever the model does, because their
parameter is not one of the 19. Examples: `redirect_to` (8), no name (10),
`imageurl` (3), `returnurl`, `redirecturl`, `srcurl` (2 each), and
many other names with one or two requests each.

### Option 1, key-aware input (prototype)

The prototype is on branch `team2/exp-190-keyprefix` and is not for
merge. It starts from the #164 source with arm C's page-URL hard
negatives, the arm where the name should matter most. A query, form, JSON
or multipart value is windowed as `<lowercased name, at most 32 bytes>=<value>`.
The prefilter still decides on the value alone.

The engine does not prefix, so `calibrate` and `evaluate` (ml-replay) do
not apply. Each run's exported model scored the test token tables and the
probes offline, windowed the same way. The same script reproduces the
0.6.0 and arm C numbers of #164.

Seed 2 had an unmatched 1.00% point (0.47% achieved), so seed 2 is not
comparable. A fifth seed (4) was trained for both arms, as rule 3 of
decision 0011 requires.

| Seed | 0.6.0 primary | Option 1 primary (diff) | URL set at 3.10%, 0.6.0 / option 1 | Referer probes, option 1 | cmdi at 3.10%, 0.6.0 / option 1 |
| --- | --- | --- | --- | --- | --- |
| 20261210 | 82.00 | 75.60 (−6.40) | 46 / 61 | 0 | 54.2 / 29.4 |
| 1 | 83.10 | 80.70 (−2.40) | 31 / 63 | 0 | 60.9 / 44.4 |
| 2 | 84.64 | 78.14 (not comparable) | 52 / 71 | 0 | 64.2 / 50.8 |
| 3 | 79.27 | 80.57 (+1.30) | 43 / 122 | 1 (form) | 22.8 / 44.2 |
| 4 | 81.62 | 75.54 (−6.08) | 18 / 43 | 1 (form) | 51.3 / 36.7 |
| Mean, comparable seeds | | −3.40 ± 3.62 | 35 / 72 | | |

Option 1 is worse than arm C without the prefix. Arm C's primary is
−0.08 ± 1.67 against 0.6.0, and its URL set mean is 81. The prefix lowers
SSTI in every seed, and cmdi and traversal in most. A likely cause is that
the model learns parameter names of the training sites, which do not
carry over to the test tools. The prefix also takes up to 33 bytes of
the first window.

## Decision (proposed)

- **Option 2, variant C**, in detect mode first:
  - Flag an internal, metadata or non-web-scheme URL in any of the 19
    documented parameters.
  - Flag an absolute URL to another host in any of them except `url`.
- It runs beside the model and is combined by OR.
- It is a fixed check with no thresholds and no training. Its verdict
  reason names the rule, not the model.
- Option 1 is not pursued. The bundle format and contract C6 stay as they
  are.

## Consequences

- At unchanged FPR on the benign test set, combined with 0.6.0, the URL-valued
  set goes from 43 to 95 (mean of 4 seeds) and the primary metric by
  +0.19 pp. There are no false positives on any benign split and none on
  the Referer probes.
- This falls short of the #164 success level (mean ≥ 140, no seed under
  100). Nearly all of the remaining gap is requests whose parameter name
  is not one of the 19 documented ones. Widening the list would be our own
  list, with its own false positive check on the benign train and
  validation splits, and is a separate proposal.
- The benign test set cannot show this rule's false positive cost, because
  it has no field with any of the 19 names. A rule change is checked on
  all benign splits, as above. Benign data with redirect parameters
  (login `next`, `return_to`) is missing and should be added.
- #164 stays a draft. Its data trains the model toward the URL-valued set
  only at the cost measured there. Whether to keep any of it is a separate
  decision.
- Placement in the request path, and how the rule reports a match, is for
  team 1 and team 2 to settle in a follow-up issue. That work comes before
  any code.
