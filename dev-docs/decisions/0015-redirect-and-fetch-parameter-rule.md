# 0015 Open redirect and SSRF: a parameter rule beside the model, not key-aware model input

Status: a design recommendation by team 2 (2026-12-17, issue #190), for the team 2 lead. It is not a
plan to build.

- The spec places rule-based engines at M3 (section 2 table, 15.2). Putting a deterministic rule in the
  request path before M3 is a scope decision for the product owner.
- Placement also needs the team 1 lead, because team 1 owns the engine interface.
- Until both have decided, nothing here is built. Owner: team 2.

## Context

The URL-valued set is 171 nuclei requests whose top field is a URL in a query, form or JSON value
(#139). At 3.10% FPR, 0.6.0 blocks 18 to 52 of them across the five seeds measured here.

Training on open redirect and SSRF payloads from PayloadsAllTheThings (#164) raised that to 112 on
average. The same data also turned ordinary page URLs (Referer values, `page_url` form fields) into
false positives. Benign page URLs added as hard negatives cancelled most of the gain: arm C reached 81
on average and arm D 86 (#164).

The cause is that a field reaches the model without its parameter name. To the model, `next=https://x`
and `website=https://x` look the same (#190). The issue proposed two fixes:

1. **Key-aware input:** prefix each parameter value with its name.
2. **A deterministic rule outside the model,** on the 19 redirect and fetch parameters that the Open
   Redirect page of PayloadsAllTheThings documents.

## Measurements

The method is decision 0011:

- 4 seeds per arm.
- Detection is measured at matched FPR on the benign test set.
- Lab-host Referer and Origin values are ignored, and the #156 set-aside XSS requests are left out.
- The primary metric is the mean detection at 3.10%, 3.38% and 1.00% FPR, compared as paired per-seed
  differences against 0.6.0.
- Primaries are computed from unrounded per-point detection. That is why 0.6.0 seed 1 is 83.10 here
  and 83.11 in #151, which averaged the rounded points.

The test requests are the 0.6.0 run's, byte for byte. Option 1's token tables differ by design; its
request ids and fields were checked equal.

### Option 2, the rule

**Where the rule looks.** The rule looks at fields of kind query, form, JSON or multipart whose name is
one of the 19 documented names:

checkout_url, continue, dest, destination, go, image_url, next, redir, redirect_uri, redirect_url,
redirect, return_path, return_to, return, returnTo, rurl, target, url, view

- **Names compare case-insensitively.** The list's `returnTo` therefore equals `returnto`.
- **A nested name is reduced to its last key segment:**
  - Split the extracted name at `.` and `[`, and strip a trailing `]` from each segment.
  - Drop empty and all-digit segments; these are array indexes.
  - The last segment that remains is the name.
  - So `a.b[0]`, `a[b][]` and `a[0].b` give `b`. A multipart field uses its form-data `name` the same
    way.
- On the 0.6.0 splits, this definition and the simpler "text after the last `.` or `[`" match the same
  fields, so the numbers below hold for both.

**When it fires.** The rule fires when the value is one of these:

- **internal:** either of these:
  - a URL (`scheme://`, `//`, `/\` and the like) whose host is loopback, private, link-local or a cloud
    metadata address;
  - a URL with a non-web scheme (`file:`, `gopher:`, `dict:`, `ldap:`, `php:`, `data:`, `javascript:` …).
- **external:** a URL whose host differs from the request's `Host`.

**Variants.** There are three:

- **A:** internal or external, in all 19 names.
- **B:** internal only.
- **C:** internal in all 19 names, and external in all names except `url`.

**What the benign data covers.** The rule learns nothing, so every benign split can show what it
costs. Counts on the 0.6.0 run's splits:

| | Benign test (16,852) | Benign train + validation (103,819) | Attack test hits (36,251) | URL-valued set alone (of 171) | Referer probes (96) |
| --- | --- | --- | --- | --- | --- |
| A | 0 | 754 (0.73%) | 149 | 93 | 0 |
| B | 0 | 0 | 25 | 3 | 0 |
| C | 0 | 0 | 113 | 72 | 0 |

The benign data covers the rule in only one place, `url`:

- **The benign test set has no field with any of the 19 names.**
- **In train and validation, 4,164 requests carry one of the names, but only 5 of the 19 names
  occur:** `url` (2,148 requests), `go` (1,524), `target` (239), `view` (165) and `destination` (100).
- **Only `url` ever holds a URL value,** in 754 requests:
  - 709 are the WordPress comment form's `url` (the commenter's website);
  - 44 are the oEmbed endpoint's `url` query;
  - 1 is a `/fetch` query.

  These 754 are all of variant A's false positives.

**Variant C's false-positive cost is unmeasured.** Its external check (18 names, `url` excluded) and
its internal check were tested on zero benign URL-valued fields. Its zero is not a measurement.
Legitimate traffic does send other-host URLs in these names:

- OAuth and OIDC authorization requests: `redirect_uri` is the client's callback, usually on another
  host than the identity provider.
- SSO hops across subdomains (`login.example.com` to `app.example.com`): `return_to`, `continue`,
  `next`, `target`.
- `checkout_url` pointing to a payment provider.
- `image_url` on a CDN.
- Intranet applications that redirect to private addresses. The internal check flags these.

**A correction to the first version of this note.** That version counted 101,819 benign requests and
3,941 with one of the names. Nothing was excluded. The counts came from the 0.4.0 run's splits by
mistake. That run has 2,000 fewer hard negatives (6,000 against 8,000), and the extra ones contain
`go`, `target`, `view` and `destination` but no URL value. The 754 URL-valued requests and every other
number in this note are unchanged. The test split is the same in both runs.

The Referer probes are 0 by construction. A Referer header is not a parameter, and the probes' form
field `page_url` is not one of the 19 names.

#### Combined with the 0.6.0 model by OR

A request is flagged if either the model or the rule flags it. The model's threshold is matched again,
so that the combination's FPR on the benign test set stays at or below the target. The rule has no
benign test hits, so the thresholds equal the model's own.

| Seed | 0.6.0 primary | A: primary (diff), URL set at 3.10% | C: primary (diff), URL set at 3.10% | 0.6.0 URL set at 3.10% |
| --- | --- | --- | --- | --- |
| 20261210 | 82.00 | 82.24 (+0.24), 110 | 82.17 (+0.17), 90 | 46 |
| 1 | 83.10 | 83.38 (+0.27), 114 | 83.32 (+0.22), 98 | 31 |
| 2 | 84.64 | 84.87 (+0.23), 112 | 84.81 (+0.17), 97 | 52 |
| 3 | 79.27 | 79.51 (+0.25), 113 | 79.45 (+0.19), 95 | 43 |
| Mean | | +0.25 ± 0.02, 112 | +0.19 ± 0.02, 95 | 43 |

The gain does not depend on the seed, because the rule does not.

These numbers show what the rule would add. They are not model results (see "Decision").

The rule misses 78 of the 171 whatever the model does, because their parameter is not one of the 19.
Examples: `redirect_to` (8), no name (10), `imageurl` (3), `returnurl`, `redirecturl` and `srcurl` (2
each), and many other names with one or two requests each.

### Option 1, key-aware input (prototype)

**Setup.**

- The prototype is on branch `team2/exp-190-keyprefix` and is not for merge.
- It starts from the #164 source plus arm C's page-URL hard negatives. That is the arm where the name
  should matter most.
- A query, form, JSON or multipart value is windowed as
  `<lowercased name, at most 32 bytes>=<value>`.
- The prefilter still decides on the value alone.

**How it was scored.** The engine does not prefix, so `calibrate` and `evaluate` (ml-replay) do not
apply. Each run's exported model scored the test token tables and the probes offline, windowed the same
way. The same script reproduces the 0.6.0 and arm C numbers of #164.

**Seeds.** Seed 2 had an unmatched 1.00% point (0.47% achieved), so seed 2 is not comparable. A fifth
seed (4) was trained for both arms. The "Unmatched points" provision of decision 0011 rule 4 requires
this.

| Seed | 0.6.0 primary | Option 1 primary (diff) | URL set at 3.10%, 0.6.0 / option 1 | Referer probes, option 1 | cmdi at 3.10%, 0.6.0 / option 1 |
| --- | --- | --- | --- | --- | --- |
| 20261210 | 82.00 | 75.60 (−6.40) | 46 / 61 | 0 | 54.2 / 29.4 |
| 1 | 83.10 | 80.70 (−2.40) | 31 / 63 | 0 | 60.9 / 44.4 |
| 2 | 84.64 | 78.14 (not comparable) | 52 / 71 | 0 | 64.2 / 50.8 |
| 3 | 79.27 | 80.57 (+1.30) | 43 / 122 | 1 (form) | 22.8 / 44.2 |
| 4 | 81.62 | 75.54 (−6.08) | 18 / 43 | 1 (form) | 51.3 / 36.7 |
| Mean, comparable seeds | | −3.40 ± 3.62 | 35 / 72 | | |

**Result.** Option 1 is worse than arm C without the prefix:

- Arm C's primary is −0.08 ± 1.67 against 0.6.0, and its URL set mean is 81.
- The prefix lowers SSTI in every seed, and cmdi and traversal in most.
- A likely cause: the model learns the parameter names of the training sites, and these do not carry
  over to the test tools.
- The prefix also takes up to 33 bytes of the first window.

## Decision (proposed)

This is a design recommendation, pending the product owner's scope decision (see "Status").

**The rule:**

- **Option 2, variant C**, in detect mode first:
  - Flag an internal, metadata or non-web-scheme URL in any of the 19 documented parameters, when the
    request's own `Host` is a public name or address. On an intranet host, private targets are normal.
  - Flag an absolute URL to another site in any of them except `url`.
- "Another site" means a different registrable domain (public suffix list), not a different exact
  `Host`. This keeps SSO hops across subdomains of one site quiet. The effect on the attack sets is not
  measured yet.
- The `Host` compared is the one the connector receives. Which one to use behind a reverse proxy is
  part of the placement question (#202).
- **The measured numbers belong to the measured variant, not to this one.** The measured variant C
  compares the exact `Host` and flags private targets whatever the request's own `Host`. The lab's
  `.test` hosts are not public, so the recommended rule would not flag private targets in the lab's
  requests. The 113 attack hits, the 95 of 171 and the +0.19 pp therefore describe the measured
  variant only. The recommended variant is measured again, on the same sets and seeds, before any
  build (#202).
- It runs beside the model and is combined by OR.
- It is a fixed check with no thresholds and no training. Its verdict reason names the rule, not the
  model.

**Option 1 is not pursued.** The bundle format and contract C6 stay as they are.

**The rule stays out of every model metric:**

- The spec 11.3 gates, Table B and decision 0011 rule 4 are measured on the model alone.
- The rule's contribution is reported separately, as in this note.
- A rule must not hide a model regression or carry a model release.

**Detect mode is the false-positive measurement.** This data cannot give it.

- **What is counted.** The rule's `would_block` events, per parameter name and per kind (internal or
  external), together with the number of requests that carry each name. The events stay on the
  operator's infrastructure.
- **When a name moves to block.**
  - The name needs at least 1,000 requests carrying it in the detect period.
  - The operator reviews that name's `would_block` events.
  - The name moves only if the reviewed false positives are under 0.1% of those requests.
  - A name that has not met this stays in detect mode. Per site, the operator may also remove a name.
- **Who decides.**
  - For one deployment, the operator decides, for their own site.
  - The default shipped mode of each name is decided by the team 2 lead, with the product owner.
  - That default decision needs benign data that contains the name (#203).

## Consequences

**What the rule adds and what it costs:**

- At unchanged FPR on the benign test set, combined with 0.6.0, the URL-valued set goes from 43 to 95
  (mean of 4 seeds), and the primary from the model alone plus the rule rises by 0.19 pp. These are the
  rule's numbers, not the model's.
- Variant C's false-positive cost on the 18 names other than `url` is unmeasured. Our benign data has
  no URL value in any of them. The detect period above is where it is measured.
- The benign test set cannot show this rule's cost, because it has none of the 19 names. A rule change
  is checked on every benign split. Benign data with redirect and fetch parameters is missing (#203).

**The gap that remains:**

- The rule falls short of the #164 success level (mean ≥ 140, no seed under 100).
- Nearly all of the remaining gap is requests whose parameter name is not one of the 19 documented
  ones.
- Widening the list would make it our own list, which is a separate proposal (#204).

**Other work:**

- #164 stays a draft. Its data moves the model toward the URL-valued set only at the cost measured
  there. Whether to keep any of it is a separate decision.
- Placement in the request path, and how the rule reports a match, is a follow-up for teams 1 and 2
  (#202). It is blocked on the product owner's scope decision and comes before any code.
- Before any build, the recommended variant (registrable domain, private targets only from a public
  `Host`) is measured again in the same way as variant C here. Its numbers replace the measured
  variant's in any decision to build (#202).
