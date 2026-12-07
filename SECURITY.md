# Security policy

## Reporting a vulnerability

Report privately through
[GitHub private vulnerability reporting](https://github.com/michalmedvecky/shrike-waf/security/advisories/new),
not in a public issue. Expect an acknowledgement within 7 days.

## Supported versions

Shrike is pre-release. Fixes land on `main`; no release is supported until
`v0.1.0`.

## What counts

In scope:

- Crashes, hangs or unbounded memory use caused by crafted input.
- Requests that Shrike and the protected application parse differently.
- Bypassing authentication of the local API.
- Request data that leaks past redaction, or leaves the host.
- Privilege or permission problems in the packages.

Not vulnerabilities:

- An attack the ML model does not detect. Open a public issue with a
  synthetic sample; this is how the model improves.
- Traffic passing while the daemon is down or slow. Failing open is the
  documented default (spec 3.6 and 8.4). Operators who prefer to fail closed
  set `shrike_fail_mode closed` in nginx (daemon down or slow) and
  `fail_mode: closed` on the site (deadline or engine error).
