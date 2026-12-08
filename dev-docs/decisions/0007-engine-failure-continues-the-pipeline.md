# 0007 An engine failure is recorded and the pipeline continues

Status: accepted (2026-12-07, W4, PR #55; team 1 lead). Goes into the P2
phase report; the product owner may still reverse it.

## Context

Spec 3.6 said an engine that returns an error or panics "is treated the
same way" as a passed deadline: the daemon stops waiting and answers with
the site's fail mode. Read literally, the first failing engine ends the
pipeline. Under the default `fail_mode: open`, a request crafted to make
one engine fail (a parser edge case, an input that panics a model) would
then skip every engine after it, including engines in `block` mode.

## Decision

- An engine that returns an error, panics, or reports `failed` health is
  recorded with its failure reason (`engine_error` or `overloaded`), and the
  pipeline **continues**: later engines and later phases still run and may
  enforce a `block` or `allow`.
- If no engine enforces a verdict, the site's fail mode applies when the
  pipeline ends, with the first failure's reason.
- This holds for engines in `detect` mode too: a failing detect-mode engine
  triggers the fail mode. With `fail_mode: open` that only turns the action
  into `fail_open` (counted and recorded as an event, so slow or broken
  engines are visible during a detect rollout). **With `fail_mode: closed` it
  returns 503**, even though the engine's verdict would not have been
  enforced.
- The deadline is unchanged: when it passes, the pipeline stops at once and
  applies the fail mode with reason `deadline`. An answer that arrives after
  the deadline (an engine that did not yield) is discarded the same way.
- Added 2026-12-07 (W5, PR #59, team 1 lead; amended after review): the
  deadline is **paused while the daemon waits for the request body** (from
  `NeedBody` to the last body frame), because the body arrives at client
  upload speed. The nginx module sends the body as soon as it holds the
  body limit (or the whole body, if shorter), not after the whole upload
  (W8). The wait is bounded by a fixed **idle** limit of 60 s, reset by
  every body frame, like nginx's `client_body_timeout`; when it passes,
  the fail mode applies with reason `deadline`. So inspection depends on
  neither the upload's length nor the fail mode, and a client that
  drip-feeds the body is bounded by the idle limit and the stream limits.

## Consequences

- No input can make one engine's failure switch off the engines after it.
- Under `fail_mode: closed`, a later enforced `allow` (an allow list) lets a
  request through although an earlier engine failed.
- Operators who run `fail_mode: closed` during a detect-mode rollout get 503s
  when a detect-mode engine fails. The ML rollout guide (team 2) and the
  operator docs warn about it.
- Spec 3.6 is amended to say this; `dev-docs/pipeline.md` describes the
  behaviour. Reversing it is a few lines in `shrike_core::pipeline`.
