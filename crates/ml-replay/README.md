# ml-replay

Scores requests with the real ML engine (`engine-ml`) and a model bundle.
Owner: team 2. Used by the training pipeline's `calibrate` and `evaluate`
stages (W11, `training/shrike_training/replay.py`), so thresholds and
evaluation numbers come from the code that serves traffic (spec 10.2:
"by replaying requests through the real Rust engine"; spec 11.3: "through
the real engine"). Never shipped in release packages.

```sh
cargo build --release -p ml-replay
target/release/ml-replay --bundle model.swm [--workers N] [--max-windows N] < requests.jsonl > scores.jsonl
```

- **Input:** one request per line: `method`, `target`, `headers` (list of
  `name`/`value`), `body` (optional), `body_state` (`none`, `complete`,
  `truncated`). A byte string is under `<key>` when it is UTF-8, else under
  `<key>_base64` (contracts C3, C7): the `request` object of the pipeline's
  common records as it is.
- **Output:** one line per request, in input order:
  `{"score": s, "partial": p, "reason": r}`.
- **How:** the bundle goes through every load check of contract C6, golden
  vectors included. The engine config sets explicit thresholds of 1
  (detect and block), so a decision's score is the request's highest field
  score, never raised to a threshold, except for a request over the window
  budget, which the engine raises to the detect threshold (spec 9.1) and
  tags: `partial` is then true and the score 1. The headers phase runs
  first; a request with a body then runs the body phase on the same
  transaction, as the daemon does, and the request's score is the higher
  of the two decisions'. Requests run concurrently, at most four per
  inference worker, so the pool never reports `overloaded`.
- **ONNX Runtime:** loaded as the engine loads it (`scripts/fetch-onnxruntime`,
  `crates/engine-ml/README.md`).
