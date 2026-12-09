# engine-noop

Test engine with configurable delay and verdict. Never shipped in release packages;
the internal capture package of P3 includes it ([dev-docs/packaging.md](../../dev-docs/packaging.md)).

Owner: team 1. Specified in section 4.2 of the [spec](../../dev-docs/spec/spec.md).

Its config sets a fixed verdict and score, the phases it declares, a fixed
or randomised delay, an error rate, a panic rate, the health it reports, and
optionally a `marker`: a finding for every field whose decoded value
contains the marker (issue #47), so that findings, labelling and
`exclude_field` exceptions can be tested before the ML engine exists. The
keys are listed in the crate's rustdoc (`cargo doc -p engine-noop --open`)
and served as JSON Schema by `NoopFactory::config_schema`.

```yaml
kind: EngineConfig
name: slow-blocker
engine: noop
spec: {verdict: block, delay_ms: 5, jitter_ms: 5, error_rate: 0.01}
```

- `tests/pipeline.rs`: integration tests of the pipeline (spec 3.5, 3.6,
  failure cases 4 to 7 of spec 11.2).
- `benches/pipeline.rs`: the pipeline's hot-path overhead,
  `cargo bench -p engine-noop --bench pipeline`.

See [dev-docs/pipeline.md](../../dev-docs/pipeline.md).
