# engine-ml

ML engine runtime. Owner: team 2. Specified in section 9 of the
[spec](../../dev-docs/spec/spec.md); model bundles in contract C6
([model-bundle.md](../../dev-docs/contracts/model-bundle.md)).

- `src/bundle/`: loads a `.swm` bundle from memory with every C6 load check,
  in order, each failure a `ConfigError` at `/model` whose message starts
  with the stable code (`bundle.tar`, `bundle.golden`, ...). A small ustar
  reader (`tar.rs`), JSON that refuses duplicate keys (`json.rs`), the
  manifest checks equivalent to the schema (`manifest.rs`), the ONNX
  protobuf pre-check before ONNX Runtime sees the model (`onnx.rs`), the
  vectors (`vectors.rs`) and the golden check (`mod.rs`).
- `src/session.rs`: the ONNX Runtime environment and sessions: CPU provider,
  one intra-op thread per call and sequential execution (spec 9.2), all
  graph optimisations, model from memory in the ONNX format only (never
  sniffed as an ORT-format model), pre-packed weights shared by the
  sessions of one bundle.

**Supported bundle formats:** 1.

The prefilter, the windowing and the tokens are `shrike-core`'s
(`prefilter_clears`, `windows`, `Window::tokens`); this crate has no copy.

## ONNX Runtime

The engine runs **Microsoft's official ONNX Runtime 1.31.0 release**, the
same build as the training pipeline's `onnxruntime` 1.31.0 wheel
(`testdata/model-bundle/requirements.lock`); the two change together (C6).
The `ort` crate is pinned exactly (`=2.0.0-rc.15`, C6) and used with
`load-dynamic`: nothing is downloaded or linked at build time, and ONNX
Runtime is loaded when the first ML engine instance is built.

- **Development and CI:** run `scripts/fetch-onnxruntime` once. It
  downloads `onnxruntime-<os>-<arch>-1.31.0.tgz` from the
  `microsoft/onnxruntime` GitHub release, checks it against the SHA-256
  digest pinned in the script (Linux x86_64, Linux aarch64, macOS arm64),
  and unpacks it into `.cache/onnxruntime/1.31.0/` (git-ignored).
  `scripts/check test` runs it first, and CI caches the directory by the
  script's contents.
- **Where the engine looks:** the path is fixed when the crate is built
  (`build.rs`), never read from the daemon's environment: the library the
  script installs, or `$SHRIKE_ONNXRUNTIME_LIB` if set at build time
  (it must be absolute; the build fails otherwise).
- **Version check:** before `ort` initialises the library, the engine reads
  its version string (`OrtGetApiBase()->GetVersionString()`, the only
  `unsafe` code in the crate) and refuses anything but exactly `1.31.0`.
- **Packages (C9):** ship `libonnxruntime.so.1.31.0` from the same archive
  as `/usr/lib/shrike/libonnxruntime.so.1.31.0` and build `shriked` with
  `SHRIKE_ONNXRUNTIME_LIB=/usr/lib/shrike/libonnxruntime.so.1.31.0`. An
  offline builder needs only the archive, checked against the same digest.
- **Without the library**, or with another version, building an `ml`
  engine config fails with `bundle.model: ONNX Runtime 1.31.0 is not
  installed at <path> ...` (or `... is version "x", the engine needs
  1.31.0`); the daemon and every other engine run as before.

Why this and not pyke's prebuilt static library (`ort`'s default
`download-binaries`): Microsoft's release is the reference build, its
digests are pinned in this repository, and no download or TLS stack (ureq,
rustls, aws-lc, the Mozilla root list) is compiled into every build.
Microsoft publishes shared libraries only, so the engine loads one; loading
it at run time, from a path fixed at build time, needs no rpath and turns a
missing library into a configuration error instead of a daemon that cannot
start. ONNX Runtime is MIT licensed; `cargo deny` cannot see it, so its
licence is recorded here and in C9.
