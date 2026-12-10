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
  one intra-op and one inter-op thread per call (spec 9.2), all graph
  optimisations, model from memory.

**Supported bundle formats:** 1.

The prefilter, the windowing and the tokens are `shrike-core`'s
(`prefilter_clears`, `windows`, `Window::tokens`); this crate has no copy.

## ONNX Runtime

The `ort` crate is pinned exactly (`=2.0.0-rc.15`, C6) and links ONNX
Runtime **1.31.0** statically. The training pipeline's `onnxruntime` must be
the same version (`testdata/model-bundle/requirements.lock` pins it for the
fixtures).

At build time, the `ort-sys` build script downloads pyke's prebuilt ONNX
Runtime for the target from `cdn.pyke.io`, checks it against the SHA-256
pinned in the `ort-sys` source (`build/download/dist.tsv`), and caches it in
the user's cache directory (`~/.cache/ort.pyke.io` on Linux,
`~/Library/Caches/ort.pyke.io` on macOS). Prebuilt binaries exist for the
MVP's targets: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu` and
`aarch64-apple-darwin` (development). CI caches the directory
(`.github/workflows/ci.yml`, job `rust`).

The download needs TLS at build time. `ort-sys` uses `ureq` with rustls for
it (feature `tls-rustls`), which brings Mozilla's root certificates
(`webpki-roots`, licence CDLA-Permissive-2.0, allowed in `deny.toml` for
this). Nothing of the download path is linked into `shriked`. ONNX Runtime
itself is MIT; `cargo deny` cannot see the downloaded library, so its
licence is recorded here.

A build without network access (an offline package builder, a mirror) has
these options, none of which needs a change here:

1. Prime the cache: copy `~/.cache/ort.pyke.io/dfbin/<target>/<sha256>/`
   from a machine that built once. The hash is the pinned one, so the copy
   is checked by its path name only; copy it from a trusted machine.
2. Point `ORT_LIB_PATH` at a directory with a static ONNX Runtime 1.31.0
   build (`libonnxruntime.a` and its dependencies), built from source or
   taken from the same pyke archive. `ort-sys` then downloads nothing.
3. Set `ORT_SKIP_DOWNLOAD=1` with option 2 to make an accidental download
   an error.

Vendoring the binary into the repository is not an option (size, and
binaries in git).
