//! Records where the engine loads ONNX Runtime from at run time
//! (`SHRIKE_ONNXRUNTIME_LIB`, read by `src/session.rs`).
//!
//! The path is fixed when the crate is built, never read from the
//! environment of the running daemon:
//!
//! - `SHRIKE_ONNXRUNTIME_LIB` set at build time (packages: the library they
//!   install, for example `/usr/lib/shrike/libonnxruntime.so.1.31.0`);
//! - otherwise the library `scripts/fetch-onnxruntime` installs in the
//!   repository (development, CI).

use std::path::PathBuf;

const VERSION: &str = "1.31.0";

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SHRIKE_ONNXRUNTIME_LIB");
    let path = match std::env::var("SHRIKE_ONNXRUNTIME_LIB") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            let file = match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
                Ok("macos") => format!("libonnxruntime.{VERSION}.dylib"),
                _ => format!("libonnxruntime.so.{VERSION}"),
            };
            let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
            let root = manifest
                .parent()
                .and_then(|p| p.parent())
                .map(PathBuf::from)
                .unwrap_or(manifest);
            root.join(".cache/onnxruntime")
                .join(VERSION)
                .join("lib")
                .join(file)
                .display()
                .to_string()
        }
    };
    println!("cargo:rustc-env=SHRIKE_ONNXRUNTIME_LIB={path}");
}
