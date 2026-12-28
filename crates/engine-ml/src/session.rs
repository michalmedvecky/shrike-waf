//! ONNX Runtime: the process-wide environment, sessions built from a
//! bundle's model, and one inference call (spec 9.2, contract C6 check 14b).

use std::sync::{Arc, OnceLock};

use ort::logging::LogLevel;
use ort::session::Session;
use ort::session::builder::GraphOptimizationLevel;
pub use ort::session::builder::PrepackedWeights;
use ort::value::{TensorElementType, TensorRef, ValueType};

use crate::bundle::Format;

/// The number of classes the model outputs.
pub const CLASS_COUNT: usize = 8;

/// The ONNX Runtime version the engine loads (C6: the training pipeline's
/// `onnxruntime` must be the same version). The library's own version
/// string must be exactly this (`check_version`); the file name alone
/// proves nothing.
pub const ORT_VERSION: &str = "1.31.0";

/// Refuses a library whose version string is not exactly [`ORT_VERSION`].
pub fn check_version(found: &str) -> Result<(), String> {
    if found == ORT_VERSION {
        Ok(())
    } else {
        Err(format!(
            "ONNX Runtime at {LIBRARY} is version {:?}, the engine needs {ORT_VERSION}",
            found.chars().take(64).collect::<String>()
        ))
    }
}

/// The version string of the library at `path`, from its
/// `OrtGetApiBase()->GetVersionString()`, before `ort` initialises it.
#[allow(unsafe_code)]
fn library_version(path: &str) -> Result<String, String> {
    // SAFETY: loading the library runs its initialisers; it is the ONNX
    // Runtime library the build named (an absolute path, build.rs), which
    // `ort` loads next anyway.
    let lib = unsafe { libloading::Library::new(path) }
        .map_err(|e| format!("loading ONNX Runtime from {path} failed: {}", bounded(e)))?;
    type GetApiBase = unsafe extern "C" fn() -> *const ort::sys::OrtApiBase;
    // SAFETY: `OrtGetApiBase` has this signature in every ONNX Runtime
    // release (onnxruntime_c_api.h).
    let get: libloading::Symbol<GetApiBase> = unsafe { lib.get(b"OrtGetApiBase\0") }
        .map_err(|_| format!("{path} is not ONNX Runtime (no OrtGetApiBase)"))?;
    // SAFETY: both calls take no arguments and return pointers to static
    // data of the library, which stays loaded while `lib` lives; the string
    // is copied before `lib` is dropped.
    unsafe {
        let base = get();
        if base.is_null() {
            return Err(format!("{path}: OrtGetApiBase returned null"));
        }
        let s = ((*base).GetVersionString)();
        if s.is_null() {
            return Err(format!("{path}: no version string"));
        }
        Ok(std::ffi::CStr::from_ptr(s).to_string_lossy().into_owned())
    }
}

/// Where ONNX Runtime is loaded from, fixed at build time (build.rs): the
/// library `scripts/fetch-onnxruntime` installs, or the package's.
pub const LIBRARY: &str = env!("SHRIKE_ONNXRUNTIME_LIB");

/// ONNX Runtime allows one environment per process; every instance shares
/// it. The library is loaded on first use, so a daemon without an ML engine
/// never loads it, and a missing library is a configuration error of the
/// engine config, not a failed start. Telemetry is off, and ONNX Runtime's
/// own log lines (warnings and errors only; they never contain request data)
/// go to the daemon's log.
fn environment() -> Result<&'static ort::environment::Environment, String> {
    static ENV: OnceLock<Result<ort::environment::Environment, String>> = OnceLock::new();
    ENV.get_or_init(|| {
        if !std::path::Path::new(LIBRARY).is_file() {
            return Err(format!(
                "ONNX Runtime {ORT_VERSION} is not installed at {LIBRARY} (development: run scripts/fetch-onnxruntime)"
            ));
        }
        check_version(&library_version(LIBRARY)?)?;
        ort::init_from(LIBRARY)
            .map_err(|e| format!("loading ONNX Runtime failed: {}", bounded(e)))?
            .with_name("shrike")
            .with_telemetry(false)
            .with_logger(Arc::new(
                |level: LogLevel, category: &str, _id: &str, location: &str, message: &str| {
                    match level {
                        LogLevel::Error | LogLevel::Fatal => {
                            tracing::error!(category, location, message, "onnx runtime")
                        }
                        LogLevel::Warning => {
                            tracing::warn!(category, location, message, "onnx runtime")
                        }
                        _ => {}
                    }
                },
            ))
            .build()
            .map_err(|e| format!("starting ONNX Runtime failed: {e}"))
    })
    .as_ref()
    .map_err(Clone::clone)
}

fn bounded(e: impl std::fmt::Display) -> String {
    let s = e.to_string();
    s.chars().take(200).collect()
}

/// Loads ONNX Runtime if it is not loaded yet.
pub fn load() -> Result<(), String> {
    environment().map(|_| ())
}

/// The session config entries the engine sets on every session (C6, "The
/// model"), besides threads and optimisation level.
///
/// - `session.load_model_format` = `ONNX`: see [`build`].
/// - `session.qdq_matmulnbits_accuracy_level` = `1`: with all graph
///   optimisations, ONNX Runtime fuses a weight `DequantizeLinear` and its
///   `MatMul` into `MatMulNBits`. At its default accuracy level (4) that
///   kernel quantises the activations to int8, and its int8 code differs by
///   CPU class (x86-64 with AVX2 only, with AVX-512 VNNI, ARM64): scores
///   then depend on the machine (issues #137, #210). Level 1 asks for
///   float32, so the activations stay float as C6 describes. No latency
///   change was measured on ARM64 and on GitHub-hosted x86-64 runners (AVX2
///   only and AVX-512 VNNI); the spec 11.4 reference machine is measured at
///   the next model's gate run.
pub const SESSION_CONFIG: &[(&str, &str)] = &[
    ("session.load_model_format", "ONNX"),
    ("session.qdq_matmulnbits_accuracy_level", "1"),
];

/// Builds a session from model bytes in memory with the engine's settings:
/// CPU provider, one intra-op thread per call (spec 9.2), sequential
/// execution (so no inter-op threads), all graph optimisations, and the
/// config entries of [`SESSION_CONFIG`]. Sessions of
/// one bundle share `weights`, the pre-packed copies of their initialisers.
///
/// Only the ONNX protobuf format is accepted: without
/// `session.load_model_format`, ONNX Runtime loads bytes that carry the ORT
/// flatbuffer identifier (`ORTM` at offset 4) as an ORT-format model, which
/// check 14a never sees.
pub fn build(model: &[u8], weights: &PrepackedWeights) -> Result<Session, String> {
    let env = environment()?;
    let mut builder = Session::builder(env)
        .and_then(|mut b| {
            for (key, value) in SESSION_CONFIG {
                b = b.with_config_entry(*key, *value)?;
            }
            Ok(b)
        })
        .and_then(|b| Ok(b.with_intra_threads(1)?))
        // Has no effect with sequential execution; set so that no default
        // thread pool is created either way.
        .and_then(|b| Ok(b.with_inter_threads(1)?))
        .and_then(|b| Ok(b.with_parallel_execution(false)?))
        .and_then(|b| Ok(b.with_intra_op_spinning(false)?))
        .and_then(|b| Ok(b.with_optimization_level(GraphOptimizationLevel::All)?))
        .and_then(|b| Ok(b.with_prepacked_weights(weights)?))
        .map_err(|e| {
            format!(
                "configuring the ONNX Runtime session failed: {}",
                bounded(e)
            )
        })?;
    builder
        .commit_from_memory(model)
        .map_err(|e| format!("ONNX Runtime refused the model: {}", bounded(e)))
}

fn describe(t: &ValueType) -> String {
    match t {
        ValueType::Tensor { ty, shape, .. } => {
            let dims: Vec<String> = shape
                .iter()
                .map(|d| if *d < 0 { "?".into() } else { d.to_string() })
                .collect();
            format!("{ty} [{}]", dims.join(", "))
        }
        other => other.to_string(),
    }
}

fn is_tensor(t: &ValueType, elem: TensorElementType, cols: i64) -> bool {
    matches!(t, ValueType::Tensor { ty, shape, .. }
        if *ty == elem && shape.len() == 2 && shape[0] < 0 && shape[1] == cols)
}

/// Check 14b's input and output rule: exactly one input `tokens` (int64,
/// `[symbolic, 257]` in format 1, `[symbolic, 290]` in format 2) and one
/// output `probabilities` (float32, `[symbolic, 8]`).
pub fn check_io(session: &Session, format: Format) -> Result<(), String> {
    let sequence = format.sequence_length();
    let inputs = session.inputs();
    let outputs = session.outputs();
    if inputs.len() != 1 {
        return Err(format!(
            "the model has {} inputs, exactly one (tokens) is required",
            inputs.len()
        ));
    }
    if outputs.len() != 1 {
        return Err(format!(
            "the model has {} outputs, exactly one (probabilities) is required",
            outputs.len()
        ));
    }
    let (i, o) = (&inputs[0], &outputs[0]);
    if i.name() != "tokens" || !is_tensor(i.dtype(), TensorElementType::Int64, sequence as i64) {
        return Err(format!(
            "the input is {:?}: {}, expected \"tokens\": i64 [?, {sequence}] (bundle format {})",
            i.name().chars().take(64).collect::<String>(),
            describe(i.dtype()),
            format.number()
        ));
    }
    if o.name() != "probabilities"
        || !is_tensor(o.dtype(), TensorElementType::Float32, CLASS_COUNT as i64)
    {
        return Err(format!(
            "the output is {:?}: {}, expected \"probabilities\": f32 [?, 8]",
            o.name().chars().take(64).collect::<String>(),
            describe(o.dtype())
        ));
    }
    Ok(())
}

/// Runs `rows` windows (`tokens` holds `rows` sequences of the bundle
/// format's length, 257 or 290 token ids) through the model and returns
/// `rows * 8` probabilities.
pub fn run(session: &mut Session, tokens: &[i64], rows: usize) -> Result<Vec<f32>, String> {
    if rows == 0 || !tokens.len().is_multiple_of(rows) {
        return Err(format!(
            "{} token ids are not {rows} sequences of one length",
            tokens.len()
        ));
    }
    let sequence = tokens.len() / rows;
    let input = TensorRef::from_array_view(([rows, sequence], tokens))
        .map_err(|e| format!("building the input tensor failed: {}", bounded(e)))?;
    let outputs = session
        .run(ort::inputs![input])
        .map_err(|e| format!("inference failed: {}", bounded(e)))?;
    let (shape, data) = outputs[0]
        .try_extract_tensor::<f32>()
        .map_err(|e| format!("reading the output failed: {}", bounded(e)))?;
    if shape.len() != 2 || shape[0] != rows as i64 || shape[1] != CLASS_COUNT as i64 {
        return Err(format!(
            "the output has shape {:?}, expected [{rows}, 8]",
            &shape[..]
        ));
    }
    Ok(data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::SESSION_CONFIG;

    #[test]
    fn sessions_run_matmulnbits_on_float_activations() {
        // C6 "The model": the key and value are part of the contract; the
        // training pipeline's sessions set the same (bundlecheck.session).
        assert!(SESSION_CONFIG.contains(&("session.qdq_matmulnbits_accuracy_level", "1")));
    }

    #[test]
    fn sessions_load_the_onnx_format_only() {
        assert!(SESSION_CONFIG.contains(&("session.load_model_format", "ONNX")));
    }

    #[test]
    fn no_config_key_is_set_twice() {
        let mut keys: Vec<&str> = SESSION_CONFIG.iter().map(|(k, _)| *k).collect();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), SESSION_CONFIG.len());
    }
}
