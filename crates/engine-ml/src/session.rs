//! ONNX Runtime: the process-wide environment, sessions built from a
//! bundle's model, and one inference call (spec 9.2, contract C6 check 14b).

use std::sync::{Arc, OnceLock};

use ort::logging::LogLevel;
use ort::session::Session;
use ort::session::builder::GraphOptimizationLevel;
use ort::value::{TensorElementType, TensorRef, ValueType};
use shrike_core::window::SEQUENCE_LENGTH;

/// The number of classes the model outputs.
pub const CLASS_COUNT: usize = 8;

/// The ONNX Runtime version the `ort` crate links (C6: the training
/// pipeline's `onnxruntime` must be the same version).
pub const ORT_VERSION: &str = "1.31.0";

/// ONNX Runtime allows one environment per process; every instance shares
/// it. Telemetry is off, and ONNX Runtime's own log lines (warnings and
/// errors only; they never contain request data) go to the daemon's log.
fn environment() -> Result<&'static ort::environment::Environment, String> {
    static ENV: OnceLock<Result<ort::environment::Environment, String>> = OnceLock::new();
    ENV.get_or_init(|| {
        ort::init()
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

/// Builds a session from model bytes in memory with the engine's settings:
/// CPU provider, one intra-op and one inter-op thread per call (spec 9.2),
/// all graph optimisations.
pub fn build(model: &[u8]) -> Result<Session, String> {
    let env = environment()?;
    let mut builder = Session::builder(env)
        .and_then(|b| Ok(b.with_intra_threads(1)?))
        .and_then(|b| Ok(b.with_inter_threads(1)?))
        .and_then(|b| Ok(b.with_parallel_execution(false)?))
        .and_then(|b| Ok(b.with_intra_op_spinning(false)?))
        .and_then(|b| Ok(b.with_optimization_level(GraphOptimizationLevel::All)?))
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
/// `[symbolic, 257]`) and one output `probabilities` (float32,
/// `[symbolic, 8]`).
pub fn check_io(session: &Session) -> Result<(), String> {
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
    if i.name() != "tokens"
        || !is_tensor(i.dtype(), TensorElementType::Int64, SEQUENCE_LENGTH as i64)
    {
        return Err(format!(
            "the input is {:?}: {}, expected \"tokens\": i64 [?, 257]",
            i.name().chars().take(64).collect::<String>(),
            describe(i.dtype())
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

/// Runs `rows` windows (`tokens` holds `rows * 257` token ids) through the
/// model and returns `rows * 8` probabilities.
pub fn run(session: &mut Session, tokens: &[i64], rows: usize) -> Result<Vec<f32>, String> {
    debug_assert_eq!(tokens.len(), rows * SEQUENCE_LENGTH);
    let input = TensorRef::from_array_view(([rows, SEQUENCE_LENGTH], tokens))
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
