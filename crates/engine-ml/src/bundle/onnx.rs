//! Load check 14a (contract C6, "The model"): `model.onnx` decoded as an
//! ONNX `ModelProto` and checked **before** ONNX Runtime sees it.
//!
//! ONNX Runtime's API reports only input and output names, types and shapes;
//! opset imports, node domains, functions and external data locations are
//! read here, from the protobuf wire format, so that a model that names an
//! external file is refused before ONNX Runtime could open it. Only the
//! fields these checks need are decoded; everything else is skipped by its
//! wire type.
//!
//! A protobuf parser keeps the last occurrence of a repeated singular
//! scalar and **merges** repeated occurrences of a singular message, so a
//! model that repeats a singular field could show these checks one value
//! and ONNX Runtime another. Every singular field read here must therefore
//! occur at most once; exporters never write one twice.
//!
//! Field numbers are those of `onnx.proto3` (ONNX 1.x):
//!
//! | Message | Fields read |
//! | --- | --- |
//! | `ModelProto` | 1 `ir_version`, 7 `graph`, 8 `opset_import`, 14 `metadata_props`, 20 `training_info`, 25 `functions` |
//! | `StringStringEntryProto` | 1 `key` |
//! | `OperatorSetIdProto` | 1 `domain`, 2 `version` |
//! | `GraphProto` | 1 `node`, 5 `initializer`, 15 `sparse_initializer` |
//! | `NodeProto` | 4 `op_type`, 5 `attribute`, 7 `domain` |
//! | `AttributeProto` | 5 `t`, 6 `g`, 10 `tensors`, 11 `graphs`, 22 `sparse_tensor`, 23 `sparse_tensors` |
//! | `TensorProto` | 13 `external_data`, 14 `data_location` |
//! | `SparseTensorProto` | 1 `values`, 2 `indices` |

use super::{BundleError, Code};

/// The lowest accepted ONNX IR version.
pub const MIN_IR_VERSION: u64 = 8;
/// The accepted opset versions of the default domain.
pub const OPSETS: std::ops::RangeInclusive<u64> = 17..=21;

fn err(detail: impl Into<String>) -> BundleError {
    BundleError::new(Code::Model, detail)
}

/// One protobuf field.
enum Wire<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

/// Iterates over the fields of one protobuf message.
struct Fields<'a> {
    buf: &'a [u8],
}

fn varint(buf: &mut &[u8]) -> Option<u64> {
    let mut n: u64 = 0;
    for i in 0..10 {
        let (&b, rest) = buf.split_first()?;
        *buf = rest;
        if i == 9 && b > 1 {
            return None;
        }
        n |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Some(n);
        }
    }
    None
}

impl<'a> Iterator for Fields<'a> {
    type Item = Result<(u64, Wire<'a>), BundleError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        let bad = || Some(Err(err("model.onnx is not a valid ONNX protobuf")));
        let Some(key) = varint(&mut self.buf) else {
            return bad();
        };
        let field = key >> 3;
        if field == 0 {
            return bad();
        }
        let wire = match key & 7 {
            0 => match varint(&mut self.buf) {
                Some(v) => Wire::Varint(v),
                None => return bad(),
            },
            1 | 5 => {
                let n = if key & 7 == 1 { 8 } else { 4 };
                if self.buf.len() < n {
                    return bad();
                }
                self.buf = &self.buf[n..];
                Wire::Fixed
            }
            2 => {
                let Some(len) = varint(&mut self.buf) else {
                    return bad();
                };
                let Some(len) = usize::try_from(len).ok().filter(|&l| l <= self.buf.len()) else {
                    return bad();
                };
                let (data, rest) = self.buf.split_at(len);
                self.buf = rest;
                Wire::Bytes(data)
            }
            // Groups (3, 4) are not used by ONNX; 6 and 7 do not exist.
            _ => return bad(),
        };
        Some(Ok((field, wire)))
    }
}

fn fields(buf: &[u8]) -> Fields<'_> {
    Fields { buf }
}

fn utf8(b: &[u8]) -> String {
    String::from_utf8_lossy(b).chars().take(64).collect()
}

/// Field numbers of singular fields already seen in one message.
#[derive(Default)]
struct Seen(u64);

impl Seen {
    /// Fails when singular field `field` of message `message` occurs again.
    fn once(&mut self, field: u64, message: &str, name: &str) -> Result<(), BundleError> {
        debug_assert!(field < 64);
        let bit = 1u64 << field;
        if self.0 & bit != 0 {
            return Err(err(format!(
                "model.onnx repeats the singular field {message}.{name}"
            )));
        }
        self.0 |= bit;
        Ok(())
    }
}

/// The `metadata_props` key from which ONNX Runtime reads session options
/// when the environment variable `ORT_LOAD_CONFIG_FROM_MODEL` is set: a
/// bundle must not configure the runtime.
pub const ORT_CONFIG_KEY: &[u8] = b"ort_config";

fn is_default_domain(d: &[u8]) -> bool {
    d.is_empty() || d == b"ai.onnx"
}

/// Check 14a.
pub fn check(model: &[u8]) -> Result<(), BundleError> {
    if model.is_empty() {
        return Err(err("model.onnx is empty"));
    }
    let mut ir_version = None;
    let mut graph = None;
    let mut opsets: Vec<(Vec<u8>, u64)> = Vec::new();
    let mut seen = Seen::default();
    for f in fields(model) {
        match f? {
            (1, Wire::Varint(v)) => {
                seen.once(1, "ModelProto", "ir_version")?;
                ir_version = Some(v);
            }
            (7, Wire::Bytes(b)) => {
                seen.once(7, "ModelProto", "graph")?;
                graph = Some(b);
            }
            (8, Wire::Bytes(b)) => {
                let (mut domain, mut version) = (Vec::new(), 0);
                let mut seen = Seen::default();
                for g in fields(b) {
                    match g? {
                        (1, Wire::Bytes(d)) => {
                            seen.once(1, "OperatorSetIdProto", "domain")?;
                            domain = d.to_vec();
                        }
                        (2, Wire::Varint(v)) => {
                            seen.once(2, "OperatorSetIdProto", "version")?;
                            version = v;
                        }
                        _ => {}
                    }
                }
                opsets.push((domain, version));
            }
            (14, Wire::Bytes(b)) => {
                let mut seen = Seen::default();
                for g in fields(b) {
                    if let (1, Wire::Bytes(key)) = g? {
                        seen.once(1, "StringStringEntryProto", "key")?;
                        if key == ORT_CONFIG_KEY {
                            return Err(err(
                                "model.onnx carries ONNX Runtime session options (metadata_props key ort_config)",
                            ));
                        }
                    }
                }
            }
            (20, _) => return Err(err("model.onnx holds training information")),
            (25, _) => return Err(err("model.onnx defines functions, which are not allowed")),
            (1 | 7 | 8, _) => return Err(err("model.onnx is not a valid ONNX protobuf")),
            _ => {}
        }
    }
    match ir_version {
        Some(v) if v >= MIN_IR_VERSION => {}
        Some(v) => {
            return Err(err(format!(
                "IR version {v} is too old, at least {MIN_IR_VERSION} is needed"
            )));
        }
        None => return Err(err("model.onnx has no IR version")),
    }
    match opsets.as_slice() {
        [] => return Err(err("model.onnx has no opset_import")),
        [(d, v)] if is_default_domain(d) => {
            if !OPSETS.contains(v) {
                return Err(err(format!(
                    "opset version {v} of the default domain is not from 17 to 21"
                )));
            }
        }
        [(d, _)] => {
            return Err(err(format!("opset_import names domain {:?}", utf8(d))));
        }
        many => {
            if let Some((d, _)) = many.iter().find(|(d, _)| !is_default_domain(d)) {
                return Err(err(format!("opset_import names domain {:?}", utf8(d))));
            }
            return Err(err(format!(
                "opset_import has {} entries, exactly one (the default domain) is allowed",
                many.len()
            )));
        }
    }
    let Some(graph) = graph else {
        return Err(err("model.onnx has no graph"));
    };
    check_graph(graph)
}

fn check_graph(graph: &[u8]) -> Result<(), BundleError> {
    for f in fields(graph) {
        match f? {
            (1, Wire::Bytes(node)) => check_node(node)?,
            (5, Wire::Bytes(t)) => check_tensor(t, "an initializer")?,
            (15, Wire::Bytes(t)) => check_sparse(t, "a sparse initializer")?,
            (1 | 5 | 15, _) => return Err(err("model.onnx is not a valid ONNX protobuf")),
            _ => {}
        }
    }
    Ok(())
}

fn check_node(node: &[u8]) -> Result<(), BundleError> {
    let mut op = Vec::new();
    let mut domain: &[u8] = &[];
    let mut attributes = Vec::new();
    let mut seen = Seen::default();
    for f in fields(node) {
        match f? {
            (4, Wire::Bytes(b)) => {
                seen.once(4, "NodeProto", "op_type")?;
                op = b.to_vec();
            }
            (5, Wire::Bytes(b)) => attributes.push(b),
            (7, Wire::Bytes(b)) => {
                seen.once(7, "NodeProto", "domain")?;
                domain = b;
            }
            _ => {}
        }
    }
    if !is_default_domain(domain) {
        return Err(err(format!(
            "node {:?} is in domain {:?}, only the default domain is allowed",
            utf8(&op),
            utf8(domain)
        )));
    }
    if matches!(op.as_slice(), b"If" | b"Loop" | b"Scan") {
        return Err(err(format!(
            "node {:?} is control flow, which is not allowed",
            utf8(&op)
        )));
    }
    for a in attributes {
        let mut seen = Seen::default();
        for f in fields(a) {
            match f? {
                (5, Wire::Bytes(t)) => {
                    seen.once(5, "AttributeProto", "t")?;
                    check_tensor(t, "an attribute tensor")?;
                }
                (10, Wire::Bytes(t)) => check_tensor(t, "an attribute tensor")?,
                (22, Wire::Bytes(t)) => {
                    seen.once(22, "AttributeProto", "sparse_tensor")?;
                    check_sparse(t, "an attribute sparse tensor")?;
                }
                (23, Wire::Bytes(t)) => check_sparse(t, "an attribute sparse tensor")?,
                (6 | 11, _) => {
                    return Err(err(format!(
                        "node {:?} has a subgraph attribute, which is not allowed",
                        utf8(&op)
                    )));
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn check_tensor(t: &[u8], what: &str) -> Result<(), BundleError> {
    let mut seen = Seen::default();
    for f in fields(t) {
        match f? {
            (13, _) => return Err(err(format!("{what} names external data"))),
            (14, Wire::Varint(v)) => {
                seen.once(14, "TensorProto", "data_location")?;
                if v != 0 {
                    return Err(err(format!("{what} has data_location EXTERNAL")));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn check_sparse(t: &[u8], what: &str) -> Result<(), BundleError> {
    let mut seen = Seen::default();
    for f in fields(t) {
        match f? {
            (1, Wire::Bytes(b)) => {
                seen.once(1, "SparseTensorProto", "values")?;
                check_tensor(b, what)?;
            }
            (2, Wire::Bytes(b)) => {
                seen.once(2, "SparseTensorProto", "indices")?;
                check_tensor(b, what)?;
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints() {
        let mut b: &[u8] = &[0x96, 0x01];
        assert_eq!(varint(&mut b), Some(150));
        let mut b: &[u8] = &[0xff; 11];
        assert_eq!(varint(&mut b), None);
        let mut b: &[u8] = &[0x80];
        assert_eq!(varint(&mut b), None);
    }

    #[test]
    fn garbage_is_refused_without_panicking() {
        for input in [
            &b"\x00"[..],
            b"\x0a\xff\xff\xff\xff\x0f",
            b"\x0b",
            b"\x08",
            b"\x3a\x05ab",
        ] {
            assert_eq!(check(input).unwrap_err().code, Code::Model, "{input:?}");
        }
    }

    #[test]
    fn repeated_singular_fields_are_refused() {
        // ir_version twice.
        let e = check(b"\x08\x08\x08\x09").unwrap_err();
        assert!(e.detail.contains("ModelProto.ir_version"), "{}", e.detail);
        // Two (empty) graphs: a parser would merge them.
        let e = check(b"\x08\x08\x3a\x00\x3a\x00").unwrap_err();
        assert!(e.detail.contains("ModelProto.graph"), "{}", e.detail);
    }
}
