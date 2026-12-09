//! Checks responses against the C3 contract,
//! `dev-docs/contracts/admin-api/openapi.yaml`: the status is one the
//! operation declares, the media type matches, required headers are
//! present, and the body satisfies the declared schema. Every operation
//! checked is recorded, so a test can assert that each one was exercised.
//!
//! The schema check is a small JSON Schema subset, enough for the C3
//! document: `$ref`, `allOf`, `anyOf`, `oneOf`, `type`, `const`, `enum`,
//! `required`, `properties`, `additionalProperties`, `items`, `minimum`,
//! `maximum`, `minItems`, `minLength` and `maxLength`. `pattern` is not
//! interpreted (no regex engine); the tests check such values directly.

use std::collections::BTreeSet;
use std::sync::Mutex;

use serde_json::Value;

pub struct Contract {
    spec: Value,
    seen: Mutex<BTreeSet<(String, String)>>,
}

/// A response as the test client read it.
#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "body is not JSON ({e}): {}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

impl Contract {
    pub fn load() -> Contract {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../dev-docs/contracts/admin-api/openapi.yaml"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let spec: Value = serde_saphyr::from_str(&text).unwrap();
        Contract {
            spec,
            seen: Mutex::new(BTreeSet::new()),
        }
    }

    /// Every operation of the contract as (path template, method).
    pub fn operations(&self) -> BTreeSet<(String, String)> {
        let mut ops = BTreeSet::new();
        for (path, item) in self.spec["paths"].as_object().unwrap() {
            for m in ["get", "put", "post", "patch", "delete"] {
                if item.get(m).is_some() {
                    ops.insert((path.clone(), m.to_owned()));
                }
            }
        }
        ops
    }

    pub fn seen(&self) -> BTreeSet<(String, String)> {
        self.seen.lock().unwrap().clone()
    }

    /// The path template a concrete path matches.
    fn template(&self, path: &str) -> Option<String> {
        let segs: Vec<&str> = path.split('/').collect();
        self.spec["paths"]
            .as_object()
            .unwrap()
            .keys()
            .filter(|t| {
                let ts: Vec<&str> = t.split('/').collect();
                ts.len() == segs.len()
                    && ts
                        .iter()
                        .zip(&segs)
                        .all(|(t, s)| t.starts_with('{') || t == s)
            })
            // A literal segment beats a parameter (/v1/events/summary).
            .max_by_key(|t| t.split('/').filter(|s| !s.starts_with('{')).count())
            .cloned()
    }

    fn resolve<'a>(&'a self, v: &'a Value) -> &'a Value {
        match v.get("$ref").and_then(Value::as_str) {
            Some(r) => {
                let mut cur = &self.spec;
                for part in r.trim_start_matches("#/").split('/') {
                    cur = &cur[part];
                }
                self.resolve(cur)
            }
            None => v,
        }
    }

    /// Checks `resp` to `method path` against the contract and records the
    /// operation. `405` is allowed on any path (C3 README).
    pub fn check(&self, method: &str, path: &str, resp: &Resp) {
        let path_only = path.split('?').next().unwrap();
        let t = self
            .template(path_only)
            .unwrap_or_else(|| panic!("{path_only} is not in the contract"));
        let m = method.to_ascii_lowercase();
        let op = &self.spec["paths"][&t][&m];
        if resp.status == 405 {
            assert!(resp.header("allow").is_some(), "405 without Allow");
            self.check_body(
                &self.spec["components"]["schemas"]["Problem"],
                resp,
                "application/problem+json",
                &format!("{method} {path}"),
            );
            return;
        }
        assert!(!op.is_null(), "{method} {t} is not in the contract");
        self.seen.lock().unwrap().insert((t.clone(), m));
        let status = resp.status.to_string();
        let declared = op["responses"].get(&status).unwrap_or_else(|| {
            panic!(
                "{method} {path}: status {status} is not declared; body {}",
                resp.text()
            )
        });
        let declared = self.resolve(declared);
        let ctx = format!("{method} {path} -> {status}");
        if let Some(headers) = declared.get("headers").and_then(Value::as_object) {
            for (name, h) in headers {
                let h = self.resolve(h);
                if h.get("required") == Some(&Value::Bool(true)) {
                    assert!(resp.header(name).is_some(), "{ctx}: header {name} missing");
                }
            }
        }
        match declared.get("content").and_then(Value::as_object) {
            None => assert!(resp.body.is_empty(), "{ctx}: body not expected"),
            Some(content) => {
                let (media, c) = content.iter().next().unwrap();
                self.check_body(&c["schema"], resp, media, &ctx);
            }
        }
    }

    fn check_body(&self, schema: &Value, resp: &Resp, media: &str, ctx: &str) {
        let ct = resp.header("content-type").unwrap_or("");
        assert!(
            ct.split(';').next().unwrap().trim() == media,
            "{ctx}: content type {ct:?}, expected {media}"
        );
        let body: Value = if media.ends_with("json") {
            resp.json()
        } else {
            Value::String(resp.text())
        };
        let mut errors = Vec::new();
        self.validate(schema, &body, "", &mut errors);
        assert!(errors.is_empty(), "{ctx}: {errors:#?}\nbody: {body:#}");
    }

    fn validate(&self, schema: &Value, v: &Value, at: &str, errors: &mut Vec<String>) {
        let s = self.resolve(schema);
        if let Some(all) = s.get("allOf").and_then(Value::as_array) {
            for sub in all {
                self.validate(sub, v, at, errors);
            }
        }
        for key in ["anyOf", "oneOf"] {
            if let Some(any) = s.get(key).and_then(Value::as_array) {
                let ok = any.iter().any(|sub| {
                    let mut e = Vec::new();
                    self.validate(sub, v, at, &mut e);
                    e.is_empty()
                });
                if !ok {
                    errors.push(format!("{at}: matches none of {key}"));
                }
            }
        }
        if let Some(t) = s.get("type") {
            let types: Vec<&str> = match t {
                Value::String(t) => vec![t.as_str()],
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
                _ => vec![],
            };
            let ok = types.iter().any(|t| match *t {
                "string" => v.is_string(),
                "integer" => v.is_i64() || v.is_u64(),
                "number" => v.is_number(),
                "boolean" => v.is_boolean(),
                "object" => v.is_object(),
                "array" => v.is_array(),
                "null" => v.is_null(),
                _ => false,
            });
            if !ok {
                errors.push(format!("{at}: {v} is not of type {t}"));
                return;
            }
        }
        if let Some(c) = s.get("const")
            && c != v
        {
            errors.push(format!("{at}: {v} is not {c}"));
        }
        if let Some(e) = s.get("enum").and_then(Value::as_array)
            && !e.contains(v)
        {
            errors.push(format!("{at}: {v} is not one of {e:?}"));
        }
        if let Some(n) = v.as_f64() {
            if let Some(min) = s.get("minimum").and_then(Value::as_f64)
                && n < min
            {
                errors.push(format!("{at}: {n} < minimum {min}"));
            }
            if let Some(max) = s.get("maximum").and_then(Value::as_f64)
                && n > max
            {
                errors.push(format!("{at}: {n} > maximum {max}"));
            }
        }
        if let Some(st) = v.as_str() {
            let n = st.chars().count() as u64;
            if let Some(min) = s.get("minLength").and_then(Value::as_u64)
                && n < min
            {
                errors.push(format!("{at}: shorter than {min}"));
            }
            if let Some(max) = s.get("maxLength").and_then(Value::as_u64)
                && n > max
            {
                errors.push(format!("{at}: longer than {max}"));
            }
        }
        if let Some(obj) = v.as_object() {
            if let Some(req) = s.get("required").and_then(Value::as_array) {
                for r in req.iter().filter_map(Value::as_str) {
                    if !obj.contains_key(r) {
                        errors.push(format!("{at}: required {r} missing"));
                    }
                }
            }
            if let Some(props) = s.get("properties").and_then(Value::as_object) {
                for (k, sub) in props {
                    if let Some(pv) = obj.get(k) {
                        self.validate(sub, pv, &format!("{at}/{k}"), errors);
                    }
                }
            }
            if let Some(add) = s.get("additionalProperties")
                && add.is_object()
            {
                let props = s.get("properties").and_then(Value::as_object);
                for (k, pv) in obj {
                    if props.is_none_or(|p| !p.contains_key(k)) {
                        self.validate(add, pv, &format!("{at}/{k}"), errors);
                    }
                }
            }
        }
        if let Some(arr) = v.as_array() {
            if let Some(min) = s.get("minItems").and_then(Value::as_u64)
                && (arr.len() as u64) < min
            {
                errors.push(format!("{at}: fewer than {min} items"));
            }
            if let Some(items) = s.get("items") {
                for (i, item) in arr.iter().enumerate() {
                    self.validate(items, item, &format!("{at}/{i}"), errors);
                }
            }
        }
    }
}
