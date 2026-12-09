//! Every example in the contract decodes with the generated types. This is
//! the generator smoke test the contract README defers to X8: a construct
//! the generator maps wrongly shows up as an example that does not decode.

use serde_json::Value;

use crate::generated::decode_as;

const SPEC: &str = include_str!("../../../dev-docs/contracts/admin-api/openapi.yaml");

fn schema_name(schema: &Value) -> Option<&str> {
    schema
        .get("$ref")?
        .as_str()?
        .strip_prefix("#/components/schemas/")
}

/// Collects (schema name, example, where) from media type objects.
fn media_examples<'a>(v: &'a Value, at: String, out: &mut Vec<(String, &'a Value, String)>) {
    match v {
        Value::Object(m) => {
            if let Some(name) = m.get("schema").and_then(schema_name) {
                if let Some(e) = m.get("example") {
                    out.push((name.to_string(), e, at.clone()));
                }
                if let Some(Value::Object(es)) = m.get("examples") {
                    for (k, e) in es {
                        if let Some(value) = e.get("value") {
                            out.push((name.to_string(), value, format!("{at}/examples/{k}")));
                        }
                    }
                }
            }
            for (k, child) in m {
                media_examples(child, format!("{at}/{k}"), out);
            }
        }
        Value::Array(a) => {
            for (i, child) in a.iter().enumerate() {
                media_examples(child, format!("{at}/{i}"), out);
            }
        }
        _ => {}
    }
}

#[test]
fn every_example_decodes() {
    let doc: Value = serde_saphyr::from_str(SPEC).expect("the contract parses");
    let mut examples = Vec::new();
    for (name, schema) in doc["components"]["schemas"].as_object().expect("schemas") {
        if let Some(e) = schema.get("example") {
            examples.push((name.clone(), e, format!("schemas/{name}")));
        }
        for (i, e) in schema["examples"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            examples.push((name.clone(), e, format!("schemas/{name}/examples/{i}")));
        }
    }
    media_examples(&doc["paths"], "paths".into(), &mut examples);
    media_examples(
        &doc["components"]["responses"],
        "responses".into(),
        &mut examples,
    );
    // A floor, so that a change in how examples are written cannot make this
    // test pass vacuously.
    assert!(
        examples.len() > 60,
        "only {} examples found",
        examples.len()
    );

    let mut failures = Vec::new();
    for (name, value, at) in &examples {
        match decode_as(name, value) {
            None => failures.push(format!("{at}: no generated type for schema {name}")),
            Some(Err(e)) => failures.push(format!("{at}: as {name}: {e}")),
            Some(Ok(())) => {}
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
