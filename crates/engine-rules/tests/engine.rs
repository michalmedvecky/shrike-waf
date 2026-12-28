//! The rules engine on real requests, through the normaliser, over both
//! request phases.

use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_rules::RulesEngine;
use shrike_core::{
    BodyState, Bytes, Client, Decision, Engine, EngineCx, Header, HttpVersion, LocationKind, Phase,
    Request, Transaction, TransactionId, Verdict,
};

fn tx(method: &str, target: &str, headers: &[(&str, &str)]) -> Transaction {
    let mut request = Request::new(
        Bytes::copy_from_slice(method.as_bytes()),
        Bytes::copy_from_slice(target.as_bytes()),
        HttpVersion::Http11,
    );
    request.headers.push(Header {
        name: Bytes::from_static(b"Host"),
        value: Bytes::from_static(b"shop.test"),
    });
    for (name, value) in headers {
        request.headers.push(Header {
            name: Bytes::copy_from_slice(name.as_bytes()),
            value: Bytes::copy_from_slice(value.as_bytes()),
        });
    }
    Transaction::new(
        TransactionId::from_bytes([1; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: None,
        },
        request,
    )
}

/// Runs `request_headers`, then, with `body`, `request_body` on the same
/// context, as the pipeline does.
async fn run(mut tx: Transaction, body: Option<&str>) -> (Decision, Option<Decision>) {
    let engine = RulesEngine;
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut cx = EngineCx::new(deadline, &[]);
    let headers = engine
        .inspect(Phase::RequestHeaders, &tx, &mut cx)
        .await
        .unwrap();
    let Some(body) = body else {
        return (headers, None);
    };
    // A new view after the body; the scratch carries over in `cx`.
    tx.set_body(Bytes::copy_from_slice(body.as_bytes()), BodyState::Complete);
    let body = engine
        .inspect(Phase::RequestBody, &tx, &mut cx)
        .await
        .unwrap();
    (headers, Some(body))
}

fn found(d: &Decision) -> Vec<(&str, LocationKind, String)> {
    d.findings
        .iter()
        .map(|f| {
            (
                f.class(),
                f.field().kind(),
                String::from_utf8_lossy(f.field().name()).into_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn query_loader_variable_and_script_name() {
    let (d, _) = run(
        tx(
            "GET",
            "/cgi-bin/x?LD_DEBUG=all&filename=%2e%2e/shell%2ephp",
            &[],
        ),
        None,
    )
    .await;
    assert_eq!(d.verdict, Verdict::Block);
    assert_eq!(d.reason.as_str(), "rules.loader_variable");
    assert_eq!(
        found(&d),
        [
            (
                "loader_variable",
                LocationKind::QueryName,
                "LD_DEBUG".into()
            ),
            ("script_upload", LocationKind::Query, "filename".into()),
        ]
    );
}

#[tokio::test]
async fn ordinary_request_passes() {
    let (d, b) = run(
        tx(
            "POST",
            "/products?page=home.php&dest=http://interact.sh",
            &[("Content-Type", "application/x-www-form-urlencoded")],
        ),
        Some("name=Alice&PATH=/usr/bin"),
    )
    .await;
    assert_eq!(d.verdict, Verdict::Pass);
    assert_eq!(d.reason.as_str(), "rules.pass");
    let b = b.unwrap();
    assert_eq!(b.verdict, Verdict::Pass);
    assert!(b.findings.is_empty());
}

/// A multipart upload of a script: found in phase `request_body`, and the
/// query's hit of phase `request_headers` is not reported again.
#[tokio::test]
async fn multipart_script_upload_in_the_body_phase() {
    let body = "--b\r\n\
        Content-Disposition: form-data; name=\"note\"\r\n\r\n\
        hello\r\n\
        --b\r\n\
        Content-Disposition: form-data; name=\"upload\"; filename=\"cmd.jsp\"\r\n\
        Content-Type: application/octet-stream\r\n\r\n\
        <% whatever %>\r\n\
        --b--\r\n";
    let (d, b) = run(
        tx(
            "POST",
            "/upload?LD_PRELOAD=x",
            &[("Content-Type", "multipart/form-data; boundary=b")],
        ),
        Some(body),
    )
    .await;
    assert_eq!(
        found(&d),
        [(
            "loader_variable",
            LocationKind::QueryName,
            "LD_PRELOAD".into()
        )]
    );
    let b = b.unwrap();
    assert_eq!(b.verdict, Verdict::Block);
    assert_eq!(b.reason.as_str(), "rules.script_upload");
    assert_eq!(
        found(&b),
        [(
            "script_upload",
            LocationKind::MultipartFilename,
            "upload".into()
        )]
    );
}

#[tokio::test]
async fn json_key_and_file_name() {
    let (_, b) = run(
        tx("POST", "/api", &[("Content-Type", "application/json")]),
        Some(r#"{"env":{"PERL5OPT":"-d"},"file":{"name":"x.phar"}}"#),
    )
    .await;
    let b = b.unwrap();
    assert_eq!(b.reason.as_str(), "rules.loader_variable");
    assert_eq!(
        found(&b),
        [
            (
                "loader_variable",
                LocationKind::JsonName,
                "env.PERL5OPT".into()
            ),
            ("script_upload", LocationKind::Json, "file.name".into()),
        ]
    );
}
