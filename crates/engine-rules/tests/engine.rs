//! The rules engine on real requests, through the normaliser, over both
//! request phases. R2 and R3 run on an engine without a public suffix list
//! (R1 off); R1 runs with the vendored list.

use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_rules::{RulesEngine, psl};
use serde_json::json;
use shrike_core::{
    BodyState, Bytes, Client, Decision, Engine, EngineCx, Header, HttpVersion, LocationKind, Phase,
    Request, Transaction, TransactionId, Verdict,
};

fn tx(method: &str, target: &str, headers: &[(&str, &str)]) -> Transaction {
    tx_on("shop.test", method, target, headers)
}

fn tx_on(host: &str, method: &str, target: &str, headers: &[(&str, &str)]) -> Transaction {
    let mut request = Request::new(
        Bytes::copy_from_slice(method.as_bytes()),
        Bytes::copy_from_slice(target.as_bytes()),
        HttpVersion::Http11,
    );
    request.headers.push(Header {
        name: Bytes::from_static(b"Host"),
        value: Bytes::copy_from_slice(host.as_bytes()),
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
async fn run(tx: Transaction, body: Option<&str>) -> (Decision, Option<Decision>) {
    run_with(&RulesEngine::default(), tx, body).await
}

/// An engine with the vendored public suffix list, as the package installs it.
fn with_list() -> RulesEngine {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../third_party/publicsuffix/public_suffix_list.dat");
    let list = psl::read(&path).unwrap();
    RulesEngine::with_list(&json!({}), Some(Arc::new(list))).unwrap()
}

async fn run_with(
    engine: &RulesEngine,
    mut tx: Transaction,
    body: Option<&str>,
) -> (Decision, Option<Decision>) {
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

/// R1 from a public `Host`: a metadata URL in a query parameter, then an
/// open redirect in a form body. The verdict's reason is the rule; each
/// finding names the parameter, its location kind and the kind of match.
#[tokio::test]
async fn r1_redirect_and_fetch_parameters() {
    let engine = with_list();
    let (d, b) = run_with(
        &engine,
        tx_on(
            "www.shop.example.com",
            "POST",
            "/fetch?url=http%3A%2F%2F169.254.169.254%2Flatest%2F&page=2",
            &[("Content-Type", "application/x-www-form-urlencoded")],
        ),
        Some(
            "user%5Breturn_to%5D=https%3A%2F%2Fevil.com%2F&next=https%3A%2F%2Flogin.example.com%2F",
        ),
    )
    .await;
    assert_eq!(d.verdict, Verdict::Block);
    assert_eq!(d.reason.as_str(), "rules.redirect_fetch");
    assert_eq!(
        found(&d),
        [("redirect_fetch_internal", LocationKind::Query, "url".into())]
    );
    let b = b.unwrap();
    assert_eq!(b.reason.as_str(), "rules.redirect_fetch");
    assert_eq!(
        found(&b),
        [(
            "redirect_fetch_external",
            LocationKind::Form,
            "user[return_to]".into()
        )]
    );
}

/// The lab's `.test` host and a reverse proxy's upstream `Host` are not
/// public: an internal target passes, another site is still flagged.
/// `X-Forwarded-Host` is not read.
#[tokio::test]
async fn r1_test_host_and_reverse_proxy() {
    let engine = with_list();
    for (host, extra) in [
        ("shop.test", vec![]),
        (
            "10.0.0.5:8080",
            vec![("X-Forwarded-Host", "www.example.com")],
        ),
    ] {
        let (d, _) = run_with(
            &engine,
            tx_on(host, "GET", "/go?next=http://127.0.0.1/admin", &extra),
            None,
        )
        .await;
        assert_eq!(d.verdict, Verdict::Pass, "{host}");
        let (d, _) = run_with(
            &engine,
            tx_on(host, "GET", "/go?next=https://evil.com/", &extra),
            None,
        )
        .await;
        assert_eq!(
            found(&d),
            [(
                "redirect_fetch_external",
                LocationKind::Query,
                "next".into()
            )],
            "{host}"
        );
    }
}

/// Without a public suffix list R1 flags nothing (fail open); R2 and R3 run
/// as before.
#[tokio::test]
async fn without_a_list_r1_flags_nothing() {
    let target = "/go?next=http://169.254.169.254/&dest=https://evil.com/&LD_DEBUG=all";
    let (d, _) = run(tx_on("www.shop.example.com", "GET", target, &[]), None).await;
    assert_eq!(
        found(&d),
        [(
            "loader_variable",
            LocationKind::QueryName,
            "LD_DEBUG".into()
        )]
    );
}

/// #265: a host encoded twice in the query is decoded once by the
/// normaliser and once more by R1, as the fetching client would.
#[tokio::test]
async fn r1_encoded_internal_host_under_url() {
    let engine = with_list();
    let (d, _) = run_with(
        &engine,
        tx_on(
            "www.shop.example.com",
            "GET",
            "/preview?url=http%3A%2F%2F127%252e0%252e0%252e1%2Fadmin",
            &[],
        ),
        None,
    )
    .await;
    assert_eq!(
        found(&d),
        [("redirect_fetch_internal", LocationKind::Query, "url".into())]
    );
}
