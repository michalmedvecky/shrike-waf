//! Helpers shared by the integration tests.

#![allow(dead_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use shrike_core::pipeline::{EngineRecord, Report};
use shrike_core::{
    Action, BodyState, Bytes, Client, Decision, FieldRef, Finding, Header, HttpVersion,
    LocationKind, Mode, Outcome, Phase, Reason, Request, Score, Transaction, TransactionId,
    Verdict,
};
use shrike_events::Settings;

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!(
            "shrike-events-it-{name}-{}-{}",
            std::process::id(),
            shrike_events::time::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn settings() -> Settings {
    Settings {
        max_bytes: 1 << 30,
        max_age_days: 7,
        capture_body_bytes: 8192,
        clean_sample_ratio: 0.0,
        redact_names: Vec::new(),
        redaction_off: false,
    }
}

/// A form login transaction with a unique id.
pub fn tx(n: u64, body: &[u8]) -> Transaction {
    tx_with(n, body, &[], None)
}

/// [`tx`] with extra headers and a socket peer.
pub fn tx_with(
    n: u64,
    body: &[u8],
    extra: &[(&'static str, &'static str)],
    peer: Option<std::net::SocketAddr>,
) -> Transaction {
    let mut r = Request::new(
        Bytes::from_static(b"POST"),
        Bytes::from_static(b"/login?q=1"),
        HttpVersion::Http11,
    );
    r.headers = vec![
        Header {
            name: Bytes::from_static(b"Content-Type"),
            value: Bytes::from_static(b"application/x-www-form-urlencoded"),
        },
        Header {
            name: Bytes::from_static(b"Cookie"),
            value: Bytes::from_static(b"sid=abc"),
        },
    ];
    r.headers.extend(extra.iter().map(|(n, v)| Header {
        name: Bytes::from_static(n.as_bytes()),
        value: Bytes::from_static(v.as_bytes()),
    }));
    r.has_body = true;
    let mut id = [0u8; 16];
    let now = shrike_events::time::now_ms();
    id[..6].copy_from_slice(&now.to_be_bytes()[2..]);
    id[8..].copy_from_slice(&n.to_be_bytes());
    let mut t = Transaction::new(
        TransactionId::from_bytes(id),
        Arc::from("default"),
        Client {
            peer,
            address: Some("203.0.113.7:5000".parse().unwrap()),
        },
        r,
    );
    t.set_body(Bytes::copy_from_slice(body), BodyState::Complete);
    t
}

/// A report with one finding on the query (a detection) or none (clean).
pub fn report(detection: bool) -> Report {
    let findings = if detection {
        vec![
            Finding::new(
                FieldRef::new(LocationKind::Query, "q").unwrap(),
                "sqli",
                Score::new(0.9).unwrap(),
                0..1,
            )
            .unwrap(),
        ]
    } else {
        Vec::new()
    };
    report_with(detection, findings)
}

/// A report whose decision carries `findings`.
pub fn report_with(detection: bool, findings: Vec<Finding>) -> Report {
    let mut d = Decision::new(
        Verdict::Pass,
        Score::new(if detection { 0.9 } else { 0.1 }).unwrap(),
        Reason::from_static("ml.sqli"),
        "SQL injection",
    );
    d.findings = findings;
    Report {
        site: Arc::from("default"),
        revision: 1,
        outcome: Outcome::new(Action::Allow, None, None, None),
        records: vec![EngineRecord {
            config: Arc::from("ml-default"),
            engine: "ml",
            mode: Mode::Detect,
            phase: Phase::RequestBody,
            duration: Duration::from_micros(100),
            decision: Some(d),
            failure: None,
        }],
        would_block: false,
        duration: Duration::from_micros(300),
        foreign_reasons: 0,
    }
}
