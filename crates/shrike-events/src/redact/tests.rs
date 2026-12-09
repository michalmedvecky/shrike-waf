//! Redaction tests: one per rule of C7, the leak cases of the contract
//! review, and a randomised test that no secret survives.

use std::sync::Arc;
use std::time::Duration;

use shrike_core::pipeline::{EngineRecord, Report};
use shrike_core::{
    Action, BodyState, Bytes, Client, Decision, FieldRef, Finding, Header, HttpVersion,
    LocationKind, Mode, Outcome, Phase, Reason, Request, Score, Transaction, TransactionId,
    Verdict,
};

use super::*;

pub(crate) fn tx(
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    state: BodyState,
) -> Transaction {
    tx_bytes(target.as_bytes(), headers, body, state)
}

pub(crate) fn tx_bytes(
    target: &[u8],
    headers: &[(&str, &str)],
    body: &[u8],
    state: BodyState,
) -> Transaction {
    let mut r = Request::new(
        Bytes::from_static(b"POST"),
        Bytes::copy_from_slice(target),
        HttpVersion::Http11,
    );
    r.headers = headers
        .iter()
        .map(|(n, v)| Header {
            name: Bytes::copy_from_slice(n.as_bytes()),
            value: Bytes::copy_from_slice(v.as_bytes()),
        })
        .collect();
    r.has_body = !body.is_empty();
    let mut t = Transaction::new(
        TransactionId::from_bytes([1; 16]),
        Arc::from("default"),
        Client {
            peer: None,
            address: Some("203.0.113.7:5000".parse().unwrap()),
        },
        r,
    );
    if state != BodyState::None {
        t.set_body(Bytes::copy_from_slice(body), state);
    }
    t
}

pub(crate) fn report(findings: Vec<Finding>) -> Report {
    let mut d = Decision::new(
        if findings.is_empty() {
            Verdict::Pass
        } else {
            Verdict::Block
        },
        Score::new(0.9).unwrap(),
        Reason::from_static("ml.sqli"),
        "SQL injection",
    );
    d.findings = findings;
    Report {
        site: Arc::from("default"),
        revision: 3,
        outcome: Outcome::new(Action::Allow, None, None, None),
        records: vec![EngineRecord {
            config: Arc::from("ml-default"),
            engine: "ml",
            mode: Mode::Detect,
            phase: Phase::RequestBody,
            duration: Duration::from_micros(1500),
            decision: Some(d),
            failure: None,
        }],
        would_block: true,
        duration: Duration::from_micros(2500),
        foreign_reasons: 0,
    }
}

pub(crate) fn finding(kind: LocationKind, name: &str, range: Range<usize>) -> Finding {
    finding_class(kind, name, range, "sqli")
}

fn finding_class(
    kind: LocationKind,
    name: &str,
    range: Range<usize>,
    class: &'static str,
) -> Finding {
    Finding::new(
        FieldRef::new(kind, name.as_bytes().to_vec()).unwrap(),
        class,
        Score::new(0.9).unwrap(),
        range,
    )
    .unwrap()
}

fn red() -> Redactor {
    Redactor::new(&[], 8192)
}

fn event(t: &Transaction, findings: Vec<Finding>) -> Event {
    red().event(t, &report(findings), false).event
}

fn evidence(e: &Event) -> Option<Evidence> {
    e.decisions[0].decision.as_ref().unwrap().findings[0]
        .evidence
        .clone()
}

const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");
const JSON: (&str, &str) = ("Content-Type", "application/json");

fn s(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap()
}

#[test]
fn sensitive_names() {
    let r = Redactor::new(&["pin".into(), "IBAN".into()], 10);
    for name in [
        "Authorization",
        "Proxy-Authorization",
        "Set-Cookie",
        "X-Auth-Token",
        "X-Amz-Signature",
        "sessionid",
        "password",
        "PASS_WORD",
        "api_key",
        "api-key",
        "X-Api-Key",
        "user_pwd",
        "credit_card",
        "client-credentials",
        "my_jwt",
        "pin",
        "i-b-a-n",
    ] {
        assert!(r.is_sensitive(name.as_bytes()), "{name}");
    }
    for name in ["monkey", "shopping", "q", "user", "email", "key"] {
        assert!(!red().is_sensitive(name.as_bytes()), "{name}");
    }
    assert!(!red().is_sensitive(b"pin"));
    // Why the defaults leave out short strings: an operator's `pin` also
    // matches `shopping`.
    assert!(r.is_sensitive(b"shopping"));
    assert_eq!(placeholder(12), "__redacted_12__");
}

#[test]
fn query_values_by_decoded_name() {
    let e = event(
        &tx(
            "/login?user=bob&pass%77ord=hunter2&token=&q=a+b",
            &[],
            b"",
            BodyState::None,
        ),
        vec![],
    );
    assert_eq!(
        s(&e.target),
        "/login?user=bob&pass%77ord=__redacted_7__&token=__redacted_0__&q=a+b"
    );
}

#[test]
fn userinfo_in_absolute_form() {
    let e = event(
        &tx(
            "http://user:pw@example.com/a?b=1",
            &[],
            b"",
            BodyState::None,
        ),
        vec![],
    );
    assert_eq!(s(&e.target), "http://__redacted_7__@example.com/a?b=1");
    // An `@` in the query is not userinfo.
    let e = event(
        &tx("http://example.com?mail=a@b", &[], b"", BodyState::None),
        vec![],
    );
    assert_eq!(s(&e.target), "http://example.com?mail=a@b");
    let e = event(&tx("/a@b", &[], b"", BodyState::None), vec![]);
    assert_eq!(s(&e.target), "/a@b");
}

#[test]
fn headers_by_name_and_cookie_whole() {
    let t = tx(
        "/",
        &[
            ("Host", "example.com"),
            ("Cookie", "sid=abc; theme=dark"),
            ("Authorization", "Bearer xyz"),
            ("X-A%70i-Key", "k"),
            ("User-Agent", "curl/8"),
        ],
        b"",
        BodyState::None,
    );
    let e = event(&t, vec![]);
    let h = &e.headers;
    assert_eq!(h.len(), 5);
    assert_eq!(h[0].value.as_deref(), Some(&b"example.com"[..]));
    assert_eq!((h[1].value.clone(), h[1].redacted_bytes), (None, Some(19)));
    assert_eq!((h[2].value.clone(), h[2].redacted_bytes), (None, Some(10)));
    assert_eq!(h[3].value, None, "header names are decoded before matching");
    assert_eq!(h[4].value.as_deref(), Some(&b"curl/8"[..]));
    assert_eq!(h[1].name, b"Cookie");
    let json = String::from_utf8(e.to_json()).unwrap();
    assert!(
        json.contains(r#"{"name":"Cookie","value":null,"redacted_bytes":19}"#),
        "{json}"
    );
    assert!(!json.contains("abc") && !json.contains("xyz"));
}

#[test]
fn referer_query() {
    let t = tx(
        "/",
        &[(
            "Referer",
            "https://shop.example.com/reset?token=s3cr3t&page=2",
        )],
        b"",
        BodyState::None,
    );
    let e = event(&t, vec![]);
    assert_eq!(
        e.headers[0].value.as_deref().map(s),
        Some("https://shop.example.com/reset?token=__redacted_6__&page=2")
    );
    // Userinfo in a Referer goes too.
    let t = tx(
        "/",
        &[("Referer", "https://u:p@x.example/")],
        b"",
        BodyState::None,
    );
    assert_eq!(
        event(&t, vec![]).headers[0].value.as_deref().map(s),
        Some("https://__redacted_3__@x.example/")
    );
}

#[test]
fn form_body() {
    let t = tx(
        "/login",
        &[FORM],
        b"user=bob&password=hunter2&next=%2F",
        BodyState::Complete,
    );
    let e = event(&t, vec![]);
    assert_eq!(
        s(&e.body.prefix),
        "user=bob&password=__redacted_7__&next=%2F"
    );
    assert_eq!(e.body.size_bytes, Some(34));
    assert!(!e.flags.iter().any(|f| f == "body_withheld"));
}

#[test]
fn json_values_replaced_as_json_strings() {
    let body = br#"{"user":"bob","password":"hunter2","pin_code":1234,"session":{"id":"x","token":"y"},"apiKey":null,"n":[1]}"#;
    let r = Redactor::new(&["pin".into()], 8192);
    let e = r
        .event(
            &tx("/api", &[JSON], body, BodyState::Complete),
            &report(vec![]),
            false,
        )
        .event;
    assert_eq!(
        s(&e.body.prefix),
        r#"{"user":"bob","password":"__redacted_7__","pin_code":"__redacted_4__","session":"__redacted_22__","apiKey":"__redacted_4__","n":[1]}"#
    );
    // Still valid JSON.
    serde_json::from_slice::<serde_json::Value>(&e.body.prefix).unwrap();
}

#[test]
fn multipart_text_and_file_parts() {
    let body = "--B\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n\
                --B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nhunter2\r\n\
                --B\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"cv.pdf\"\r\n\
                Content-Type: application/pdf\r\n\r\n%PDF-private\r\n--B--\r\n";
    let t = tx(
        "/upload",
        &[("Content-Type", "multipart/form-data; boundary=B")],
        body.as_bytes(),
        BodyState::Complete,
    );
    let e = event(&t, vec![]);
    let got = s(&e.body.prefix);
    assert!(got.contains("\r\n\r\nhello\r\n"), "{got}");
    assert!(
        got.contains("name=\"password\"\r\n\r\n__redacted_7__\r\n"),
        "{got}"
    );
    assert!(got.contains("filename=\"cv.pdf\""), "filename stays: {got}");
    assert!(
        got.contains("\r\n\r\n__redacted_12__\r\n--B--"),
        "file content replaced: {got}"
    );
    assert!(!got.contains("private"));

    // A part that some parser reads as a text field (`filename*`) is
    // inspected, so its content is a field and stays unless its name is
    // sensitive.
    let body = "--B\r\nContent-Disposition: form-data; name=\"q\"; filename*=UTF-8''x\r\n\r\nvisible\r\n--B--";
    let t = tx(
        "/upload",
        &[("Content-Type", "multipart/form-data; boundary=B")],
        body.as_bytes(),
        BodyState::Complete,
    );
    assert!(s(&event(&t, vec![]).body.prefix).contains("visible"));
}

fn withheld(e: &Event) -> bool {
    e.body.prefix.is_empty() && e.flags.iter().any(|f| f == "body_withheld")
}

#[test]
fn content_coded_bodies_are_withheld() {
    // A gzip login form shows no names to the normaliser.
    let t = tx(
        "/login",
        &[FORM, ("Content-Encoding", "gzip")],
        b"\x1f\x8b\x08password=hunter2",
        BodyState::Complete,
    );
    let e = event(&t, vec![]);
    assert!(withheld(&e));
    assert_eq!(e.body.size_bytes, Some(19));
    assert_eq!(e.body.state, BodyState::Complete);
    // `identity` is no coding.
    let t = tx(
        "/login",
        &[FORM, ("Content-Encoding", " identity ")],
        b"a=1",
        BodyState::Complete,
    );
    assert!(!withheld(&event(&t, vec![])));
}

#[test]
fn flagged_charsets_are_withheld() {
    let t = tx(
        "/",
        &[("Content-Type", "application/json; charset=utf-16")],
        br#"{"password":"x"}"#,
        BodyState::Complete,
    );
    assert!(withheld(&event(&t, vec![])));
}

#[test]
fn unsplit_bodies_are_withheld() {
    for (ct, body) in [
        (JSON.1, &br#"{"password":"hunt"#[..]),
        (JSON.1, &br#"{"a":1} password=x"#[..]),
        ("application/x-www-form-urlencoded,x", &b"password=x"[..]),
        ("multipart/form-data", &b"--B\r\npassword"[..]),
        (
            "multipart/form-data; boundary=B",
            &b"junk\n--B\r\npassword"[..],
        ),
    ] {
        let t = tx("/", &[("Content-Type", ct)], body, BodyState::Complete);
        assert!(withheld(&event(&t, vec![])), "{ct} {:?}", s(body));
    }
    // Two Content-Type headers, one of them a form.
    let t = tx(
        "/",
        &[("Content-Type", "text/plain"), FORM],
        b"password=x",
        BodyState::Complete,
    );
    assert!(withheld(&event(&t, vec![])));
    // A truncated JSON body cut mid-token is unsplit; a truncated form is not.
    let t = tx(
        "/",
        &[JSON],
        br#"{"a":"b","password":"hun"#,
        BodyState::Truncated,
    );
    assert!(withheld(&event(&t, vec![])));
    let t = tx("/", &[FORM], b"a=1&password=hun", BodyState::Truncated);
    assert_eq!(
        s(&event(&t, vec![]).body.prefix),
        "a=1&password=__redacted_3__"
    );
}

#[test]
fn other_media_types_are_stored() {
    let t = tx(
        "/",
        &[("Content-Type", "text/xml")],
        b"<password>x</password>",
        BodyState::Complete,
    );
    let e = event(&t, vec![]);
    assert_eq!(s(&e.body.prefix), "<password>x</password>");
    assert!(!withheld(&e));
}

#[test]
fn query_overflow_is_one_placeholder() {
    let mut target = String::from("/?");
    for i in 0..300 {
        target.push_str(&format!("p{i}=v&"));
    }
    target.push_str("password=hunter2");
    let e = event(&tx(&target, &[], b"", BodyState::None), vec![]);
    let got = s(&e.target);
    assert!(got.starts_with("/?p0=v&p1=v&"));
    assert!(got.ends_with("__") && got.contains("&__redacted_"), "{got}");
    assert!(!got.contains("hunter2") && !got.contains("p299"));
}

#[test]
fn body_is_cut_after_redaction() {
    let r = Redactor::new(&[], 20);
    let t = tx(
        "/",
        &[FORM],
        b"password=hunter2&a=0123456789",
        BodyState::Complete,
    );
    let e = r.event(&t, &report(vec![]), false).event;
    assert_eq!(s(&e.body.prefix), "password=__redacted_");
    assert_eq!(e.body.prefix.len(), 20);
}

#[test]
fn evidence_only_when_not_readable() {
    let t = tx(
        "/login?q=1%27+OR+1%3D1",
        &[FORM],
        b"user=x&password=%27+OR+1%3D1--",
        BodyState::Complete,
    );
    // A readable query value: no evidence.
    let e = event(&t, vec![finding(LocationKind::Query, "q", 0..4)]);
    assert!(evidence(&e).is_none());
    // A redacted form value: the decoded window.
    let e = event(&t, vec![finding(LocationKind::Form, "password", 0..1)]);
    let ev = evidence(&e).unwrap();
    assert_eq!((ev.offset, s(&ev.bytes)), (0, "' OR 1=1--"));
    // Budget findings never carry evidence.
    let e = event(
        &t,
        vec![finding_class(
            LocationKind::Form,
            "password",
            0..0,
            "budget",
        )],
    );
    assert!(evidence(&e).is_none());
}

#[test]
fn no_evidence_for_cookies_or_authorization() {
    let t = tx(
        "/",
        &[
            ("Cookie", "sid=%27+OR+1=1"),
            ("Authorization", "Basic ' OR 1=1"),
            ("X-Token", "' OR 1=1"),
        ],
        b"",
        BodyState::None,
    );
    for f in [
        finding(LocationKind::Cookie, "sid", 0..3),
        finding(LocationKind::CookieName, "sid", 0..3),
        finding(LocationKind::Header, "authorization", 0..3),
    ] {
        assert!(evidence(&event(&t, vec![f])).is_none());
    }
    // Another redacted header keeps evidence (C7 lists only these two).
    let ev = evidence(&event(
        &t,
        vec![finding(LocationKind::Header, "X-Token", 0..2)],
    ))
    .unwrap();
    assert_eq!(s(&ev.bytes), "' OR 1=1");
}

#[test]
fn evidence_in_withheld_body_is_the_range_alone() {
    let mut body = br#"{"a":"b", "#.to_vec();
    body.extend(std::iter::repeat_n(b'x', 1000));
    let t = tx("/", &[JSON], &body, BodyState::Complete);
    // The body_raw field starts at the bad token.
    let e = event(&t, vec![finding(LocationKind::BodyRaw, "", 10..20)]);
    let ev = evidence(&e).unwrap();
    assert_eq!((ev.offset, ev.bytes.len()), (10, 10));
    let e = event(&t, vec![finding(LocationKind::BodyRaw, "", 0..900)]);
    assert_eq!(evidence(&e).unwrap().bytes.len(), 256);
}

#[test]
fn evidence_beyond_the_prefix() {
    let r = Redactor::new(&[], 16);
    let t = tx(
        "/",
        &[FORM],
        b"a=1&comment=%27+OR+1%3D1--",
        BodyState::Complete,
    );
    let e = r
        .event(
            &t,
            &report(vec![finding(LocationKind::Form, "comment", 0..1)]),
            false,
        )
        .event;
    assert_eq!(s(&evidence(&e).unwrap().bytes), "' OR 1=1--");
    let e = r
        .event(
            &t,
            &report(vec![finding(LocationKind::Form, "a", 0..1)]),
            false,
        )
        .event;
    assert!(evidence(&e).is_none(), "a=1 is inside the prefix");
}

#[test]
fn overflow_evidence_never_covers_a_cookie_line() {
    let mut target = String::from("/?");
    for i in 0..300 {
        target.push_str(&format!("p{i}=v&"));
    }
    let t = tx(
        &target,
        &[("Cookie", "sid=secretvalue"), ("X-B", "' OR 1=1")],
        b"",
        BodyState::None,
    );
    let view = t.parsed();
    let over = view.fields().last().unwrap();
    assert_eq!(over.kind, LocationKind::BodyRaw);
    let text = s(&over.decoded).to_string();
    let cookie_at = text.find("Cookie: ").unwrap();
    let x_at = text.find("X-B: ").unwrap();
    // A range on the cookie line: nothing stored.
    let e = event(
        &t,
        vec![finding(LocationKind::BodyRaw, "", cookie_at..cookie_at + 5)],
    );
    assert!(evidence(&e).is_none());
    // A range on another line: the range alone.
    let e = event(
        &t,
        vec![finding(LocationKind::BodyRaw, "", x_at + 5..x_at + 13)],
    );
    assert_eq!(s(&evidence(&e).unwrap().bytes), "' OR 1=1");
    // A range in the query part, far from the cookie line.
    let e = event(&t, vec![finding(LocationKind::BodyRaw, "", 0..4)]);
    assert!(evidence(&e).is_some());
}

#[test]
fn window_widening() {
    assert_eq!(widen(10..20, 1000), 0..256);
    assert_eq!(widen(500..510, 1000), 377..633);
    assert_eq!(widen(990..1000, 1000), 744..1000);
    assert_eq!(widen(0..300, 1000), 0..256);
    assert_eq!(widen(2..4, 10), 0..10);
}

#[test]
fn event_fields() {
    let t = tx("/a?b=1", &[("Host", "x")], b"", BodyState::None);
    let rep = report(vec![finding(LocationKind::Query, "b", 0..1)]);
    let r = red().event(&t, &rep, true);
    let e = &r.event;
    assert_eq!(r.decoded_path, b"/a");
    assert_eq!(e.site, "default");
    assert_eq!(e.revision, 3);
    assert_eq!(e.flags, ["would_block", "sampled"]);
    assert_eq!(e.body.size_bytes, Some(0));
    assert!((e.duration_ms - 2.5).abs() < 1e-9);
    let back = Event::from_json(&e.to_json()).unwrap();
    assert_eq!(&back, e);
    let item: serde_json::Value = serde_json::from_slice(&e.to_list_item_json()).unwrap();
    assert!(item.get("headers").is_none() && item.get("body").is_none());
    assert_eq!(
        item["decisions"][0]["decision"]["findings"][0]["field"]["name"],
        "b"
    );
}

#[test]
fn non_utf8_bytes_use_base64_twins() {
    let t = tx_bytes(b"/\xff?password=\xfe", &[], b"", BodyState::None);
    let e = event(&t, vec![]);
    assert_eq!(e.target, b"/\xff?password=__redacted_1__");
    let json: serde_json::Value = serde_json::from_slice(&e.to_json()).unwrap();
    assert!(json.get("target").is_none());
    assert!(json["target_base64"].is_string());
    assert_eq!(Event::from_json(&e.to_json()).unwrap().target, e.target);
}

// --- randomised: no secret survives -----------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        xs[self.below(xs.len())]
    }
}

const SENSITIVE: [&str; 8] = [
    "password",
    "api_key",
    "X-Auth-Token",
    "sessionid",
    "card_number",
    "jwt",
    "user_secret",
    "Pwd",
];
const PLAIN: [&str; 6] = ["q", "user", "page", "lang", "id", "comment"];

fn pct(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

/// Every stored byte string of an event.
fn stored(e: &Event) -> Vec<u8> {
    let mut all = e.target.clone();
    for h in &e.headers {
        all.extend_from_slice(&h.name);
        all.extend_from_slice(h.value.as_deref().unwrap_or_default());
    }
    all.extend_from_slice(&e.body.prefix);
    all
}

#[test]
fn randomised_secrets_never_stored() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for round in 0..3000 {
        let secret = format!("S3cr{}T{}", rng.next() % 100_000, round);
        // The secret's raw form: plain or percent-encoded.
        let raw = if rng.below(3) == 0 {
            pct(&secret)
        } else {
            secret.clone()
        };
        let sname = rng.pick(&SENSITIVE);
        let plain = rng.pick(&PLAIN);
        let mut target = format!("/p?{plain}=1");
        let mut headers: Vec<(String, String)> = vec![("Host".into(), "x".into())];
        let mut body = Vec::new();
        let mut ct = None;
        match rng.below(10) {
            0 => target.push_str(&format!("&{sname}={raw}")),
            1 => target = format!("http://u:{raw}@h.example/p?a=1"),
            2 => headers.push(("Cookie".into(), format!("a=1; {plain}={raw}"))),
            3 => headers.push(("Authorization".into(), format!("Bearer {raw}"))),
            4 => headers.push((
                "Referer".into(),
                format!("https://h.example/r?{plain}=2&{sname}={raw}"),
            )),
            5 => {
                ct = Some("application/x-www-form-urlencoded");
                body = format!("{plain}=a&{sname}={raw}&z=1").into_bytes();
            }
            6 => {
                ct = Some("application/json");
                body = match rng.below(3) {
                    0 => format!(r#"{{"{plain}":"a","{sname}":"{raw}"}}"#),
                    1 => format!(r#"{{"{sname}":{{"inner":"{raw}","n":[1,2]}}}}"#),
                    _ => format!(r#"[{{"{plain}":{{"{sname}":"{raw}"}}}}]"#),
                }
                .into_bytes();
            }
            7 => {
                ct = Some("multipart/form-data; boundary=XyZ");
                body = format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"{plain}\"\r\n\r\nv\r\n\
                     --XyZ\r\nContent-Disposition: form-data; name=\"{sname}\"\r\n\r\n{raw}\r\n--XyZ--\r\n"
                )
                .into_bytes();
            }
            8 => {
                // A file part with any name.
                ct = Some("multipart/form-data; boundary=XyZ");
                body = format!(
                    "--XyZ\r\nContent-Disposition: form-data; name=\"{plain}\"; filename=\"a.txt\"\r\n\r\n{raw}\r\n--XyZ--"
                )
                .into_bytes();
            }
            _ => {
                // A coded or broken structured body.
                ct = Some(if rng.below(2) == 0 {
                    "application/json"
                } else {
                    "application/x-www-form-urlencoded"
                });
                headers.push(("Content-Encoding".into(), "gzip".into()));
                body = format!("{plain}={raw}").into_bytes();
            }
        }
        if let Some(ct) = ct {
            headers.push(("Content-Type".into(), ct.into()));
        }
        let state = if body.is_empty() {
            BodyState::None
        } else if rng.below(4) == 0 {
            // Cut somewhere: a truncated body must not leak either.
            body.truncate(rng.below(body.len()) + 1);
            BodyState::Truncated
        } else {
            BodyState::Complete
        };
        let hs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let t = tx(&target, &hs, &body, state);
        let e = event(&t, vec![]);
        let all = stored(&e);
        for form in [&secret, &raw] {
            // A truncated body can cut the secret: check its first 6 bytes
            // only when the cut kept them.
            let probe = &form.as_bytes()[..form.len().min(6)];
            let present = all.windows(probe.len()).any(|w| w == probe);
            assert!(
                !present,
                "round {round}: secret stored\n{}",
                String::from_utf8_lossy(&all)
            );
        }
    }
}
