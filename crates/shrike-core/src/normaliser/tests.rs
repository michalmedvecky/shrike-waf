//! Unit tests of the normaliser. The behaviour other teams rely on is pinned
//! by the golden vectors in `testdata/normaliser/` (`tests/normaliser.rs`);
//! these tests cover internals, invariants and hostile input.

use super::*;
use crate::transaction::HttpVersion;
use LocationKind::*;

fn request(target: &[u8], headers: &[(&[u8], &[u8])]) -> Request {
    let mut r = Request::new(
        Bytes::from_static(b"GET"),
        Bytes::copy_from_slice(target),
        HttpVersion::Http11,
    );
    r.headers = headers
        .iter()
        .map(|(n, v)| crate::transaction::Header {
            name: Bytes::copy_from_slice(n),
            value: Bytes::copy_from_slice(v),
        })
        .collect();
    r
}

fn view(target: &[u8], headers: &[(&[u8], &[u8])], body: &[u8]) -> NormalisedView {
    let state = if body.is_empty() {
        BodyState::None
    } else {
        BodyState::Complete
    };
    normalise(
        &request(target, headers),
        &Bytes::copy_from_slice(body),
        state,
    )
}

type Row = (LocationKind, Vec<u8>, Vec<u8>, Vec<u8>);

fn rows(v: &NormalisedView) -> Vec<Row> {
    v.fields()
        .iter()
        .map(|f| (f.kind, f.name.to_vec(), f.raw.to_vec(), f.decoded.to_vec()))
        .collect()
}

fn row(kind: LocationKind, name: &str, raw: &str, decoded: &str) -> Row {
    (kind, name.into(), raw.into(), decoded.into())
}

/// Every invariant of contract C5 that holds for any input.
fn check_invariants(req: &Request, body: &Bytes, state: BodyState) -> NormalisedView {
    let full = normalise(req, body, state);
    assert!(full.fields().len() <= MAX_FIELDS);
    assert_eq!(full.fields()[0].kind, Path, "path comes first");
    for f in full.fields() {
        assert_eq!(decode(f.kind, &f.raw), f.decoded.to_vec(), "decode(raw)");
        assert!(f.decoded.len() <= f.raw.len());
        assert!(f.name.len() <= FieldRef::MAX_NAME_BYTES);
    }
    let headers = normalise(req, body, BodyState::None);
    assert!(
        headers.fields().len() < MAX_FIELDS,
        "a slot is left for the body"
    );
    assert_eq!(&full.fields()[..headers.fields().len()], headers.fields());
    assert!(full.partial_parse() || !headers.partial_parse());
    let reused = build(req, body, state, Some(&headers));
    assert_eq!(reused, full, "reusing the headers view changes nothing");
    full
}

#[test]
fn simple_get() {
    let v = view(
        b"/search?q=a+b%27&lang=en",
        &[
            (b"Host", b"example.com"),
            (b"User-Agent", b"curl/8"),
            (b"Cookie", b"sid=x%20y; theme=dark"),
        ],
        b"",
    );
    assert_eq!(
        rows(&v),
        [
            row(Path, "", "/search", "/search"),
            row(QueryName, "q", "q", "q"),
            row(Query, "q", "a+b%27", "a b'"),
            row(QueryName, "lang", "lang", "lang"),
            row(Query, "lang", "en", "en"),
            row(Header, "User-Agent", "curl/8", "curl/8"),
            row(CookieName, "sid", "sid", "sid"),
            row(Cookie, "sid", "x%20y", "x y"),
            row(CookieName, "theme", "theme", "theme"),
            row(Cookie, "theme", "dark", "dark"),
        ]
    );
    assert!(!v.partial_parse());
}

#[test]
fn dot_segments_stay_visible() {
    for (target, decoded) in [
        (&b"/a/../b"[..], "/a/../b"),
        (b"/a/%2e%2e/b", "/a/../b"),
        (b"/a/%252e%252e/b", "/a/../b"),
        (b"/a/./b", "/a/./b"),
        (b"/a/%2E/b", "/a/./b"),
        (b"/a%2f..%2fb", "/a/../b"),
        (b"/a//b", "/a//b"),
    ] {
        let v = view(target, &[], b"");
        assert_eq!(&v.fields()[0].decoded[..], decoded.as_bytes());
    }
}

#[test]
fn skipped_headers_ignore_case() {
    let v = view(
        b"/",
        &[
            (b"HOST", b"a"),
            (b"content-length", b"1"),
            (b"Transfer-Encoding", b"chunked"),
            (b"X-A", b"1"),
        ],
        b"",
    );
    assert_eq!(v.fields().len(), 2);
    assert_eq!(&v.fields()[1].name[..], b"X-A");
}

#[test]
fn body_kinds() {
    let form = view(
        b"/",
        &[(
            b"Content-Type",
            b"Application/X-WWW-Form-Urlencoded; charset=utf-8",
        )],
        b"a=1&b",
    );
    assert_eq!(
        rows(&form)[2..],
        [
            row(FormName, "a", "a", "a"),
            row(Form, "a", "1", "1"),
            row(FormName, "b", "b", "b"),
            row(Form, "b", "", ""),
        ]
    );
    let json = view(
        b"/",
        &[(b"Content-Type", b"application/vnd.api+json")],
        br#"{"a":[1,"x",{"b":"y"}]}"#,
    );
    assert_eq!(
        rows(&json)[2..],
        [
            row(JsonName, "a", "a", "a"),
            row(Json, "a[1]", "x", "x"),
            row(JsonName, "a[2].b", "b", "b"),
            row(Json, "a[2].b", "y", "y"),
        ]
    );
    assert!(!json.partial_parse());
    let raw = view(b"/", &[(b"Content-Type", b"text/plain")], b"a=1");
    assert_eq!(rows(&raw)[2..], [row(BodyRaw, "", "a=1", "a=1")]);
    let two = view(
        b"/",
        &[
            (b"Content-Type", b"application/json"),
            (b"content-type", b"application/json"),
        ],
        b"{}",
    );
    assert_eq!(rows(&two)[3..], [row(BodyRaw, "", "{}", "{}")]);
    assert!(two.partial_parse());
}

#[test]
fn json_errors_keep_the_rest() {
    let ct: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/json")];
    for (body, rest) in [
        (&br#"{"a":"x", b}"#[..], "b}"),
        (br#"{"a":"xy"#, r#""xy"#),
        (br#"{"a":"1"} x"#, "x"),
        (br#"{"a":tru}"#, "tru}"),
        (br#"{"a":"\x"}"#, r#""\x"}"#),
        (b"{\"a\":\"\x01\"}", "\"\x01\"}"),
        (br#"{"a" "b"}"#, r#""b"}"#),
        (b"[1,]", "]"),
        (b"[-]", "-]"),
        (b"[1.]", "1.]"),
        (b"  ", ""),
    ] {
        let v = view(b"/", ct, body);
        assert!(v.partial_parse(), "{body:?}");
        let last = v.fields().last().unwrap();
        if rest.is_empty() {
            assert_ne!(last.kind, BodyRaw, "{body:?}");
        } else {
            assert_eq!(last.kind, BodyRaw, "{body:?}");
            assert_eq!(&last.raw[..], rest.as_bytes(), "{body:?}");
        }
    }
    for body in [
        &br#"{"a":-0.5e+3,"b":[true,false,null],"c":{}}"#[..],
        b" [ ] ",
        b"\"s\"",
        b"0",
    ] {
        assert!(!view(b"/", ct, body).partial_parse(), "{body:?}");
    }
}

#[test]
fn json_depth_limit() {
    let ct: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/json")];
    let nest = |n: usize| {
        let mut s = "[".repeat(n);
        s.push_str("\"x\"");
        s.push_str(&"]".repeat(n));
        s
    };
    let ok = view(b"/", ct, nest(MAX_JSON_DEPTH).as_bytes());
    assert!(!ok.partial_parse());
    assert_eq!(ok.fields()[2].kind, Json);
    let deep = nest(MAX_JSON_DEPTH + 1);
    let v = view(b"/", ct, deep.as_bytes());
    assert!(v.partial_parse());
    assert_eq!(v.fields().len(), 3);
    assert_eq!(&v.fields()[2].raw[..], &deep.as_bytes()[MAX_JSON_DEPTH..]);
}

#[test]
fn json_long_paths_are_cut_without_copying_them() {
    let ct: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/json")];
    let key = "é".repeat(600); // 1200 bytes
    let body = format!(r#"{{"{key}":["a","b"]}}"#);
    let v = view(b"/", ct, body.as_bytes());
    assert!(v.partial_parse());
    for f in &v.fields()[2..] {
        assert_eq!(f.name.len(), 1024);
        assert!(std::str::from_utf8(&f.name).is_ok());
    }
    // Not UTF-8: cut at exactly 1024 bytes, not at a character boundary.
    let mut bin = br#"{""#.to_vec();
    bin.extend_from_slice("x".repeat(1023).as_bytes());
    bin.extend_from_slice("é".as_bytes());
    bin.extend_from_slice(b"\xff\":\"a\"}");
    let v = view(b"/", ct, &bin);
    assert_eq!(v.fields()[2].name.len(), 1024);
    let mut text = br#"{""#.to_vec();
    text.extend_from_slice("x".repeat(1023).as_bytes());
    text.extend_from_slice("é\":\"a\"}".as_bytes());
    let v = view(b"/", ct, &text);
    assert_eq!(v.fields()[2].name.len(), 1023);
}

#[test]
fn multipart() {
    let ct: &[(&[u8], &[u8])] = &[(b"Content-Type", b"multipart/form-data; boundary=XX")];
    let body = b"--XX\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1%27\r\n\
--XX  \r\ncontent-disposition: form-data; name=\"f\"; filename=\"x%2ephp\"\r\n\
Content-Type: text/plain\r\n\r\n<?php\r\n--XXY\r\n--XX--\r\n";
    let v = view(b"/", ct, body);
    assert_eq!(
        rows(&v)[2..],
        [
            row(MultipartName, "a", "a", "a"),
            row(Multipart, "a", "1%27", "1'"),
            row(MultipartName, "f", "f", "f"),
            row(MultipartFilename, "f", "x%2ephp", "x.php"),
        ]
    );
    assert!(v.partial_parse(), "--XXY inside content");

    let clean = b"\r\n--XX\r\nContent-Disposition: form-data; name=a\r\n\r\nv\r\n--XX--\r\n\r\n";
    let v = view(b"/", ct, clean);
    assert_eq!(
        rows(&v)[2..],
        [
            row(MultipartName, "a", "a", "a"),
            row(Multipart, "a", "v", "v")
        ]
    );
    assert!(!v.partial_parse(), "a blank preamble and epilogue are fine");

    let broken = b"--XX\r\nno colon here\r\n\r\nv\r\n--XX--";
    let v = view(b"/", ct, broken);
    assert_eq!(&v.fields()[2].raw[..], broken);

    let open = b"--XX\r\nContent-Disposition: form-data; name=a\r\n\r\nvalue";
    let complete = view(b"/", ct, open);
    assert!(complete.partial_parse());
    let truncated = normalise(
        &request(b"/", ct),
        &Bytes::from_static(open),
        BodyState::Truncated,
    );
    assert!(!truncated.partial_parse());
    assert_eq!(
        rows(&truncated)[2..],
        [
            row(MultipartName, "a", "a", "a"),
            row(Multipart, "a", "value", "value")
        ]
    );

    let dup = b"--XX\r\nContent-Disposition: form-data; name=a\r\n\r\n1\r\n\
--XX\r\nContent-Disposition: form-data; name=a\r\n\r\n2\r\n--XX--";
    assert!(view(b"/", ct, dup).partial_parse(), "a repeated name");
}

/// Bodies that PHP, Werkzeug or Go split differently: the whole body becomes
/// one `body_raw` field, so nothing they read as a field escapes inspection.
#[test]
fn multipart_whole_body_when_parsers_disagree() {
    let ct: &[(&[u8], &[u8])] = &[(b"Content-Type", b"multipart/form-data; boundary=b")];
    let part = "Content-Disposition: form-data; name=\"q\"\r\n\r\n' OR 1=1--";
    let file = "Content-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\n";
    for body in [
        format!("\n--b\r\n{part}\r\n--b--\r\n"),
        format!("junk\n--b\r\n{part}\r\n--b--"),
        format!("junk\r\n--b\r\n{part}\r\n--b--"),
        format!("--b\r\n{file}hello\n--b\r\n{part}\r\n--b--"),
        format!("--b\r\n{file}hello\r--b\r\n{part}\r\n--b--"),
        format!("--b\r\n{file}hello\r\n--b\n{part}\r\n--b--"),
        format!("--b\r\n{part}\r\n--b--\r\n--b\r\n{part}\r\n--b--"),
        format!("--b\r\n{part}\r\n--b--\r\nepilogue"),
    ] {
        let v = view(b"/", ct, body.as_bytes());
        assert!(v.partial_parse(), "{body:?}");
        assert_eq!(rows(&v)[2..], [row(BodyRaw, "", &body, &body)], "{body:?}");
    }
    // `--b` inside a line is content for every parser.
    let inline = format!("--b\r\n{part} x--b\r\n--b--");
    assert!(!view(b"/", ct, inline.as_bytes()).partial_parse());
}

#[test]
fn multipart_file_parts_are_skipped_only_when_unambiguous() {
    let ct: &[(&[u8], &[u8])] = &[(b"Content-Type", b"multipart/form-data; boundary=b")];
    let body = b"--b\r\nContent-Disposition: form-data; name=\"q\"; filename*=utf-8''x\r\n\r\npay\r\n--b--";
    let v = view(b"/", ct, body);
    assert_eq!(
        rows(&v)[2..],
        [
            row(MultipartName, "q", "q", "q"),
            row(MultipartFilename, "q", "utf-8''x", "utf-8''x"),
            row(Multipart, "q", "pay", "pay"),
        ]
    );
    assert!(v.partial_parse());
    let body = b"--b\r\nContent-Disposition: form-data; name=\"q\"; filename=\"x\"\r\n\
Content-Disposition: form-data; name=\"q\"\r\n\r\npay\r\n--b--";
    let v = view(b"/", ct, body);
    assert_eq!(v.fields().len(), 5);
    assert_eq!(&v.fields()[4].raw[..], b"pay");
    let body = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\
Content-Transfer-Encoding: base64\r\n\r\ncGF5\r\n--b--";
    assert!(view(b"/", ct, body).partial_parse(), "a transfer encoding");
    let body = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\
Content-Type: text/plain; charset=utf-7\r\n\r\n+ACc-\r\n--b--";
    assert!(view(b"/", ct, body).partial_parse(), "a part charset");
}

#[test]
fn content_type_ambiguities() {
    let body = b"--a\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\npay\r\n--a--";
    for ct in [
        &b"multipart/form-data; xboundary=a; boundary=b"[..],
        b"multipart/form-data, boundary=a",
        b"multipart/form-data; boundary=a,b",
        b"multipart/form-data; boundary=a; x=\"boundary\"",
        b"application/x-www-form-urlencoded,x",
        b"application/json text",
    ] {
        let v = view(b"/", &[(b"Content-Type", ct)], body);
        assert!(v.partial_parse(), "{ct:?}");
        let whole = (BodyRaw, vec![], body.to_vec(), body.to_vec());
        assert_eq!(rows(&v)[2..], [whole], "{ct:?}");
    }
    // Chrome's boundary holds the word, inside the value.
    let chrome = b"multipart/form-data; boundary=----WebKitFormBoundaryAbC";
    let body = b"------WebKitFormBoundaryAbC\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nv\r\n------WebKitFormBoundaryAbC--\r\n";
    assert!(!view(b"/", &[(b"Content-Type", chrome)], body).partial_parse());
    let quoted = b"multipart/form-data; boundary=\"a,b\"";
    let body = b"--a,b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nv\r\n--a,b--";
    assert!(!view(b"/", &[(b"Content-Type", quoted)], body).partial_parse());
}

#[test]
fn charsets_and_codings() {
    let form = |ct: &'static [u8], extra: Option<(&'static [u8], &'static [u8])>| {
        let mut h: Vec<(&[u8], &[u8])> = vec![(b"Content-Type", ct)];
        h.extend(extra);
        view(b"/", &h, b"a=1").partial_parse()
    };
    let f = b"application/x-www-form-urlencoded";
    assert!(!form(f, None));
    assert!(!form(
        b"application/x-www-form-urlencoded; charset=UTF-8",
        None
    ));
    assert!(!form(
        b"application/x-www-form-urlencoded; charset=\"iso-8859-1\"",
        None
    ));
    assert!(form(
        b"application/x-www-form-urlencoded; charset=ibm037",
        None
    ));
    assert!(form(
        b"application/x-www-form-urlencoded; charset=utf-8; charset=utf-8",
        None
    ));
    assert!(form(f, Some((b"Content-Encoding", b"gzip"))));
    assert!(!form(f, Some((b"Content-Encoding", b"identity"))));
}

#[test]
fn bad_boundaries() {
    for ct in [
        &b"multipart/form-data"[..],
        b"multipart/form-data; boundary=",
        b"multipart/form-data; boundary=\"\"",
        b"multipart/form-data; boundary=a; boundary=b",
        b"multipart/form-data; boundary=\"a\\\"b\"",
        b"multipart/form-data; x",
    ] {
        let v = view(b"/", &[(b"Content-Type", ct)], b"--a\r\n");
        assert!(v.partial_parse(), "{ct:?}");
        assert_eq!(v.fields()[2].kind, BodyRaw);
    }
    let long = format!("multipart/form-data; boundary={}", "b".repeat(71));
    assert!(view(b"/", &[(b"Content-Type", long.as_bytes())], b"x").partial_parse());
}

#[test]
fn field_limit_in_headers_keeps_the_rest() {
    let names: Vec<String> = (0..600).map(|i| format!("X-H{i}")).collect();
    let headers: Vec<(&[u8], &[u8])> = names.iter().map(|n| (n.as_bytes(), &b"v"[..])).collect();
    let req = request(b"/", &headers);
    let body = Bytes::from_static(b"tail");
    let v = check_invariants(&req, &body, BodyState::Complete);
    assert!(v.partial_parse());
    assert_eq!(v.fields().len(), MAX_FIELDS);
    let overflow = &v.fields()[MAX_FIELDS - 2];
    assert_eq!(overflow.kind, BodyRaw);
    assert!(overflow.raw.starts_with(b"X-H509: v\r\nX-H510: v\r\n"));
    assert!(overflow.raw.ends_with(b"X-H599: v"));
    assert_eq!(&v.fields()[MAX_FIELDS - 1].raw[..], b"tail");
}

#[test]
fn field_limit_in_cookies() {
    let cookie: Vec<u8> = (0..600)
        .flat_map(|i| format!("c{i}=v; ").into_bytes())
        .collect();
    let req = request(b"/", &[(b"Cookie", &cookie), (b"X-After", b"1")]);
    let v = check_invariants(&req, &Bytes::new(), BodyState::None);
    // A name and value pair needs two slots: path + 254 pairs + overflow.
    assert_eq!(v.fields().len(), MAX_FIELDS - 2);
    let last = v.fields().last().unwrap();
    assert!(last.raw.starts_with(b"Cookie: c254=v; c255=v"));
    assert!(last.raw.ends_with(b"\r\nX-After: 1"));
}

#[test]
fn long_names_are_cut() {
    let name = "n".repeat(1100);
    let target = format!("/?{name}=1");
    let v = view(target.as_bytes(), &[], b"");
    assert!(v.partial_parse());
    assert_eq!(v.fields()[1].name.len(), 1024);
    assert_eq!(v.fields()[1].decoded.len(), 1100, "the value is not cut");
}

/// A small deterministic generator, so the test needs no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn pick<'a>(&mut self, items: &[&'a [u8]]) -> &'a [u8] {
        items[(self.next() % items.len() as u64) as usize]
    }
}

#[test]
fn random_requests_keep_the_invariants() {
    let atoms: &[&[u8]] = &[
        b"a",
        b"=",
        b"&",
        b"%",
        b"%2",
        b"%25",
        b"%41",
        b"+",
        b";",
        b" ",
        b"\"",
        b"\\",
        b"\\u",
        b"\\ud800",
        b"{",
        b"}",
        b"[",
        b"]",
        b":",
        b",",
        b"\r\n",
        b"--B",
        b"\r\n--B",
        b"\n--B",
        b"\r--B",
        b"--",
        b"\xff",
        b"\xc3\xa9",
        b"0",
        b"-1.5e3",
        b"true",
        b"null",
        b"name=",
        b"filename*=",
        b"Content-Disposition: form-data; name=\"x\"",
        b"\r\n\r\n",
        b"?",
    ];
    let types: &[&[u8]] = &[
        b"application/json",
        b"application/x-www-form-urlencoded",
        b"multipart/form-data; boundary=B",
        b"multipart/form-data; boundary=B; charset=utf-16",
        b"multipart/form-data, boundary=B",
        b"text/plain",
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..3000 {
        let mut make = |n: u64| -> Vec<u8> {
            let len = rng.next() % n;
            (0..len).flat_map(|_| rng.pick(atoms).to_vec()).collect()
        };
        let target = make(12);
        let cookie = make(8);
        let body = make(40);
        let ct = rng.pick(types);
        let req = request(
            &target,
            &[(b"Content-Type", ct), (b"Cookie", &cookie), (b"X", b"%27")],
        );
        let state = if rng.next().is_multiple_of(2) {
            BodyState::Complete
        } else {
            BodyState::Truncated
        };
        check_invariants(&req, &Bytes::from(body), state);
    }
}

#[test]
fn hostile_inputs_are_bounded() {
    // Each of these is linear; the test finishing at all is the check, and
    // the benchmark measures the cost.
    let big = 128 * 1024;
    let cases: Vec<(&[u8], Vec<u8>)> = vec![
        (b"application/json", b"[".repeat(big)),
        (b"application/json", b"{\"a\":".repeat(big / 5)),
        (
            b"application/json",
            "\"\\u0025".repeat(big / 7).into_bytes(),
        ),
        (b"application/x-www-form-urlencoded", b"%25".repeat(big / 3)),
        (b"application/x-www-form-urlencoded", b"&".repeat(big)),
        (
            b"multipart/form-data; boundary=B",
            b"\r\n--".repeat(big / 4),
        ),
        (
            b"multipart/form-data; boundary=B",
            b"\r\n--Bx".repeat(big / 6),
        ),
        (
            b"multipart/form-data; boundary=B",
            b"--B\r\n".repeat(big / 5),
        ),
        (b"multipart/form-data; boundary=B", b"\n--B".repeat(big / 4)),
        (
            b"multipart/form-data; boundary=B",
            b"--B \t".repeat(big / 5),
        ),
    ];
    for (ct, body) in cases {
        let req = request(b"/", &[(b"Content-Type", ct)]);
        check_invariants(&req, &Bytes::from(body), BodyState::Complete);
    }
}

/// Decision 0021: a request written in fullwidth ASCII normalises to the
/// fields of its ASCII twin, so the model's windows and tokens, built from
/// decoded values only, are the twin's too. The raw bytes differ.
#[test]
fn fullwidth_request_equals_its_ascii_twin() {
    let ct: &[(&[u8], &[u8])] = &[(b"Content-Type", b"application/x-www-form-urlencoded")];
    let wide = view(
        "/\u{FF41}\u{FF44}\u{FF4D}\u{FF49}\u{FF4E}?\u{FF49}\u{FF44}=1\u{FF07}\u{3000}OR\u{3000}1\u{FF1D}1".as_bytes(),
        ct,
        "q=%EF%BC%9Cscript%EF%BC%9Ealert(1)%EF%BC%9C/script%EF%BC%9E".as_bytes(),
    );
    let plain = view(b"/admin?id=1' OR 1=1", ct, b"q=<script>alert(1)</script>");
    let decoded = |v: &NormalisedView| -> Vec<(LocationKind, Vec<u8>, Vec<u8>)> {
        v.fields()
            .iter()
            .map(|f| (f.kind, f.name.to_vec(), f.decoded.to_vec()))
            .collect()
    };
    assert_eq!(decoded(&wide), decoded(&plain));
    assert_ne!(rows(&wide), rows(&plain), "raw bytes are kept as sent");
    for (w, p) in wide.fields().iter().zip(plain.fields()) {
        let tokens = |f: &Field| -> Vec<_> {
            crate::window::windows(&f.decoded)
                .map(|win| win.tokens(f.kind))
                .collect()
        };
        assert_eq!(tokens(w), tokens(p), "{:?}", w.kind);
    }
}
