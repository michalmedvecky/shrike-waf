//! Normaliser benchmark: typical requests and hostile ones at the default
//! body limit (128 KiB, spec 6.3).
//!
//! Run with `cargo bench -p shrike-core --bench normaliser`. Optional
//! arguments filter the cases by name. A small harness on the standard
//! library only, in the style of criterion: warm up, then time batches and
//! report the median and the 99th percentile per call and the throughput.
//! Performance claims quote this output with the machine it ran on (spec
//! 14.4).

use std::hint::black_box;
use std::time::{Duration, Instant};

use shrike_core::normaliser::normalise;
use shrike_core::{BodyState, Bytes, Header, HttpVersion, Request};

const BODY_LIMIT: usize = 128 * 1024;

type Headers<'a> = [(&'a str, &'a str)];

fn request(target: &str, headers: &[(&str, &str)]) -> Request {
    let mut r = Request::new(
        Bytes::from_static(b"POST"),
        Bytes::copy_from_slice(target.as_bytes()),
        HttpVersion::Http11,
    );
    r.headers = headers
        .iter()
        .map(|(n, v)| Header {
            name: Bytes::copy_from_slice(n.as_bytes()),
            value: Bytes::copy_from_slice(v.as_bytes()),
        })
        .collect();
    r
}

fn browser_headers(ct: &str) -> Vec<(&str, &str)> {
    vec![
        ("Host", "shop.example.com"),
        (
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
        ),
        (
            "Accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        ),
        ("Accept-Language", "en-GB,en;q=0.5"),
        ("Accept-Encoding", "gzip, deflate, br"),
        ("Referer", "https://shop.example.com/search?q=red%20shoes"),
        (
            "Cookie",
            "session=6f1c2a9e0b7d4c3fa8e5; theme=dark; consent=1; _ga=GA1.2.123.456",
        ),
        ("Content-Type", ct),
        ("Connection", "keep-alive"),
    ]
}

struct Case {
    name: &'static str,
    request: Request,
    body: Bytes,
}

fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    let mut add = |name, request, body: Vec<u8>| {
        out.push(Case {
            name,
            request,
            body: Bytes::from(body),
        })
    };

    add(
        "get_typical",
        request(
            "/products/list?category=shoes&color=red&size=42&sort=price_asc&page=2",
            &browser_headers("text/plain"),
        ),
        Vec::new(),
    );
    add(
        "form_login",
        request(
            "/login",
            &browser_headers("application/x-www-form-urlencoded"),
        ),
        b"username=alice%40example.com&password=correct+horse+battery&remember=on&csrf=a1b2c3"
            .to_vec(),
    );
    let mut json = String::from("{\"order\":{\"items\":[");
    for i in 0..40 {
        json.push_str(&format!(
            "{{\"sku\":\"SKU-{i:05}\",\"qty\":{i},\"note\":\"gift wrap, please\"}},"
        ));
    }
    json.push_str("{}],\"address\":{\"city\":\"Brno\",\"street\":\"Hlavní 1\"}}}");
    add(
        "json_4k",
        request("/api/orders", &browser_headers("application/json")),
        json.into_bytes(),
    );
    let mut mp = Vec::new();
    for i in 0..8 {
        mp.extend_from_slice(
            format!(
                "--BoUnDaRy\r\nContent-Disposition: form-data; name=\"f{i}\"\r\n\r\nvalue {i}\r\n"
            )
            .as_bytes(),
        );
    }
    mp.extend_from_slice(
        b"--BoUnDaRy\r\nContent-Disposition: form-data; name=\"up\"; filename=\"a.png\"\r\n\
Content-Type: image/png\r\n\r\n",
    );
    mp.extend_from_slice(&[0x89; 16 * 1024]);
    mp.extend_from_slice(b"\r\n--BoUnDaRy--\r\n");
    add(
        "multipart_16k_file",
        request(
            "/upload",
            &browser_headers("multipart/form-data; boundary=BoUnDaRy"),
        ),
        mp,
    );

    // Hostile input at the body limit: every case must stay linear.
    let json_h = browser_headers("application/json");
    let form_h = browser_headers("application/x-www-form-urlencoded");
    let mp_h = browser_headers("multipart/form-data; boundary=B");
    let hostile: [(&'static str, &Headers, Vec<u8>); 9] = [
        ("hostile_json_deep", &json_h, b"[".repeat(BODY_LIMIT)),
        (
            "hostile_json_many_leaves",
            &json_h,
            b"\"a\",".repeat(BODY_LIMIT / 4),
        ),
        (
            "hostile_json_escapes",
            &json_h,
            [
                b"\"".to_vec(),
                b"\\u0025".repeat(BODY_LIMIT / 6 - 1),
                b"\"".to_vec(),
            ]
            .concat(),
        ),
        (
            "hostile_form_percent",
            &form_h,
            b"%25".repeat(BODY_LIMIT / 3),
        ),
        (
            "hostile_form_lone_percent",
            &form_h,
            b"%".repeat(BODY_LIMIT),
        ),
        (
            "hostile_form_pairs",
            &form_h,
            b"a=1&".repeat(BODY_LIMIT / 4),
        ),
        (
            "hostile_multipart_lookalikes",
            &mp_h,
            b"\r\n--Bx".repeat(BODY_LIMIT / 6),
        ),
        (
            "hostile_multipart_bare_lf",
            &mp_h,
            b"\n--Bx".repeat(BODY_LIMIT / 5),
        ),
        (
            "hostile_multipart_tiny_parts",
            &mp_h,
            b"--B\r\n\r\n\r\n".repeat(BODY_LIMIT / 9),
        ),
    ];
    for (name, headers, body) in hostile {
        let json_wrap = name == "hostile_json_many_leaves";
        let body = if json_wrap {
            [b"[".to_vec(), body, b"\"a\"]".to_vec()].concat()
        } else {
            body
        };
        add(name, request("/", headers), body);
    }
    let long_query = format!(
        "/?{}",
        (0..2000)
            .map(|i| format!("p{i}=%2527"))
            .collect::<Vec<_>>()
            .join("&")
    );
    add(
        "hostile_query_2000_params",
        request(&long_query, &browser_headers("text/plain")),
        Vec::new(),
    );
    out
}

fn percentile(sorted: &[Duration], p: f64) -> Duration {
    let i = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[i]
}

fn main() {
    let filters: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    println!(
        "{:<30} {:>9} {:>12} {:>12} {:>10} {:>7}",
        "case", "bytes", "median", "p99", "MiB/s", "fields"
    );
    for case in cases() {
        if !filters.is_empty() && !filters.iter().any(|f| case.name.contains(f.as_str())) {
            continue;
        }
        let state = if case.body.is_empty() {
            BodyState::None
        } else {
            BodyState::Complete
        };
        let size = case.request.target.len()
            + case
                .request
                .headers
                .iter()
                .map(|h| h.name.len() + h.value.len())
                .sum::<usize>()
            + case.body.len();
        let fields = normalise(&case.request, &case.body, state).fields().len();

        // Warm up for 200 ms and size batches to about 1 ms each.
        let start = Instant::now();
        let mut calls = 0u64;
        while start.elapsed() < Duration::from_millis(200) {
            black_box(normalise(
                black_box(&case.request),
                black_box(&case.body),
                state,
            ));
            calls += 1;
        }
        let per_call = start.elapsed() / calls as u32;
        let batch = (Duration::from_millis(1).as_nanos() / per_call.as_nanos().max(1)).max(1);

        let mut samples = Vec::with_capacity(200);
        for _ in 0..200 {
            let t = Instant::now();
            for _ in 0..batch {
                black_box(normalise(
                    black_box(&case.request),
                    black_box(&case.body),
                    state,
                ));
            }
            samples.push(t.elapsed() / batch as u32);
        }
        samples.sort();
        let median = percentile(&samples, 0.5);
        let p99 = percentile(&samples, 0.99);
        let mibs = size as f64 / median.as_secs_f64() / (1024.0 * 1024.0);
        println!(
            "{:<30} {:>9} {:>12?} {:>12?} {:>10.0} {:>7}",
            case.name, size, median, p99, mibs, fields
        );
    }
}
