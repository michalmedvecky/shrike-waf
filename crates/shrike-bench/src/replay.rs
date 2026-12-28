//! Request sets for the replay scenarios of spec 11.4 (P4, P5): one request
//! per line of a JSON Lines file, turned into HTTP/1.1 requests once, before
//! the run.
//!
//! The format is the `request` object of the training pipeline's common
//! records, the same input `ml-replay` reads: `method`, `target`, `headers`
//! (a list of `name`/`value`), `body` (optional) and `body_state`. A byte
//! string is under `<key>` when it is UTF-8, else under `<key>_base64`
//! (contracts C3, C7).
//!
//! What the generator changes, so that every request reaches the server
//! under test and is answered on the same keepalive connection:
//!
//! - `Host` is the run's `--host`, so nginx routes it to the stub upstream;
//! - `Content-Length` is the length of the recorded body, and the request is
//!   sent with it whenever it has a body;
//! - hop-by-hop and framing headers (`Connection`, `Keep-Alive`,
//!   `Transfer-Encoding`, `TE`, `Upgrade`, `Expect`, `Proxy-Connection`,
//!   `Trailer`) are dropped: a recorded `Connection: close` would end the
//!   keepalive connection, and the body is never re-chunked.
//!
//! Everything else (method, target, other headers, body bytes) is sent as
//! recorded. A truncated body is sent as far as it was recorded.

use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Headers the generator sets or drops itself (lowercase).
const DROPPED: [&str; 10] = [
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "upgrade",
    "expect",
    "proxy-connection",
    "trailer",
];

/// The most requests a set may hold: every request is kept in memory.
pub const MAX_REQUESTS: usize = 1_000_000;

/// A loaded request set.
#[derive(Debug)]
pub struct RequestSet {
    /// The requests, ready to send.
    pub requests: Vec<Vec<u8>>,
    /// Bytes over all requests.
    pub bytes: usize,
    /// Requests with a body.
    pub with_body: usize,
    /// Distinct requests as sent (after the `Host` and framing rewrite):
    /// a replay past this many requests repeats one, which the engine's
    /// score cache may answer.
    pub distinct: usize,
    /// SHA-256 of the file, lowercase hex ("" for a set not read from a
    /// file): the set's identity in run files and the report, whatever the
    /// file is called.
    pub sha256: String,
}

/// Reads a request set from `path` (`--requests`).
pub fn load(path: &Path, host: &str) -> Result<RequestSet, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text =
        std::str::from_utf8(&bytes).map_err(|e| format!("{}: not UTF-8: {e}", path.display()))?;
    let mut set = parse(text, host).map_err(|e| format!("{}: {e}", path.display()))?;
    set.sha256 = hex(&Sha256::digest(&bytes));
    Ok(set)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parses a request set; empty lines are skipped.
pub fn parse(text: &str, host: &str) -> Result<RequestSet, String> {
    let mut set = RequestSet {
        requests: Vec::new(),
        bytes: 0,
        with_body: 0,
        distinct: 0,
        sha256: String::new(),
    };
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        if set.requests.len() == MAX_REQUESTS {
            return Err(format!("more than {MAX_REQUESTS} requests"));
        }
        let (req, has_body) = request(line, host).map_err(|e| format!("line {}: {e}", i + 1))?;
        set.bytes += req.len();
        set.with_body += usize::from(has_body);
        set.requests.push(req);
    }
    if set.requests.is_empty() {
        return Err("no requests".into());
    }
    set.distinct = set
        .requests
        .iter()
        .collect::<std::collections::HashSet<_>>()
        .len();
    Ok(set)
}

/// A byte string stored as `<key>` (UTF-8) or `<key>_base64`.
fn bytes_of(obj: &Value, key: &str) -> Result<Option<Vec<u8>>, String> {
    if let Some(v) = obj.get(key) {
        return match v.as_str() {
            Some(s) => Ok(Some(s.as_bytes().to_vec())),
            None => Err(format!("{key} must be a string")),
        };
    }
    match obj.get(format!("{key}_base64")) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .and_then(shrike_core::base64::decode)
            .map(Some)
            .ok_or_else(|| format!("{key}_base64 must be base64")),
    }
}

fn required(obj: &Value, key: &str) -> Result<Vec<u8>, String> {
    bytes_of(obj, key)?.ok_or_else(|| format!("{key} is missing"))
}

/// Bytes that would break the request line or a header line.
fn has_line_break(b: &[u8]) -> bool {
    b.iter().any(|&c| c == b'\r' || c == b'\n')
}

/// One line as HTTP/1.1 request bytes, and whether it has a body.
fn request(line: &str, host: &str) -> Result<(Vec<u8>, bool), String> {
    let v: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
    let method = required(&v, "method")?;
    let target = required(&v, "target")?;
    if method.is_empty() || method.iter().any(|&c| c <= b' ') {
        return Err("method must be a token".into());
    }
    if target.is_empty() || target.iter().any(|&c| c <= b' ') {
        return Err("target must hold no spaces or control bytes".into());
    }
    let body = match v
        .get("body_state")
        .and_then(Value::as_str)
        .unwrap_or("none")
    {
        "none" => None,
        "complete" | "truncated" => bytes_of(&v, "body")?,
        other => return Err(format!("unknown body_state {other:?}")),
    };
    let mut r = Vec::with_capacity(256 + body.as_ref().map_or(0, Vec::len));
    r.extend_from_slice(&method);
    r.push(b' ');
    r.extend_from_slice(&target);
    r.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    r.extend_from_slice(host.as_bytes());
    r.extend_from_slice(b"\r\n");
    for h in v
        .get("headers")
        .and_then(Value::as_array)
        .ok_or("headers must be an array")?
    {
        let name = required(h, "name")?;
        let value = required(h, "value")?;
        if name.is_empty()
            || name.contains(&b':')
            || has_line_break(&name)
            || has_line_break(&value)
        {
            return Err("a header name or value cannot be sent as recorded".into());
        }
        if DROPPED
            .iter()
            .any(|d| d.as_bytes().eq_ignore_ascii_case(&name))
        {
            continue;
        }
        r.extend_from_slice(&name);
        r.extend_from_slice(b": ");
        r.extend_from_slice(&value);
        r.extend_from_slice(b"\r\n");
    }
    let has_body = body.as_ref().is_some_and(|b| !b.is_empty());
    if let Some(b) = &body
        && has_body
    {
        r.extend_from_slice(format!("Content-Length: {}\r\n", b.len()).as_bytes());
    }
    r.extend_from_slice(b"\r\n");
    if let Some(b) = body {
        r.extend_from_slice(&b);
    }
    Ok((r, has_body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http;

    #[test]
    fn get_and_post_as_recorded_with_our_host_and_length() {
        let text = concat!(
            r#"{"method":"GET","target":"/a?q=1","headers":[{"name":"Host","value":"lab.test"},{"name":"User-Agent","value":"UA"},{"name":"Connection","value":"close"}],"body_state":"none"}"#,
            "\n\n",
            r#"{"method":"POST","target":"/f","headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"},{"name":"Content-Length","value":"99"},{"name":"Transfer-Encoding","value":"chunked"}],"body":"a=1&b=2","body_state":"complete"}"#,
            "\n",
            r#"{"method":"PUT","target":"/b","headers":[],"body_base64":"AP8=","body_state":"truncated"}"#,
            "\n",
        );
        let set = parse(text, "bench.test").unwrap();
        assert_eq!(set.requests.len(), 3);
        assert_eq!(set.with_body, 2);
        assert_eq!(
            set.requests[0],
            b"GET /a?q=1 HTTP/1.1\r\nHost: bench.test\r\nUser-Agent: UA\r\n\r\n"
        );
        assert_eq!(
            set.requests[1],
            &b"POST /f HTTP/1.1\r\nHost: bench.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=1&b=2"[..]
        );
        assert_eq!(
            set.requests[2],
            &b"PUT /b HTTP/1.1\r\nHost: bench.test\r\nContent-Length: 2\r\n\r\n\x00\xff"[..]
        );
        assert_eq!(set.bytes, set.requests.iter().map(Vec::len).sum::<usize>());
        assert_eq!(set.distinct, 3);
        // The stub upstream's parser reads each one as exactly one request.
        for r in &set.requests {
            assert_eq!(http::parse_request(r).unwrap().unwrap().len, r.len());
        }
    }

    #[test]
    fn a_body_without_body_state_is_not_sent() {
        let set = parse(
            r#"{"method":"GET","target":"/","headers":[],"body":"x"}"#,
            "h",
        )
        .unwrap();
        assert_eq!(set.requests[0], b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(set.with_body, 0);
    }

    #[test]
    fn unsendable_lines_are_errors_with_their_line() {
        for (line, want) in [
            ("{", "line 1:"),
            (r#"{"target":"/","headers":[]}"#, "method is missing"),
            (r#"{"method":"GET","target":"/ x","headers":[]}"#, "target"),
            (r#"{"method":"G T","target":"/","headers":[]}"#, "method"),
            (r#"{"method":"GET","target":"/"}"#, "headers"),
            (
                r#"{"method":"GET","target":"/","headers":[{"name":"A","value":"x\r\nB: y"}]}"#,
                "header",
            ),
            (
                r#"{"method":"GET","target":"/","headers":[],"body_state":"partial"}"#,
                "body_state",
            ),
            (
                r#"{"method":"GET","target":"/","headers":[],"body_base64":"*","body_state":"complete"}"#,
                "base64",
            ),
        ] {
            let e = parse(line, "h").unwrap_err();
            assert!(e.contains(want), "{line}: {e}");
        }
        assert!(parse("\n\n", "h").unwrap_err().contains("no requests"));
    }

    /// Lines that differ only in what the generator rewrites are one
    /// request as sent; the file's digest is its identity.
    #[test]
    fn distinct_requests_and_the_file_digest() {
        let a = r#"{"method":"GET","target":"/","headers":[{"name":"Host","value":"x.test"}]}"#;
        let b = r#"{"method":"GET","target":"/","headers":[{"name":"Host","value":"y.test"}]}"#;
        let c = r#"{"method":"GET","target":"/c","headers":[]}"#;
        let dir = std::env::temp_dir().join(format!("shrike-bench-replay-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("set.jsonl");
        std::fs::write(&path, format!("{a}\n{b}\n{c}\n")).unwrap();
        let set = load(&path, "bench.test").unwrap();
        assert_eq!((set.requests.len(), set.distinct), (3, 2));
        assert_eq!(
            set.sha256,
            hex(&Sha256::digest(std::fs::read(&path).unwrap()))
        );
        assert_eq!(set.sha256.len(), 64);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
