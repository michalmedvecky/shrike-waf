//! A minimal HTTP/1.1 client and a stub upstream, enough for the tests.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// A response.
#[derive(Debug, Clone)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Header fields, names lowercased.
    pub headers: Vec<(String, String)>,
    /// Body, de-chunked.
    pub body: Vec<u8>,
    /// Time from connect to the end of the response.
    pub elapsed: Duration,
}

impl Response {
    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Sends one request with `Connection: close` and reads the response.
pub fn request(
    port: u16,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> io::Result<Response> {
    let start = Instant::now();
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(Duration::from_secs(20)))?;
    s.set_nodelay(true)?;
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    let chunked = headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked")
    });
    for (n, v) in headers {
        req.push_str(&format!("{n}: {v}\r\n"));
    }
    if let Some(b) = body
        && !chunked
    {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes())?;
    if let Some(b) = body {
        if chunked {
            for part in b.chunks(1000) {
                s.write_all(format!("{:x}\r\n", part.len()).as_bytes())?;
                s.write_all(part)?;
                s.write_all(b"\r\n")?;
            }
            s.write_all(b"0\r\n\r\n")?;
        } else {
            s.write_all(b)?;
        }
    }
    let mut raw = Vec::new();
    s.read_to_end(&mut raw)?;
    let mut resp = parse_response(&raw)?;
    resp.elapsed = start.elapsed();
    Ok(resp)
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn parse_response(raw: &[u8]) -> io::Result<Response> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| bad("no end of headers"))?;
    let head = String::from_utf8_lossy(raw.get(..end).unwrap_or(&[])).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("bad status line"))?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let mut body = raw.get(end + 4..).unwrap_or(&[]).to_vec();
    if headers
        .iter()
        .any(|(n, v)| n == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"))
    {
        body = dechunk(&body)?;
    }
    Ok(Response {
        status,
        headers,
        body,
        elapsed: Duration::ZERO,
    })
}

fn dechunk(mut b: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = b
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| bad("chunk size"))?;
        let size_text = String::from_utf8_lossy(b.get(..eol).unwrap_or(&[])).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| bad("chunk size"))?;
        b = b.get(eol + 2..).unwrap_or(&[]);
        if size == 0 {
            return Ok(out);
        }
        out.extend_from_slice(b.get(..size).ok_or_else(|| bad("short chunk"))?);
        b = b.get(size + 2..).unwrap_or(&[]);
    }
}

/// 64-bit FNV-1a, to compare bodies without printing them.
pub fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// What the upstream received in one request.
#[derive(Debug, Clone)]
pub struct UpstreamRequest {
    /// Request line target.
    pub target: String,
    /// Body length.
    pub body_len: usize,
    /// FNV-1a of the body.
    pub body_fnv: u64,
}

/// A stub upstream: answers 200 to everything, records what it received.
pub struct Upstream {
    /// The port it listens on (127.0.0.1).
    pub port: u16,
    hits: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<UpstreamRequest>>>,
    stop: Arc<AtomicBool>,
}

impl Upstream {
    /// Starts the upstream on an ephemeral port.
    pub fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let hits = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, s, st) = (Arc::clone(&hits), Arc::clone(&seen), Arc::clone(&stop));
        thread::spawn(move || {
            for conn in listener.incoming() {
                if st.load(Ordering::SeqCst) {
                    return;
                }
                let Ok(conn) = conn else { continue };
                let (h, s) = (Arc::clone(&h), Arc::clone(&s));
                thread::spawn(move || {
                    // Recorded before the response is written, so a client
                    // that has its response sees the request counted.
                    let _ = serve_upstream(conn, |r| {
                        s.lock().unwrap_or_else(PoisonError::into_inner).push(r);
                        h.fetch_add(1, Ordering::SeqCst);
                    });
                });
            }
        });
        Ok(Self {
            port,
            hits,
            seen,
            stop,
        })
    }

    /// Requests answered so far.
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    /// The requests received, in order of completion.
    pub fn seen(&self) -> Vec<UpstreamRequest> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn serve_upstream(conn: TcpStream, record: impl FnOnce(UpstreamRequest)) -> io::Result<()> {
    conn.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut r = BufReader::new(conn.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    let target = line.split(' ').nth(1).unwrap_or("").to_string();
    let mut content_length = 0usize;
    let mut chunked = false;
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h == "\r\n" {
            break;
        }
        if let Some((n, v)) = h.split_once(':') {
            let (n, v) = (n.trim().to_ascii_lowercase(), v.trim());
            if n == "content-length" {
                content_length = v.parse().unwrap_or(0);
            } else if n == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
                chunked = true;
            }
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let mut size = String::new();
            r.read_line(&mut size)?;
            let n = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
            let mut chunk = vec![0; n + 2];
            r.read_exact(&mut chunk)?;
            chunk.truncate(n);
            body.extend_from_slice(&chunk);
            if n == 0 {
                break;
            }
        }
    } else {
        body.resize(content_length, 0);
        r.read_exact(&mut body)?;
    }
    let req = UpstreamRequest {
        target: target.clone(),
        body_len: body.len(),
        body_fnv: fnv(&body),
    };
    let text = format!(
        "upstream {target} body_len={} body_fnv={:016x}\n",
        body.len(),
        req.body_fnv
    );
    record(req);
    let mut w = conn;
    write!(
        w,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )?;
    let _ = w.shutdown(Shutdown::Write);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_and_upstream() {
        let up = Upstream::start().expect("upstream");
        let r =
            request(up.port, "POST", "/x?y=1", &[("X-A", "b")], Some(b"hello")).expect("request");
        assert_eq!(r.status, 200);
        assert!(
            r.text().starts_with("upstream /x?y=1 body_len=5"),
            "{}",
            r.text()
        );
        let r = request(
            up.port,
            "POST",
            "/c",
            &[("Transfer-Encoding", "chunked")],
            Some(&[7u8; 2500]),
        )
        .expect("request");
        assert!(r.text().contains("body_len=2500"), "{}", r.text());
        assert_eq!(up.hits(), 2);
        assert_eq!(up.seen().iter().map(|s| s.body_len).sum::<usize>(), 2505);
    }

    #[test]
    fn dechunks() {
        assert_eq!(
            dechunk(b"3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n").expect("chunks"),
            b"abcde"
        );
    }
}
