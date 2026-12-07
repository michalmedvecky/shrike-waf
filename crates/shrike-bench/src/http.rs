//! Just enough HTTP/1.1 for the load generator and the stub upstream:
//! building one request, and finding where a response or request ends.
//! Nothing here allocates per message.

/// Header blocks larger than this are an error.
const MAX_HEAD: usize = 16 * 1024;

/// A message that cannot be parsed.
#[derive(Debug, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

/// Builds a request with `body_bytes` of body (a POST when non-zero).
pub fn request(host: &str, path: &str, body_bytes: usize) -> Vec<u8> {
    let mut r = Vec::with_capacity(160 + body_bytes);
    if body_bytes == 0 {
        r.extend_from_slice(format!("GET {path} HTTP/1.1\r\n").as_bytes());
    } else {
        r.extend_from_slice(format!("POST {path} HTTP/1.1\r\n").as_bytes());
    }
    r.extend_from_slice(format!("Host: {host}\r\nUser-Agent: shrike-bench\r\n").as_bytes());
    if body_bytes > 0 {
        r.extend_from_slice(
            format!(
                "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {body_bytes}\r\n"
            )
            .as_bytes(),
        );
    }
    r.extend_from_slice(b"\r\n");
    // A form body of `k=vvvv...&k=vvvv...`: plain text, like most POSTs.
    let pattern = b"field=abcdefghijklmnopqrstuvwxyz0123456789&";
    r.extend(pattern.iter().cycle().take(body_bytes));
    r
}

/// The fixed response of the stub upstream, with `body_bytes` of body.
pub fn response(body_bytes: usize) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {body_bytes}\r\n\r\n"
    )
    .into_bytes();
    r.extend(std::iter::repeat_n(b'x', body_bytes));
    r
}

struct Head {
    /// Bytes up to and including the empty line.
    len: usize,
    first_line_end: usize,
    content_length: Option<usize>,
    chunked: bool,
    close: bool,
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn head(buf: &[u8]) -> Result<Option<Head>, ParseError> {
    let Some(end) = find(&buf[..buf.len().min(MAX_HEAD)], b"\r\n\r\n") else {
        return if buf.len() >= MAX_HEAD {
            Err(ParseError("header block too large"))
        } else {
            Ok(None)
        };
    };
    let block = &buf[..end];
    let first_line_end = find(block, b"\r\n").unwrap_or(block.len());
    let mut h = Head {
        len: end + 4,
        first_line_end,
        content_length: None,
        chunked: false,
        close: false,
    };
    for line in block[first_line_end..].split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(ParseError("header line without a colon"));
        };
        let name = &line[..colon];
        let value = line[colon + 1..].trim_ascii();
        if name.eq_ignore_ascii_case(b"content-length") {
            let n = std::str::from_utf8(value)
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or(ParseError("bad content-length"))?;
            h.content_length = Some(n);
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            h.chunked = value.eq_ignore_ascii_case(b"chunked");
            if !h.chunked {
                return Err(ParseError("unsupported transfer-encoding"));
            }
        } else if name.eq_ignore_ascii_case(b"connection") {
            h.close = value.eq_ignore_ascii_case(b"close");
        }
    }
    Ok(Some(h))
}

/// Length of a chunked body starting at `buf[0]`, if it is complete.
fn chunked_len(buf: &[u8]) -> Result<Option<usize>, ParseError> {
    let mut at = 0;
    loop {
        let Some(eol) = find(&buf[at..], b"\r\n") else {
            return Ok(None);
        };
        let line = &buf[at..at + eol];
        let hex = line.split(|&b| b == b';').next().unwrap_or(line);
        let size = std::str::from_utf8(hex)
            .ok()
            .and_then(|s| usize::from_str_radix(s.trim(), 16).ok())
            .ok_or(ParseError("bad chunk size"))?;
        at += eol + 2;
        if size == 0 {
            // Trailers, then an empty line.
            loop {
                let Some(eol) = find(&buf[at..], b"\r\n") else {
                    return Ok(None);
                };
                at += eol + 2;
                if eol == 0 {
                    return Ok(Some(at));
                }
            }
        }
        if buf.len() < at + size + 2 {
            return Ok(None);
        }
        if &buf[at + size..at + size + 2] != b"\r\n" {
            return Err(ParseError("chunk not followed by CRLF"));
        }
        at += size + 2;
    }
}

/// A complete response at the start of a buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Bytes the response takes in the buffer.
    pub len: usize,
    /// The server will close the connection.
    pub close: bool,
}

/// Parses the response at the start of `buf`: `None` while incomplete.
pub fn parse_response(buf: &[u8]) -> Result<Option<Response>, ParseError> {
    let Some(h) = head(buf)? else {
        return Ok(None);
    };
    let line = &buf[..h.first_line_end];
    let status = (line.len() >= 12 && line.starts_with(b"HTTP/1.") && line[8] == b' ')
        .then(|| std::str::from_utf8(&line[9..12]).ok()?.parse::<u16>().ok())
        .flatten()
        .ok_or(ParseError("bad status line"))?;
    let body = if h.chunked {
        match chunked_len(&buf[h.len..])? {
            Some(n) => n,
            None => return Ok(None),
        }
    } else {
        // The upstream and nginx always send a length (or chunks) for
        // these responses; a response delimited by close is an error.
        h.content_length
            .ok_or(ParseError("response without a length"))?
    };
    if buf.len() < h.len + body {
        return Ok(None);
    }
    Ok(Some(Response {
        status,
        len: h.len + body,
        close: h.close,
    }))
}

/// A complete request at the start of a buffer.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    /// Bytes the request takes in the buffer.
    pub len: usize,
    /// The client asked to close the connection.
    pub close: bool,
}

/// Parses the request at the start of `buf`: `None` while incomplete.
pub fn parse_request(buf: &[u8]) -> Result<Option<Request>, ParseError> {
    let Some(h) = head(buf)? else {
        return Ok(None);
    };
    let body = if h.chunked {
        match chunked_len(&buf[h.len..])? {
            Some(n) => n,
            None => return Ok(None),
        }
    } else {
        h.content_length.unwrap_or(0)
    };
    if buf.len() < h.len + body {
        return Ok(None);
    }
    Ok(Some(Request {
        len: h.len + body,
        close: h.close,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_and_post_requests_parse() {
        let g = request("a", "/x", 0);
        assert!(g.starts_with(b"GET /x HTTP/1.1\r\nHost: a\r\n"));
        assert_eq!(
            parse_request(&g),
            Ok(Some(Request {
                len: g.len(),
                close: false
            }))
        );
        let p = request("a", "/", 4096);
        let body_at = find(&p, b"\r\n\r\n").unwrap() + 4;
        assert_eq!(p.len() - body_at, 4096);
        assert_eq!(parse_request(&p[..p.len() - 1]), Ok(None));
        assert_eq!(parse_request(&p).unwrap().unwrap().len, p.len());
    }

    #[test]
    fn responses_by_length_and_chunks() {
        let r = response(3);
        assert_eq!(
            parse_response(&r),
            Ok(Some(Response {
                status: 200,
                len: r.len(),
                close: false
            }))
        );
        for cut in 0..r.len() {
            assert_eq!(parse_response(&r[..cut]), Ok(None), "cut {cut}");
        }
        let c = b"HTTP/1.1 503 X\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3;e=1\r\nabc\r\n0\r\nT: 1\r\n\r\n";
        for cut in 0..c.len() {
            assert_eq!(parse_response(&c[..cut]), Ok(None), "cut {cut}");
        }
        assert_eq!(
            parse_response(c),
            Ok(Some(Response {
                status: 503,
                len: c.len(),
                close: true
            }))
        );
    }

    #[test]
    fn malformed() {
        assert!(parse_response(b"HTTP/1.1 2x0 OK\r\nContent-Length: 0\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nbad\r\n\r\n").is_err());
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n").is_err());
        assert!(parse_request(&vec![b'a'; MAX_HEAD]).is_err());
        assert!(
            parse_request(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n").is_err()
        );
    }
}
