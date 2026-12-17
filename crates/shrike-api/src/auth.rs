//! Authentication and request forgery defence (spec 6.2, 7.1, 7.3.6,
//! 12.1; C3 "Authentication", "Request forgery defence").

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Bytes of randomness in a generated token (spec 6.2: 256 bits).
const TOKEN_BYTES: usize = 32;
/// The largest token file read.
const MAX_TOKEN_FILE: u64 = 4096;

/// `len` random bytes from the kernel.
pub(crate) fn random_bytes(len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Reads the token from `path`, or, if the file does not exist, generates
/// a 256-bit random token and writes it there with mode 0600 (spec 6.2).
/// Leading and trailing whitespace in the file is ignored.
pub fn load_or_create_token(path: &Path) -> Result<String, String> {
    match read_token(path) {
        Ok(t) => return Ok(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "cannot read api.token_file {}: {e}",
                path.display()
            ));
        }
    }
    let token =
        hex(&random_bytes(TOKEN_BYTES)
            .map_err(|e| format!("cannot generate the API token: {e}"))?);
    if let Some(dir) = path.parent()
        && !dir.exists()
    {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("cannot create directory {}: {e}", dir.display()))?;
    }
    let created = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path);
    match created {
        Ok(mut f) => {
            f.write_all(token.as_bytes())
                .and_then(|()| f.write_all(b"\n"))
                .and_then(|()| f.sync_all())
                .map_err(|e| format!("cannot write api.token_file {}: {e}", path.display()))?;
            tracing::info!(file = %path.display(), "generated the API token");
            Ok(token)
        }
        // Another process created it meanwhile: use that one.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_token(path)
            .map_err(|e| format!("cannot read api.token_file {}: {e}", path.display())),
        Err(e) => Err(format!(
            "cannot create api.token_file {}: {e}",
            path.display()
        )),
    }
}

/// Checks, without creating anything, that a start could use `path`: a
/// missing file is fine (the start generates it), an existing one must be
/// a token [`load_or_create_token`] accepts (`shriked --check`).
pub fn check_token_file(path: &Path) -> Result<(), String> {
    match read_token(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "cannot read api.token_file {}: {e}",
            path.display()
        )),
    }
}

fn read_token(path: &Path) -> std::io::Result<String> {
    let mut text = String::new();
    let file = std::fs::File::open(path)?;
    let mode = file.metadata()?.permissions().mode();
    if mode & 0o077 != 0 {
        // Spec 6.2 writes the token 0600 and does not say to refuse a file
        // an operator made; refusing would stop a running install on
        // upgrade, so this is a loud error in the log instead.
        tracing::error!(
            file = %path.display(),
            mode = format!("{:o}", mode & 0o777),
            "api.token_file is readable by other users, so they can use the admin API; run chmod 600 on it"
        );
    }
    file.take(MAX_TOKEN_FILE + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_TOKEN_FILE {
        return Err(std::io::Error::other("the file is larger than 4096 bytes"));
    }
    let token = text.trim();
    if token.is_empty() {
        return Err(std::io::Error::other(
            "the file is empty; delete it and restart to generate a token",
        ));
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(std::io::Error::other(
            "the token must be printable ASCII without spaces",
        ));
    }
    Ok(token.to_owned())
}

/// Compares in time that depends only on the lengths, not the contents.
/// The length is not secret: a generated token is always 64 hex digits.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = u8::from(a.len() != b.len());
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

/// The token from an `Authorization: Bearer <token>` header value.
pub(crate) fn bearer(value: &[u8]) -> Option<&[u8]> {
    let space = value.iter().position(|&b| b == b' ')?;
    let (scheme, rest) = value.split_at(space);
    if !scheme.eq_ignore_ascii_case(b"bearer") {
        return None;
    }
    let token = rest.trim_ascii();
    (!token.is_empty()).then_some(token)
}

/// One token bucket for the whole API, taken by failed authentication only
/// (C3: holds 10, refills at 10 per second).
#[derive(Debug)]
pub(crate) struct RateLimit {
    state: Mutex<(f64, Instant)>,
    /// Refusals not logged yet, and when the last log line was written.
    refused: Mutex<(u64, Option<Instant>)>,
}

const BUCKET: f64 = 10.0;
const REFILL_PER_SECOND: f64 = 10.0;

impl RateLimit {
    pub(crate) fn new() -> Self {
        RateLimit {
            state: Mutex::new((BUCKET, Instant::now())),
            refused: Mutex::new((0, None)),
        }
    }

    /// Takes one token; `false` when the bucket is empty.
    pub(crate) fn take(&self) -> bool {
        self.take_at(Instant::now())
    }

    /// Counts one refusal. Returns the refusals to log (this one
    /// included) at most once per second, else `None`.
    pub(crate) fn note_refused(&self) -> Option<u64> {
        self.note_refused_at(Instant::now())
    }

    fn note_refused_at(&self, now: Instant) -> Option<u64> {
        let mut r = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        r.0 += 1;
        if r.1
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
        {
            return None;
        }
        let n = r.0;
        *r = (0, Some(now));
        Some(n)
    }

    fn take_at(&self, now: Instant) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = now.saturating_duration_since(s.1).as_secs_f64();
        s.0 = (s.0 + elapsed * REFILL_PER_SECOND).min(BUCKET);
        s.1 = now;
        if s.0 >= 1.0 {
            s.0 -= 1.0;
            true
        } else {
            false
        }
    }
}

/// The `Host` check (C3): `None` when `host` is acceptable for an API
/// listening on loopback address `listen`, else the problem detail.
pub(crate) fn check_host(host: Option<&[u8]>, listen: SocketAddr) -> Option<String> {
    let port = listen.port();
    let ok = host.is_some_and(|h| {
        let literal = listen.to_string();
        [
            literal.as_str(),
            &format!("localhost:{port}"),
            &format!("[::1]:{port}"),
        ]
        .iter()
        .any(|a| h.eq_ignore_ascii_case(a.as_bytes()))
    });
    if ok {
        return None;
    }
    let shown = match host {
        None => "missing".to_owned(),
        Some(h) => format!(
            "{:?}",
            String::from_utf8_lossy(&h[..h.len().min(128)]).into_owned()
        ),
    };
    Some(format!(
        "Host {shown} is not the listen address {listen}: connect to {listen} or localhost:{port}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_are_reported_at_most_once_per_second() {
        let r = RateLimit::new();
        let t0 = Instant::now();
        assert_eq!(r.note_refused_at(t0), Some(1));
        for _ in 0..1000 {
            assert_eq!(r.note_refused_at(t0 + Duration::from_millis(500)), None);
        }
        assert_eq!(r.note_refused_at(t0 + Duration::from_secs(1)), Some(1001));
    }

    #[test]
    fn token_is_generated_once_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("shrike-api-token-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("sub").join("api-token");
        check_token_file(&path).unwrap();
        assert!(!path.exists(), "the check created the token");
        let t = load_or_create_token(&path).unwrap();
        check_token_file(&path).unwrap();
        assert_eq!(t.len(), 64);
        assert!(t.bytes().all(|b| b.is_ascii_hexdigit()));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(load_or_create_token(&path).unwrap(), t);
        std::fs::write(&path, "  \n").unwrap();
        assert!(load_or_create_token(&path).unwrap_err().contains("empty"));
        assert!(check_token_file(&path).unwrap_err().contains("empty"));
        std::fs::write(&path, " my-token\n").unwrap();
        assert_eq!(load_or_create_token(&path).unwrap(), "my-token");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn comparisons() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(!constant_time_eq(b"", b"a"));
        assert_eq!(bearer(b"Bearer abc"), Some(&b"abc"[..]));
        assert_eq!(bearer(b"bearer  abc "), Some(&b"abc"[..]));
        assert_eq!(bearer(b"Basic abc"), None);
        assert_eq!(bearer(b"Bearer "), None);
        assert_eq!(bearer(b"Bearer"), None);
    }

    #[test]
    fn bucket_of_ten_refilled_at_ten_per_second() {
        let r = RateLimit::new();
        let t0 = Instant::now();
        for _ in 0..10 {
            assert!(r.take_at(t0));
        }
        assert!(!r.take_at(t0));
        assert!(r.take_at(t0 + Duration::from_millis(100)));
        assert!(!r.take_at(t0 + Duration::from_millis(100)));
        // Never more than 10 saved up.
        let later = t0 + Duration::from_secs(60);
        for _ in 0..10 {
            assert!(r.take_at(later));
        }
        assert!(!r.take_at(later));
    }

    #[test]
    fn host_check() {
        let v4: SocketAddr = "127.0.0.1:7480".parse().unwrap();
        for ok in [
            "127.0.0.1:7480",
            "localhost:7480",
            "LOCALHOST:7480",
            "[::1]:7480",
        ] {
            assert_eq!(check_host(Some(ok.as_bytes()), v4), None, "{ok}");
        }
        for bad in [
            "127.0.0.1",
            "localhost",
            "waf-01:7480",
            "localhost:7481",
            "evil.example",
        ] {
            assert!(check_host(Some(bad.as_bytes()), v4).is_some(), "{bad}");
        }
        let detail = check_host(None, v4).unwrap();
        assert!(detail.contains("missing"), "{detail}");
        let v6: SocketAddr = "[::1]:7480".parse().unwrap();
        assert_eq!(check_host(Some(b"[::1]:7480"), v6), None);
        assert!(check_host(Some(b"127.0.0.1:7480"), v6).is_some());
    }
}
