//! The connections of the link (C10 "Transport"): TCP, optionally through
//! an HTTP `CONNECT` proxy, TLS 1.3 verified against the system CA store or
//! only `ca_file`, then `POST /v1/enrol` over HTTP/1.1 or the WebSocket
//! upgrade `GET /v1/link`. Every step is bounded by the connect limit.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{CertificateError, ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderValue, header};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use super::backoff::{Wait, retry_after};
use super::status::{Code, PEER_TEXT, State, peer_text};
use crate::config::{CpUrl, ProxyUrl};

/// The link version this daemon speaks (C10 "Versioning").
pub const SUBPROTOCOL: &str = "shrike-link.1";
/// The message limit, for each frame and the reassembled message.
pub const MAX_MESSAGE: usize = 2 << 20;
/// The largest HTTP response body read (problem details, `EnrolResponse`).
const MAX_BODY: usize = 64 << 10;
/// The largest proxy response head read.
const MAX_PROXY_HEAD: usize = 8 << 10;

/// The TLS stream every request runs on.
pub type Tls = TlsStream<TcpStream>;
/// The WebSocket of an upgraded link.
pub type Ws = WebSocketStream<Tls>;

/// A limit for a message: whole seconds as `10 s`, test limits as `0.5 s`.
pub fn seconds(d: Duration) -> String {
    if d.subsec_nanos() == 0 {
        format!("{} s", d.as_secs())
    } else {
        format!("{:.1} s", d.as_secs_f64())
    }
}

/// A failed step: what to report and how long to wait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// `last_error.code`.
    pub code: Code,
    /// `last_error.message`.
    pub message: String,
    /// The next wait.
    pub wait: Wait,
    /// The state it puts the link in; `None` keeps the state (`429`) or
    /// leaves it to the caller (transient failures).
    pub state: Option<State>,
}

impl Failure {
    /// A transient failure with the usual backoff.
    pub fn transient(code: Code, message: String) -> Self {
        Failure {
            code,
            message,
            wait: Wait::Backoff,
            state: None,
        }
    }
}

/// Where the control plane is and how to reach it.
#[derive(Debug, Clone)]
pub struct Endpoint {
    /// `control_plane.url`.
    pub url: CpUrl,
    /// `control_plane.proxy`.
    pub proxy: Option<ProxyUrl>,
    /// `control_plane.ca_file`.
    pub ca_file: Option<std::path::PathBuf>,
}

/// The TLS client configuration (C10 Transport rules 2 and 5): TLS 1.3
/// only, ALPN `http/1.1` only, the `ring` provider, the system CA store or
/// only `ca_file`. Loaded for every attempt, so a renewed CA store or
/// `ca_file` is used without a restart.
pub fn tls_config(ca_file: Option<&Path>) -> Result<Arc<ClientConfig>, Failure> {
    let tls = |m: String| Failure::transient(Code::Tls, m);
    let mut roots = RootCertStore::empty();
    match ca_file {
        Some(path) => {
            let certs: Result<Vec<CertificateDer<'static>>, _> =
                CertificateDer::pem_file_iter(path)
                    .map_err(|e| {
                        tls(format!(
                            "cannot read control_plane.ca_file {}: {e}",
                            path.display()
                        ))
                    })?
                    .collect();
            let certs = certs.map_err(|e| {
                tls(format!(
                    "control_plane.ca_file {} is not PEM certificates: {e}",
                    path.display()
                ))
            })?;
            let (added, _) = roots.add_parsable_certificates(certs);
            if added == 0 {
                return Err(tls(format!(
                    "control_plane.ca_file {} holds no usable CA certificate",
                    path.display()
                )));
            }
        }
        None => {
            let found = rustls_native_certs::load_native_certs();
            let (added, _) = roots.add_parsable_certificates(found.certs);
            if added == 0 {
                return Err(tls(
                    "the system CA store is empty or unreadable (install ca-certificates, or set control_plane.ca_file)"
                        .into(),
                ));
            }
        }
    }
    // rustls deprecates its ring provider because ring has no post-quantum
    // key exchange; aws-lc-rs, which has, is not allowed by deny.toml's
    // licences (decision 0012 picks ring).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| tls(format!("TLS setup failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The error of a failed `connect()`: `EPERM`/`EACCES` is the unit's IP
/// filter (`egress_blocked`), anything else `network`.
fn connect_error(what: &str, e: &io::Error) -> Failure {
    match e.raw_os_error() {
        Some(1 | 13) => Failure::transient(
            Code::EgressBlocked,
            format!(
                "connecting to {what} was refused locally ({e}): the service's IP filter blocks it; enable the control plane drop-in (snippet line 1) and restart shriked"
            ),
        ),
        _ => Failure::transient(Code::Network, format!("cannot connect to {what}: {e}")),
    }
}

async fn tcp(host: &str, port: u16, what: &str) -> Result<TcpStream, Failure> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| Failure::transient(Code::Network, format!("cannot resolve {host}: {e}")))?;
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = Some(connect_error(what, &e)),
        }
    }
    Err(last.unwrap_or_else(|| {
        Failure::transient(Code::Network, format!("{host} resolves to no address"))
    }))
}

/// `CONNECT host:port` through the proxy (Transport rule 3): the control
/// plane's host name goes to the proxy unresolved; no proxy
/// authentication.
async fn connect_via(proxy: &ProxyUrl, url: &CpUrl) -> Result<TcpStream, Failure> {
    let mut s = tcp(&proxy.host, proxy.port, &format!("the proxy {proxy}")).await?;
    let target = url.authority(true);
    let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
    let io_err =
        |e: io::Error| Failure::transient(Code::Network, format!("the proxy {proxy} failed: {e}"));
    s.write_all(request.as_bytes()).await.map_err(io_err)?;
    // Byte by byte, so nothing after the head is consumed.
    let mut head = Vec::with_capacity(256);
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_PROXY_HEAD {
            return Err(Failure::transient(
                Code::Proxy,
                format!(
                    "the proxy {proxy} sent a response head over {MAX_PROXY_HEAD} bytes to CONNECT {target}"
                ),
            ));
        }
        match s.read_u8().await {
            Ok(b) => head.push(b),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(Failure::transient(
                    Code::Proxy,
                    format!(
                        "the proxy {proxy} closed the connection on CONNECT {target}: allow CONNECT to port {}",
                        url.port
                    ),
                ));
            }
            Err(e) => return Err(io_err(e)),
        }
    }
    let text = String::from_utf8_lossy(&head);
    let status_line = text.lines().next().unwrap_or("");
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok());
    match code {
        Some(200..=299) if status_line.starts_with("HTTP/1.") => Ok(s),
        _ => Err(Failure::transient(
            Code::Proxy,
            format!(
                "the proxy {proxy} refused CONNECT {target} ({}): allow CONNECT to port {}",
                peer_text(status_line, PEER_TEXT),
                url.port
            ),
        )),
    }
}

/// Explains a failed TLS handshake (`last_error` `tls` says which check
/// failed); errors below TLS are `network`.
fn tls_error(e: io::Error, url: &CpUrl, ca_file: Option<&Path>) -> Failure {
    let Some(err) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) else {
        return Failure::transient(
            Code::Network,
            format!("the TLS handshake with {url} failed: {e}"),
        );
    };
    let trust = match ca_file {
        Some(p) => format!("control_plane.ca_file {}", p.display()),
        None => "the system CA store".into(),
    };
    let message = match err {
        rustls::Error::InvalidCertificate(c) => match c {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => format!(
                "the certificate of {url} has expired (or this host's clock is wrong): renew it, or fix the clock"
            ),
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => format!(
                "the certificate of {url} is not valid yet (or this host's clock is wrong): fix the clock"
            ),
            // BadSignature: an issuer of the same name, but not the one
            // that signed it.
            CertificateError::UnknownIssuer | CertificateError::BadSignature => format!(
                "the certificate of {url} is not signed by a CA in {trust}: set control_plane.ca_file to the CA that signed it (a TLS-inspecting proxy needs its own CA there)"
            ),
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                format!(
                    "the certificate of {url} is not valid for the host {}: check control_plane.url against the certificate's names",
                    url.host
                )
            }
            other => format!("the certificate of {url} was refused: {other:?}"),
        },
        other => format!("the TLS handshake with {url} failed: {other}"),
    };
    Failure::transient(Code::Tls, message)
}

/// Opens TCP (through the proxy if set) and TLS to the control plane,
/// within `limit` for the whole step, so a peer that sends nothing, or one
/// byte at a time, cannot stretch it.
pub async fn open(ep: &Endpoint, limit: Duration) -> Result<Tls, Failure> {
    let config = tls_config(ep.ca_file.as_deref())?;
    let steps = async {
        let tcp = match &ep.proxy {
            Some(p) => connect_via(p, &ep.url).await?,
            None => tcp(&ep.url.host, ep.url.port, &ep.url.to_string()).await?,
        };
        let name = ServerName::try_from(ep.url.host.clone()).map_err(|e| {
            Failure::transient(
                Code::Tls,
                format!("{} is not a TLS server name: {e}", ep.url.host),
            )
        })?;
        TlsConnector::from(config)
            .connect(name, tcp)
            .await
            .map_err(|e| tls_error(e, &ep.url, ep.ca_file.as_deref()))
    };
    match timeout(limit, steps).await {
        Ok(r) => r,
        Err(_) => Err(Failure::transient(
            Code::Network,
            format!("connecting to {} took over {}", ep.url, seconds(limit)),
        )),
    }
}

/// A plain HTTP answer: status, `Retry-After`, body.
#[derive(Debug)]
pub struct Answer {
    /// The status code.
    pub status: u16,
    /// `Retry-After`, if given in seconds.
    pub retry_after: Option<Duration>,
    /// The body (at most 64 KiB).
    pub body: Bytes,
}

/// `POST /v1/enrol` (C10 enrolment rule 6) on `stream`.
pub async fn post_enrol(
    stream: Tls,
    url: &CpUrl,
    token: &str,
    body: Vec<u8>,
    limit: Duration,
) -> Result<Answer, Failure> {
    let net = |m: String| Failure::transient(Code::Network, m);
    let run = async {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|e| net(format!("POST {url}/v1/enrol failed: {e}")))?;
        let driver = tokio::spawn(conn);
        let request = hyper::Request::post("/v1/enrol")
            .header(header::HOST, url.authority(url.explicit_port))
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, application/problem+json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| {
                Failure::transient(
                    Code::TokenInvalid,
                    format!("the enrolment request cannot be built: {e}"),
                )
            })?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|e| net(format!("POST {url}/v1/enrol failed: {e}")))?;
        let status = response.status().as_u16();
        let retry = retry_after(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
        );
        let body = Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        driver.abort();
        Ok(Answer {
            status,
            retry_after: retry,
            body,
        })
    };
    match timeout(limit, run).await {
        Ok(r) => r,
        Err(_) => Err(net(format!(
            "POST {url}/v1/enrol got no complete answer within {}",
            seconds(limit)
        ))),
    }
}

/// A bulk response (C10 "Configuration delivery"): the head and the body
/// to stream. Dropping it closes the connection.
pub struct Bulk {
    /// The status code.
    pub status: u16,
    /// `Retry-After`, if given in seconds.
    pub retry_after: Option<Duration>,
    /// `Content-Range`, if any.
    pub content_range: Option<String>,
    /// `Content-Length`, if any.
    pub content_length: Option<u64>,
    /// The body.
    pub body: hyper::body::Incoming,
    driver: tokio::task::JoinHandle<()>,
}

impl Drop for Bulk {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// `GET <path>` on `stream` with the instance credential (Transport rule
/// 4), optionally from byte `range` on; the head must come within
/// `limit`. The error is a message for `config_result`; every error here
/// is one of the network.
pub async fn get(
    stream: Tls,
    url: &CpUrl,
    path: &str,
    bearer: &str,
    range: Option<u64>,
    limit: Duration,
) -> Result<Bulk, String> {
    let run = async {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|e| format!("GET {url}{path} failed: {e}"))?;
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut request = hyper::Request::get(path)
            .header(header::HOST, url.authority(url.explicit_port))
            .header(header::AUTHORIZATION, bearer)
            .header(
                header::ACCEPT,
                "application/json, application/octet-stream, application/problem+json",
            );
        if let Some(first) = range {
            request = request.header(header::RANGE, format!("bytes={first}-"));
        }
        let request = request
            .body(http_body_util::Empty::<Bytes>::new())
            .map_err(|e| format!("GET {url}{path} cannot be built: {e}"))?;
        let response = match sender.send_request(request).await {
            Ok(r) => r,
            Err(e) => {
                driver.abort();
                return Err(format!("GET {url}{path} failed: {e}"));
            }
        };
        let h = response.headers();
        let text = |name| h.get(name).and_then(|v: &HeaderValue| v.to_str().ok());
        let status = response.status().as_u16();
        let retry_after = retry_after(text(header::RETRY_AFTER));
        let content_range = text(header::CONTENT_RANGE).map(str::to_owned);
        let content_length = text(header::CONTENT_LENGTH).and_then(|v| v.parse().ok());
        Ok(Bulk {
            status,
            retry_after,
            content_range,
            content_length,
            body: response.into_body(),
            driver,
        })
    };
    match timeout(limit, run).await {
        Ok(r) => r,
        Err(_) => Err(format!(
            "GET {url}{path} got no answer within {}",
            seconds(limit)
        )),
    }
}

/// The `detail` of a problem body, cut and cleaned, or `""`.
pub fn problem_detail(body: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("detail").and_then(|d| d.as_str()).map(str::to_owned))
        .map(|d| peer_text(&d, PEER_TEXT))
        .unwrap_or_default()
}

/// The WebSocket upgrade `GET /v1/link` (Transport rules 4 to 6): the
/// credential as bearer token, subprotocol `shrike-link.1`, no `Origin`, no
/// extensions, the 2 MiB message limit; a refusal is a [`Failure`] with the
/// reaction C10 gives its status.
pub async fn upgrade(
    stream: Tls,
    url: &CpUrl,
    bearer: &str,
    limit: Duration,
) -> Result<Ws, Failure> {
    let mut request = format!("wss://{}/v1/link", url.authority(url.explicit_port))
        .into_client_request()
        .map_err(|e| {
            Failure::transient(
                Code::Protocol,
                format!("cannot build the upgrade request: {e}"),
            )
        })?;
    let headers = request.headers_mut();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(bearer).map_err(|_| {
            Failure::transient(
                Code::CredentialRejected,
                "the stored credential is not a valid header".into(),
            )
        })?,
    );
    headers.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(SUBPROTOCOL),
    );
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE));
    // tungstenite logs this request, the credential included, at trace
    // through the `log` crate; shriked has no `log` backend, so it goes
    // nowhere (dev-docs/daemon.md, "States and errors").
    let handshake = tokio_tungstenite::client_async_with_config(request, stream, Some(config));
    match timeout(limit, handshake).await {
        Err(_) => Err(Failure::transient(
            Code::Network,
            format!(
                "the upgrade at {url}/v1/link got no complete answer within {}",
                seconds(limit)
            ),
        )),
        Ok(Ok((ws, _))) => Ok(ws),
        Ok(Err(e)) => Err(upgrade_error(e, url)),
    }
}

/// The reaction to a refused upgrade (C10 "Transport", "`last_error.code`").
fn upgrade_error(e: tokio_tungstenite::tungstenite::Error, url: &CpUrl) -> Failure {
    use tokio_tungstenite::tungstenite::Error as E;
    let response = match e {
        E::Http(r) => r,
        E::Io(e) => {
            return Failure::transient(
                Code::Network,
                format!("the upgrade at {url}/v1/link failed: {e}"),
            );
        }
        other => {
            return Failure::transient(
                Code::Protocol,
                format!(
                    "the upgrade at {url}/v1/link failed: {}",
                    peer_text(&other.to_string(), PEER_TEXT)
                ),
            );
        }
    };
    let status = response.status().as_u16();
    let retry = retry_after(
        response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok()),
    );
    let detail = response
        .body()
        .as_deref()
        .map(problem_detail)
        .unwrap_or_default();
    let said = if detail.is_empty() {
        String::new()
    } else {
        format!(": {detail}")
    };
    let at = format!("{url}/v1/link");
    let fail = |code, message, wait, state| Failure {
        code,
        message,
        wait,
        state,
    };
    match status {
        300..=399 => fail(
            Code::Protocol,
            format!(
                "{at} answered {status}, a redirect, which the daemon never follows: set control_plane.url to the control plane's own address"
            ),
            Wait::Backoff,
            None,
        ),
        400 => fail(
            Code::Protocol,
            format!(
                "{at} answered 400{said}; a proxy in front of the control plane probably drops the Upgrade and Connection headers or speaks only h2 to it: fix the proxy"
            ),
            Wait::Backoff,
            None,
        ),
        401 => fail(
            Code::CredentialRejected,
            format!(
                "{at} rejected this instance's credential (401){said}: enrol it again with a token for this instance; retried hourly"
            ),
            Wait::Hourly,
            Some(State::CredentialRejected),
        ),
        426 => fail(
            Code::UnsupportedLinkVersion,
            format!(
                "{at} does not speak {SUBPROTOCOL} (426){said}: upgrade the control plane; retried hourly"
            ),
            Wait::Hourly,
            Some(State::UnsupportedLinkVersion),
        ),
        429 => fail(
            Code::RateLimited,
            format!(
                "{at} answered 429 after earlier 401 answers from this address{said}; retried after Retry-After"
            ),
            Wait::RetryAfter(retry.unwrap_or(Duration::ZERO)),
            None,
        ),
        503 => fail(
            Code::ControlPlaneError,
            format!("{at} answered 503{said}; retried after Retry-After"),
            Wait::Wide(retry.unwrap_or(Duration::ZERO)),
            None,
        ),
        500..=599 => fail(
            Code::ControlPlaneError,
            format!("{at} answered {status}{said}; retried"),
            Wait::Backoff,
            None,
        ),
        _ => fail(
            Code::Protocol,
            format!("{at} answered {status}{said}"),
            Wait::Backoff,
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::tungstenite::Error as E;
    use tokio_tungstenite::tungstenite::http::Response;

    fn refused(status: u16, retry: Option<&str>, body: &str) -> Failure {
        let mut r = Response::builder().status(status);
        if let Some(v) = retry {
            r = r.header("Retry-After", v);
        }
        let r = r.body(Some(body.as_bytes().to_vec())).unwrap();
        upgrade_error(
            E::Http(Box::new(r)),
            &CpUrl::parse("https://cp.example").unwrap(),
        )
    }

    #[test]
    fn upgrade_refusals() {
        let f = refused(302, None, "");
        assert_eq!(
            (f.code, f.wait, f.state),
            (Code::Protocol, Wait::Backoff, None)
        );
        assert!(
            f.message.contains("302") && f.message.contains("never follows"),
            "{}",
            f.message
        );
        let f = refused(400, None, r#"{"detail":"no Upgrade"}"#);
        assert!(
            f.message.contains(": no Upgrade;") && f.message.contains("proxy"),
            "{}",
            f.message
        );
        for s in [403, 404, 405] {
            assert_eq!(refused(s, None, "").code, Code::Protocol);
        }
        let f = refused(401, None, "");
        assert_eq!(
            (f.code, f.wait, f.state),
            (
                Code::CredentialRejected,
                Wait::Hourly,
                Some(State::CredentialRejected)
            )
        );
        let f = refused(426, None, r#"{"detail":"speaks shrike-link.2"}"#);
        assert_eq!(
            (f.code, f.wait, f.state),
            (
                Code::UnsupportedLinkVersion,
                Wait::Hourly,
                Some(State::UnsupportedLinkVersion)
            )
        );
        assert!(f.message.contains("shrike-link.2"));
        let f = refused(429, Some("9"), "");
        assert_eq!(
            (f.code, f.wait, f.state),
            (
                Code::RateLimited,
                Wait::RetryAfter(Duration::from_secs(9)),
                None
            )
        );
        let f = refused(503, Some("20"), "");
        assert_eq!(
            (f.code, f.wait),
            (Code::ControlPlaneError, Wait::Wide(Duration::from_secs(20)))
        );
        for s in [500, 502, 504] {
            let f = refused(s, None, "");
            assert_eq!((f.code, f.wait), (Code::ControlPlaneError, Wait::Backoff));
        }
        // Peer text in the detail is cleaned.
        let f = refused(500, None, r#"{"detail":"a\u001bb"}"#);
        assert!(f.message.contains("a?b"), "{}", f.message);
    }

    #[test]
    fn tls_config_from_ca_file() {
        let dir = std::env::temp_dir().join(format!("shriked-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.pem");
        std::fs::write(&empty, "").unwrap();
        let e = tls_config(Some(&empty)).unwrap_err();
        assert_eq!(e.code, Code::Tls);
        assert!(e.message.contains("no usable CA"), "{}", e.message);
        let e = tls_config(Some(&dir.join("absent.pem"))).unwrap_err();
        assert!(
            e.message.contains("cannot read control_plane.ca_file"),
            "{}",
            e.message
        );
    }
}
