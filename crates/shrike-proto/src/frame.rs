//! Frame types. Decoded frames borrow their byte strings from the input.

use core::fmt;
use core::net::SocketAddr;

use crate::decode::Reader;

/// A decoded frame header (spec 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    /// Payload length in bytes, at most [`MAX_PAYLOAD_LEN`](crate::MAX_PAYLOAD_LEN).
    pub payload_len: u32,
    /// Frame type.
    pub ty: u8,
    /// Flag bits, as received.
    pub flags: u8,
    /// Stream id; 0 for connection-level frames.
    pub stream_id: u64,
}

impl FrameHeader {
    /// Length of the whole frame on the wire, header included.
    #[must_use]
    pub const fn frame_len(&self) -> usize {
        // payload_len is at most 1 MiB once the header has been validated,
        // and saturation keeps this total for unvalidated values too.
        crate::HEADER_LEN.saturating_add(self.payload_len as usize)
    }

    /// The 16 header bytes, exactly as given: nothing is validated, so tests
    /// can build malformed frames with it. Use [`Frame::header`] for a
    /// validated header, for example to send a REQ_BODY with vectored I/O.
    #[must_use]
    pub fn encode(&self) -> [u8; crate::HEADER_LEN] {
        let mut out = [0u8; crate::HEADER_LEN];
        let (len, rest) = out.split_at_mut(4);
        len.copy_from_slice(&self.payload_len.to_le_bytes());
        if let [ty, flags, _, _, stream @ ..] = rest {
            *ty = self.ty;
            *flags = self.flags;
            stream.copy_from_slice(&self.stream_id.to_le_bytes());
        }
        out
    }
}

/// One frame: the stream it belongs to and its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// Stream id; 0 for connection-level frames.
    pub stream_id: u64,
    /// The payload, by frame type.
    pub payload: Payload<'a>,
}

/// The payload of a frame, by frame type (spec 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload<'a> {
    /// HELLO (0x01), stream 0.
    Hello(Hello<'a>),
    /// HELLO_ACK (0x02), stream 0.
    HelloAck(HelloAck<'a>),
    /// REQ_HEADERS (0x10), non-zero stream.
    ReqHeaders(ReqHeaders<'a>),
    /// REQ_BODY (0x11), non-zero stream.
    ReqBody(ReqBody<'a>),
    /// VERDICT (0x20), non-zero stream.
    Verdict(Verdict<'a>),
    /// ABORT (0x40), non-zero stream. No payload.
    Abort,
    /// PING (0x50), any stream: 8 opaque bytes to be echoed.
    Ping([u8; 8]),
    /// PONG (0x51), any stream: the 8 bytes of the PING it answers.
    Pong([u8; 8]),
    /// ERROR (0x7F), any stream. On stream 0 it is fatal for the connection.
    Error(ErrorFrame<'a>),
    /// A frame of type `0x80` or above. A receiver ignores types it does not
    /// know (spec 5.5).
    Extension {
        /// Frame type, `0x80` to `0xFF`.
        ty: u8,
        /// Flag bits, as received.
        flags: u8,
        /// The whole payload, uninterpreted.
        payload: &'a [u8],
    },
}

impl Payload<'_> {
    /// The frame type number of this payload.
    #[must_use]
    pub const fn frame_type(&self) -> u8 {
        use crate::frame_type as t;
        match self {
            Self::Hello(_) => t::HELLO,
            Self::HelloAck(_) => t::HELLO_ACK,
            Self::ReqHeaders(_) => t::REQ_HEADERS,
            Self::ReqBody(_) => t::REQ_BODY,
            Self::Verdict(_) => t::VERDICT,
            Self::Abort => t::ABORT,
            Self::Ping(_) => t::PING,
            Self::Pong(_) => t::PONG,
            Self::Error(_) => t::ERROR,
            Self::Extension { ty, .. } => *ty,
        }
    }
}

/// HELLO: the first frame a connector sends on a connection.
///
/// Byte strings are opaque: the codec does not require UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hello<'a> {
    /// Highest protocol version the connector speaks. Any value decodes.
    /// The daemon answers with HELLO_ACK carrying the lower of this and its
    /// own highest version, or with ERROR
    /// [`ErrorCode::UNSUPPORTED_VERSION`] if there is no common version.
    pub version: u16,
    /// Connector kind, such as `nginx`.
    pub connector_kind: &'a [u8],
    /// Connector version.
    pub connector_version: &'a [u8],
    /// Web server version.
    pub server_version: &'a [u8],
    /// Process id of the connector's worker process.
    pub pid: u32,
}

/// HELLO_ACK: the daemon's answer to HELLO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelloAck<'a> {
    /// Protocol version both sides speak from now on: the lower of the
    /// HELLO version and the daemon's highest. A connector closes the
    /// connection if it does not speak it.
    pub version: u16,
    /// Daemon version.
    pub daemon_version: &'a [u8],
    /// Instance id of the daemon.
    pub instance_id: &'a [u8],
    /// Most streams the connector may have open at once on this connection.
    /// The daemon sends at least 1; a connector treats 0 as 1.
    pub max_streams: u32,
}

/// A client or peer address. `None` when the socket has no IP address, for
/// example when nginx listens on a Unix socket (family byte 0 on the wire).
///
/// IPv6 flow info and scope id are not carried; they decode as 0 and are
/// ignored when encoding.
pub type Address = Option<SocketAddr>;

/// HTTP version of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpVersion {
    /// HTTP/1.0, wire value 10.
    Http10,
    /// HTTP/1.1, wire value 11.
    Http11,
    /// HTTP/2, wire value 20.
    Http2,
    /// HTTP/3, wire value 30.
    Http3,
}

impl HttpVersion {
    /// The wire value: 10, 11, 20 or 30.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Http10 => 10,
            Self::Http11 => 11,
            Self::Http2 => 20,
            Self::Http3 => 30,
        }
    }

    /// The version for a wire value, or `None` for any other value.
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            10 => Some(Self::Http10),
            11 => Some(Self::Http11),
            20 => Some(Self::Http2),
            30 => Some(Self::Http3),
            _ => None,
        }
    }
}

/// REQ_HEADERS: the request line, addresses and headers of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReqHeaders<'a> {
    /// Flag bit 0: the request has no body.
    pub no_body: bool,
    /// Flag bit 1: the client connection uses TLS.
    pub tls: bool,
    /// Site name.
    pub site: &'a [u8],
    /// Address of the socket peer (the connection nginx accepted).
    pub peer: Address,
    /// Client address after the web server's real-IP processing.
    pub client: Address,
    /// Port the request arrived on.
    pub server_port: u16,
    /// HTTP version.
    pub http_version: HttpVersion,
    /// Method, such as `GET`.
    pub method: &'a [u8],
    /// Request target as received, such as `/search?q=1`.
    pub target: &'a [u8],
    /// Content length, or `None` if unknown (-1 on the wire).
    pub content_length: Option<u64>,
    /// Header fields in the order received.
    pub headers: Headers<'a>,
}

/// The header fields of a REQ_HEADERS frame.
///
/// A decoded value was fully validated by the decoder, so iterating it
/// cannot fail. To encode, build one from pairs with
/// [`Headers::from_pairs`].
#[derive(Clone, Copy)]
pub struct Headers<'a> {
    repr: Repr<'a>,
}

#[derive(Clone, Copy)]
enum Repr<'a> {
    /// Validated wire bytes: `count` headers, nothing else.
    Wire { count: u16, bytes: &'a [u8] },
    /// Pairs given by the caller.
    Pairs(&'a [(&'a [u8], &'a [u8])]),
}

impl<'a> Headers<'a> {
    /// Headers from `(name, value)` pairs, for encoding.
    #[must_use]
    pub const fn from_pairs(pairs: &'a [(&'a [u8], &'a [u8])]) -> Self {
        Self {
            repr: Repr::Pairs(pairs),
        }
    }

    /// Headers over wire bytes that the decoder validated: exactly `count`
    /// headers and nothing else.
    pub(crate) const fn from_wire(count: u16, bytes: &'a [u8]) -> Self {
        Self {
            repr: Repr::Wire { count, bytes },
        }
    }

    /// Number of headers.
    #[must_use]
    pub const fn len(&self) -> usize {
        match self.repr {
            Repr::Wire { count, .. } => count as usize,
            Repr::Pairs(p) => p.len(),
        }
    }

    /// True if there are no headers.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The headers as `(name, value)` pairs, in order.
    #[must_use]
    pub fn iter(&self) -> HeaderIter<'a> {
        match self.repr {
            Repr::Wire { count, bytes } => HeaderIter {
                inner: IterRepr::Wire {
                    left: count,
                    reader: Reader::new(bytes),
                },
            },
            Repr::Pairs(p) => HeaderIter {
                inner: IterRepr::Pairs(p.iter()),
            },
        }
    }
}

impl Default for Headers<'_> {
    fn default() -> Self {
        Self::from_pairs(&[])
    }
}

impl<'a> IntoIterator for Headers<'a> {
    type Item = (&'a [u8], &'a [u8]);
    type IntoIter = HeaderIter<'a>;
    fn into_iter(self) -> HeaderIter<'a> {
        self.iter()
    }
}

impl<'a> IntoIterator for &Headers<'a> {
    type Item = (&'a [u8], &'a [u8]);
    type IntoIter = HeaderIter<'a>;
    fn into_iter(self) -> HeaderIter<'a> {
        self.iter()
    }
}

impl PartialEq for Headers<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for Headers<'_> {}

impl fmt::Debug for Headers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// Iterator over header `(name, value)` pairs.
#[derive(Clone)]
pub struct HeaderIter<'a> {
    inner: IterRepr<'a>,
}

#[derive(Clone)]
enum IterRepr<'a> {
    Wire { left: u16, reader: Reader<'a> },
    Pairs(core::slice::Iter<'a, (&'a [u8], &'a [u8])>),
}

impl<'a> Iterator for HeaderIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            IterRepr::Wire { left, reader } => {
                *left = left.checked_sub(1)?;
                // The decoder validated these bytes, so the reads succeed.
                // If they ever did not, the iterator ends instead of
                // panicking.
                match (reader.str16(), reader.str32()) {
                    (Ok(name), Ok(value)) => Some((name, value)),
                    _ => {
                        *left = 0;
                        None
                    }
                }
            }
            IterRepr::Pairs(it) => it.next().copied(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = match &self.inner {
            IterRepr::Wire { left, .. } => usize::from(*left),
            IterRepr::Pairs(it) => it.len(),
        };
        (n, Some(n))
    }
}

impl ExactSizeIterator for HeaderIter<'_> {}

/// REQ_BODY: a piece of the request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReqBody<'a> {
    /// Flag bit 0: the last body frame of the stream.
    pub last: bool,
    /// Flag bit 1: the connector stopped at the body limit and more body
    /// exists.
    pub truncated: bool,
    /// Body bytes, at most [`MAX_BODY_LEN`](crate::MAX_BODY_LEN).
    pub data: &'a [u8],
}

/// A VERDICT action (spec 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// 0: let the request through.
    Allow,
    /// 1: block the request with the verdict's status (see
    /// [`Verdict::block_status`]).
    Block,
    /// 2: send the body up to the verdict's body limit.
    NeedBody,
    /// 3: reserved for deceptive responses (spec 15.9). A connector that
    /// does not implement it treats it as [`Action::Block`].
    Deceive,
    /// Any other value. A connector MUST treat it as [`Action::Block`] with
    /// the verdict's status (spec 5.3), using [`Verdict::block_status`].
    /// Never holds 0 to 3 when decoded.
    Unknown(u8),
}

impl Action {
    /// The wire value.
    #[must_use]
    pub const fn to_u8(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Block => 1,
            Self::NeedBody => 2,
            Self::Deceive => 3,
            Self::Unknown(v) => v,
        }
    }

    /// The action for a wire value.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Allow,
            1 => Self::Block,
            2 => Self::NeedBody,
            3 => Self::Deceive,
            v => Self::Unknown(v),
        }
    }
}

/// VERDICT: the daemon's decision for a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict<'a> {
    /// The action.
    pub action: Action,
    /// HTTP status for BLOCK (and for actions treated as BLOCK): 400 to 599
    /// except 444. The sender puts 0 for ALLOW and NEED_BODY; receivers
    /// ignore it there. Any value decodes; a connector blocks with
    /// [`Verdict::block_status`], which falls back to 403.
    pub status: u16,
    /// Transaction id: the 16 bytes of the transaction's ULID, most
    /// significant byte first.
    pub id: [u8; 16],
    /// Score, 0 to 100.
    pub score: u8,
    /// Reason, short and machine-readable.
    pub reason: &'a [u8],
    /// Body limit in bytes for NEED_BODY. The sender puts 0 for other
    /// actions; receivers ignore it there.
    pub body_limit: u32,
}

impl Verdict<'_> {
    /// Status a connector uses when it blocks without an explicit valid
    /// status (C2).
    pub const FALLBACK_BLOCK_STATUS: u16 = 403;

    /// Whether `status` may be sent with BLOCK: 400 to 599, except 444,
    /// which nginx treats as "close without a response". The encoder
    /// refuses BLOCK and DECEIVE with any other status; the decoder accepts
    /// it.
    #[must_use]
    pub const fn is_block_status(status: u16) -> bool {
        matches!(status, 400..=599) && status != 444
    }

    /// The status a connector answers with when it blocks on this verdict
    /// (BLOCK, or an action it treats as BLOCK): the verdict's status if it
    /// is a valid block status, otherwise 403.
    #[must_use]
    pub const fn block_status(&self) -> u16 {
        if Self::is_block_status(self.status) {
            self.status
        } else {
            Self::FALLBACK_BLOCK_STATUS
        }
    }
}

/// An ERROR code (u16). Codes not listed here are treated like any error:
/// fatal for the stream, or for the connection on stream 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ErrorCode(pub u16);

impl ErrorCode {
    /// 1: a malformed or unexpected frame.
    pub const PROTOCOL_ERROR: Self = Self(1);
    /// 2: the HELLO protocol version is not supported.
    pub const UNSUPPORTED_VERSION: Self = Self(2);
    /// 3: the daemon is over its stream limit or shedding load.
    pub const OVERLOADED: Self = Self(3);
    /// 4: the daemon failed internally while handling the stream.
    pub const INTERNAL: Self = Self(4);
    /// 5: the answer to a new stream while the daemon is stopping
    /// gracefully. Per stream only; the daemon closes the connection once
    /// the streams in flight have their verdicts.
    pub const SHUTTING_DOWN: Self = Self(5);

    /// The protocol name of a known code, such as `OVERLOADED`.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            1 => Some("PROTOCOL_ERROR"),
            2 => Some("UNSUPPORTED_VERSION"),
            3 => Some("OVERLOADED"),
            4 => Some("INTERNAL"),
            5 => Some("SHUTTING_DOWN"),
            _ => None,
        }
    }
}

/// ERROR: a stream or connection failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorFrame<'a> {
    /// Error code.
    pub code: ErrorCode,
    /// Human-readable message, for logs.
    pub message: &'a [u8],
}
