//! Encoding into a caller's buffer.
//!
//! One function writes each payload into a [`Sink`]. It runs twice: once into
//! a counter to validate the frame and learn its length, once into the
//! output buffer. The two passes cannot disagree about the layout.

use core::net::SocketAddr;

use crate::decode::stream_id_allowed;
use crate::error::EncodeError;
use crate::frame::{Action, Address, Frame, FrameHeader, Headers, Payload, ReqHeaders, Verdict};
use crate::{HEADER_LEN, MAGIC, MAX_BODY_LEN, MAX_PAYLOAD_LEN, MAX_SCORE, flags, frame_type as t};

trait Sink {
    fn put(&mut self, bytes: &[u8]);
}

/// Counts bytes. Saturates, so an absurd length still fails the 1 MiB check.
struct Counter(usize);

impl Sink for Counter {
    fn put(&mut self, bytes: &[u8]) {
        self.0 = self.0.saturating_add(bytes.len());
    }
}

/// Writes into a slice that the counting pass proved large enough. If a
/// write ever did not fit, `overflow` is set and encoding fails instead of
/// panicking.
struct Writer<'b> {
    buf: &'b mut [u8],
    overflow: bool,
}

impl Sink for Writer<'_> {
    fn put(&mut self, bytes: &[u8]) {
        let buf = core::mem::take(&mut self.buf);
        match buf.split_at_mut_checked(bytes.len()) {
            Some((dst, rest)) => {
                dst.copy_from_slice(bytes);
                self.buf = rest;
            }
            None => self.overflow = true,
        }
    }
}

impl Frame<'_> {
    /// Length of the encoded frame, header included.
    ///
    /// # Errors
    ///
    /// The same validation errors as [`Frame::encode`], except
    /// [`EncodeError::BufferTooSmall`].
    pub fn encoded_len(&self) -> Result<usize, EncodeError> {
        let mut c = Counter(0);
        self.write_payload(&mut c)?;
        if c.0 > MAX_PAYLOAD_LEN {
            return Err(EncodeError::PayloadTooLarge);
        }
        Ok(HEADER_LEN.saturating_add(c.0))
    }

    /// The validated header of this frame.
    ///
    /// With [`FrameHeader::encode`] this lets a sender write a frame with
    /// vectored I/O instead of copying the payload: for REQ_BODY, send the
    /// 16 header bytes followed by the body slice.
    ///
    /// # Errors
    ///
    /// The same validation errors as [`Frame::encode`], except
    /// [`EncodeError::BufferTooSmall`].
    pub fn header(&self) -> Result<FrameHeader, EncodeError> {
        let len = self.encoded_len()?;
        let payload_len = u32::try_from(len.saturating_sub(HEADER_LEN))
            .map_err(|_| EncodeError::PayloadTooLarge)?;
        Ok(FrameHeader {
            payload_len,
            ty: self.payload.frame_type(),
            flags: self.flags(),
            stream_id: self.stream_id,
        })
    }

    /// Encodes the frame into the front of `buf` and returns its length.
    ///
    /// The frame is validated first, so that everything this function
    /// encodes decodes again to an equal frame.
    ///
    /// # Errors
    ///
    /// [`EncodeError::BufferTooSmall`] with the length needed if `buf` is too
    /// short, or a validation error if the frame breaks a protocol limit.
    pub fn encode(&self, buf: &mut [u8]) -> Result<usize, EncodeError> {
        let header = self.header()?;
        let len = header.frame_len();
        let out = buf
            .get_mut(..len)
            .ok_or(EncodeError::BufferTooSmall { needed: len })?;
        let mut w = Writer {
            buf: out,
            overflow: false,
        };
        w.put(&header.encode());
        self.write_payload(&mut w)?;
        if w.overflow || !w.buf.is_empty() {
            // Unreachable: both passes run the same code.
            return Err(EncodeError::BufferTooSmall { needed: len });
        }
        Ok(len)
    }

    fn flags(&self) -> u8 {
        let bit = |on: bool, b: u8| if on { b } else { 0 };
        match &self.payload {
            Payload::ReqHeaders(h) => bit(h.no_body, flags::NO_BODY) | bit(h.tls, flags::TLS),
            Payload::ReqBody(b) => bit(b.last, flags::LAST) | bit(b.truncated, flags::TRUNCATED),
            Payload::Extension { flags, .. } => *flags,
            _ => 0,
        }
    }

    fn write_payload<S: Sink>(&self, s: &mut S) -> Result<(), EncodeError> {
        let ty = self.payload.frame_type();
        if let Payload::Extension { ty, .. } = self.payload
            && ty < t::EXTENSION_MIN
        {
            return Err(EncodeError::InvalidExtensionType);
        }
        if !stream_id_allowed(ty, self.stream_id) {
            return Err(EncodeError::InvalidStreamId);
        }
        match &self.payload {
            Payload::Hello(h) => {
                s.put(&MAGIC);
                s.put(&h.version.to_le_bytes());
                str16(s, h.connector_kind)?;
                str16(s, h.connector_version)?;
                str16(s, h.server_version)?;
                s.put(&h.pid.to_le_bytes());
            }
            Payload::HelloAck(a) => {
                s.put(&a.version.to_le_bytes());
                str16(s, a.daemon_version)?;
                str16(s, a.instance_id)?;
                s.put(&a.max_streams.to_le_bytes());
            }
            Payload::ReqHeaders(h) => req_headers(s, h)?,
            Payload::ReqBody(b) => {
                if b.data.len() > MAX_BODY_LEN {
                    return Err(EncodeError::BodyTooLarge);
                }
                s.put(b.data);
            }
            Payload::Verdict(v) => {
                if let Action::Unknown(n) = v.action
                    && !matches!(Action::from_u8(n), Action::Unknown(_))
                {
                    return Err(EncodeError::NonCanonicalAction);
                }
                if v.score > MAX_SCORE {
                    return Err(EncodeError::ScoreOutOfRange);
                }
                if matches!(v.action, Action::Block | Action::Deceive)
                    && !Verdict::is_block_status(v.status)
                {
                    return Err(EncodeError::BadBlockStatus);
                }
                s.put(&[v.action.to_u8()]);
                s.put(&v.status.to_le_bytes());
                s.put(&v.id);
                s.put(&[v.score]);
                str16(s, v.reason)?;
                s.put(&v.body_limit.to_le_bytes());
            }
            Payload::Abort => {}
            Payload::Ping(d) | Payload::Pong(d) => s.put(d),
            Payload::Error(e) => {
                s.put(&e.code.0.to_le_bytes());
                str16(s, e.message)?;
            }
            Payload::Extension { payload, .. } => s.put(payload),
        }
        Ok(())
    }
}

fn req_headers<S: Sink>(s: &mut S, h: &ReqHeaders<'_>) -> Result<(), EncodeError> {
    let content_length = match h.content_length {
        None => -1,
        Some(n) => i64::try_from(n).map_err(|_| EncodeError::BadContentLength)?,
    };
    let count = u16::try_from(h.headers.len()).map_err(|_| EncodeError::TooManyHeaders)?;
    str16(s, h.site)?;
    address(s, h.peer);
    address(s, h.client);
    s.put(&h.server_port.to_le_bytes());
    s.put(&[h.http_version.to_u8()]);
    str16(s, h.method)?;
    str32(s, h.target)?;
    s.put(&content_length.to_le_bytes());
    s.put(&count.to_le_bytes());
    for (name, value) in &h.headers {
        str16(s, name)?;
        str32(s, value)?;
    }
    Ok(())
}

fn str16<S: Sink>(s: &mut S, b: &[u8]) -> Result<(), EncodeError> {
    let n = u16::try_from(b.len()).map_err(|_| EncodeError::StringTooLong)?;
    s.put(&n.to_le_bytes());
    s.put(b);
    Ok(())
}

fn str32<S: Sink>(s: &mut S, b: &[u8]) -> Result<(), EncodeError> {
    let n = u32::try_from(b.len()).map_err(|_| EncodeError::StringTooLong)?;
    s.put(&n.to_le_bytes());
    s.put(b);
    Ok(())
}

fn address<S: Sink>(s: &mut S, a: Address) {
    match a {
        None => s.put(&[0]),
        Some(SocketAddr::V4(v4)) => {
            s.put(&[4]);
            s.put(&v4.ip().octets());
            s.put(&v4.port().to_le_bytes());
        }
        Some(SocketAddr::V6(v6)) => {
            s.put(&[6]);
            s.put(&v6.ip().octets());
            s.put(&v6.port().to_le_bytes());
        }
    }
}

/// Writes a REQ_HEADERS frame header by header, without first collecting
/// the headers into a slice (for example straight from nginx's header
/// list).
///
/// [`new`](Self::new) writes the frame header and the fixed fields, then
/// [`push`](Self::push) appends one header at a time, and
/// [`finish`](Self::finish) fills in the header count and the payload
/// length. The bytes are not a frame until `finish`: before it, the length
/// field holds `u32::MAX`, so a receiver rejects them.
///
/// ```
/// use shrike_proto::{Headers, HttpVersion, Payload, ReqHeaders, ReqHeadersEncoder, decode_frame};
///
/// let req = ReqHeaders {
///     no_body: true,
///     tls: false,
///     site: b"default",
///     peer: None,
///     client: None,
///     server_port: 80,
///     http_version: HttpVersion::Http11,
///     method: b"GET",
///     target: b"/",
///     content_length: None,
///     headers: Headers::default(),
/// };
/// let mut buf = [0u8; 256];
/// let mut enc = ReqHeadersEncoder::new(&mut buf, 1, &req)?;
/// enc.push(b"host", b"example.com")?;
/// enc.push(b"accept", b"*/*")?;
/// let len = enc.finish();
///
/// let (frame, _) = decode_frame(&buf[..len]).unwrap();
/// let Payload::ReqHeaders(h) = frame.payload else { panic!() };
/// assert_eq!(h.headers.len(), 2);
/// # Ok::<(), shrike_proto::EncodeError>(())
/// ```
#[derive(Debug)]
pub struct ReqHeadersEncoder<'b> {
    buf: &'b mut [u8],
    len: usize,
    count_at: usize,
    count: u16,
}

impl<'b> ReqHeadersEncoder<'b> {
    /// Starts a REQ_HEADERS frame in `buf`: the frame header, the fixed
    /// fields of `req`, then the headers already in `req.headers` (usually
    /// none).
    ///
    /// # Errors
    ///
    /// As [`Frame::encode`].
    pub fn new(
        buf: &'b mut [u8],
        stream_id: u64,
        req: &ReqHeaders<'_>,
    ) -> Result<Self, EncodeError> {
        let fixed = Frame {
            stream_id,
            payload: Payload::ReqHeaders(ReqHeaders {
                headers: Headers::default(),
                ..*req
            }),
        };
        let len = fixed.encode(buf)?;
        // Until finish() the length field says u32::MAX, which every
        // receiver rejects at once: unfinished bytes, sent by mistake, can
        // never decode as a frame with client-supplied header bytes after it.
        if let Some(dst) = buf.get_mut(..4) {
            dst.copy_from_slice(&u32::MAX.to_le_bytes());
        }
        // The header count (u16) is the last fixed field.
        let count_at = len.saturating_sub(2);
        let mut enc = Self {
            buf,
            len,
            count_at,
            count: 0,
        };
        for (name, value) in &req.headers {
            enc.push(name, value)?;
        }
        Ok(enc)
    }

    /// Appends one header. On error nothing is written and the encoder is
    /// unchanged, so the caller can still [`finish`](Self::finish) with the
    /// headers pushed so far.
    ///
    /// # Errors
    ///
    /// [`EncodeError::TooManyHeaders`] after 65535 headers,
    /// [`EncodeError::StringTooLong`] for a name over 65535 bytes,
    /// [`EncodeError::PayloadTooLarge`] past 1 MiB of payload, or
    /// [`EncodeError::BufferTooSmall`] with the length the frame needs so
    /// far.
    pub fn push(&mut self, name: &[u8], value: &[u8]) -> Result<(), EncodeError> {
        let count = self
            .count
            .checked_add(1)
            .ok_or(EncodeError::TooManyHeaders)?;
        let name_len = u16::try_from(name.len()).map_err(|_| EncodeError::StringTooLong)?;
        let value_len = u32::try_from(value.len()).map_err(|_| EncodeError::StringTooLong)?;
        let end = self
            .len
            .saturating_add(6)
            .saturating_add(name.len())
            .saturating_add(value.len());
        if end.saturating_sub(HEADER_LEN) > MAX_PAYLOAD_LEN {
            return Err(EncodeError::PayloadTooLarge);
        }
        let dst = self
            .buf
            .get_mut(self.len..end)
            .ok_or(EncodeError::BufferTooSmall { needed: end })?;
        let mut w = Writer {
            buf: dst,
            overflow: false,
        };
        w.put(&name_len.to_le_bytes());
        w.put(name);
        w.put(&value_len.to_le_bytes());
        w.put(value);
        self.len = end;
        self.count = count;
        Ok(())
    }

    /// Bytes written so far. They are not a frame until
    /// [`finish`](Self::finish).
    #[must_use]
    pub const fn written(&self) -> usize {
        self.len
    }

    /// Headers pushed so far.
    #[must_use]
    pub const fn header_count(&self) -> u16 {
        self.count
    }

    /// Fills in the header count and the payload length, and returns the
    /// length of the finished frame.
    #[must_use]
    pub fn finish(self) -> usize {
        // `new` and `push` keep both fields inside the written bytes and
        // the payload within 1 MiB, so these writes always happen.
        if let Some(dst) = self
            .buf
            .get_mut(self.count_at..self.count_at.saturating_add(2))
        {
            dst.copy_from_slice(&self.count.to_le_bytes());
        }
        let payload_len = u32::try_from(self.len.saturating_sub(HEADER_LEN)).unwrap_or(u32::MAX);
        if let Some(dst) = self.buf.get_mut(..4) {
            dst.copy_from_slice(&payload_len.to_le_bytes());
        }
        self.len
    }
}
