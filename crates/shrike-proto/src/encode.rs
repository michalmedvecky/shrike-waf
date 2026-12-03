//! Encoding into a caller's buffer.
//!
//! One function writes each payload into a [`Sink`]. It runs twice: once into
//! a counter to validate the frame and learn its length, once into the
//! output buffer. The two passes cannot disagree about the layout.

use core::net::SocketAddr;

use crate::decode::stream_id_allowed;
use crate::error::EncodeError;
use crate::frame::{Action, Address, Frame, Payload, ReqHeaders};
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
        let len = self.encoded_len()?;
        let payload_len = u32::try_from(len.saturating_sub(HEADER_LEN))
            .map_err(|_| EncodeError::PayloadTooLarge)?;
        let out = buf
            .get_mut(..len)
            .ok_or(EncodeError::BufferTooSmall { needed: len })?;
        let mut w = Writer {
            buf: out,
            overflow: false,
        };
        w.put(&payload_len.to_le_bytes());
        w.put(&[self.payload.frame_type(), self.flags(), 0, 0]);
        w.put(&self.stream_id.to_le_bytes());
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
