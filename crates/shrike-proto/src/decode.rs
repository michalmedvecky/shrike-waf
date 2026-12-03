//! Decoding: header validation first, then the payload, without copying.

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::error::DecodeError;
use crate::frame::{
    Action, Address, ErrorCode, ErrorFrame, Frame, FrameHeader, Headers, Hello, HelloAck,
    HttpVersion, Payload, ReqBody, ReqHeaders, Verdict,
};
use crate::{HEADER_LEN, MAGIC, MAX_BODY_LEN, MAX_PAYLOAD_LEN, MAX_SCORE, flags, frame_type as t};

/// Result of [`decode`] on a buffer that may hold a partial frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoded<'a> {
    /// A whole frame was decoded from the front of the buffer.
    Complete {
        /// The frame, borrowing from the buffer.
        frame: Frame<'a>,
        /// Bytes the frame occupies; the next frame starts there.
        len: usize,
    },
    /// The buffer holds part of a frame. Read at least `needed` more bytes
    /// and call [`decode`] again. Before the 16-byte header is complete,
    /// `needed` counts only the missing header bytes; after it, the missing
    /// bytes of the whole frame. It is never 0.
    Incomplete {
        /// Additional bytes needed.
        needed: usize,
    },
}

/// Decodes one frame from the front of `buf`, which may hold a partial
/// frame, a whole frame, or more than one frame.
///
/// The header is validated as soon as its 16 bytes are present, before the
/// payload is needed, so a reader never buffers more than
/// [`MAX_FRAME_LEN`](crate::MAX_FRAME_LEN) bytes for one frame. Header
/// checks run in this order: payload length, reserved bytes, frame type,
/// stream id, then the REQ_BODY length.
///
/// # Errors
///
/// Any [`DecodeError`] except [`DecodeError::Truncated`]. After an error the
/// byte stream cannot be resynchronised; close the connection.
pub fn decode(buf: &[u8]) -> Result<Decoded<'_>, DecodeError> {
    let Some((head, rest)) = buf.split_first_chunk::<HEADER_LEN>() else {
        return Ok(Decoded::Incomplete {
            needed: HEADER_LEN.saturating_sub(buf.len()),
        });
    };
    let header = parse_header(head)?;
    // The header check bounds payload_len by MAX_PAYLOAD_LEN.
    let payload_len = header.payload_len as usize;
    let Some(payload) = rest.get(..payload_len) else {
        return Ok(Decoded::Incomplete {
            needed: payload_len.saturating_sub(rest.len()),
        });
    };
    let payload = decode_payload(&header, payload)?;
    Ok(Decoded::Complete {
        frame: Frame {
            stream_id: header.stream_id,
            payload,
        },
        len: header.frame_len(),
    })
}

/// Decodes one frame from the front of `buf`, which must hold the whole
/// frame. Returns the frame and the number of bytes it occupies.
///
/// # Errors
///
/// [`DecodeError::Truncated`] where [`decode`] would return
/// [`Decoded::Incomplete`]; otherwise as [`decode`]. A truncated buffer that
/// holds a complete but invalid header reports the header's error.
pub fn decode_frame(buf: &[u8]) -> Result<(Frame<'_>, usize), DecodeError> {
    match decode(buf)? {
        Decoded::Complete { frame, len } => Ok((frame, len)),
        Decoded::Incomplete { .. } => Err(DecodeError::Truncated),
    }
}

/// Decodes and validates the 16-byte header at the front of `buf`.
///
/// # Errors
///
/// [`DecodeError::Truncated`] if `buf` is shorter than 16 bytes, otherwise
/// the header errors listed on [`decode`].
pub fn decode_header(buf: &[u8]) -> Result<FrameHeader, DecodeError> {
    let (head, _) = buf
        .split_first_chunk::<HEADER_LEN>()
        .ok_or(DecodeError::Truncated)?;
    parse_header(head)
}

fn parse_header(head: &[u8; HEADER_LEN]) -> Result<FrameHeader, DecodeError> {
    let [l0, l1, l2, l3, ty, flags, r0, r1, s @ ..] = *head;
    let payload_len = u32::from_le_bytes([l0, l1, l2, l3]);
    let stream_id = u64::from_le_bytes(s);
    if usize::try_from(payload_len).map_or(true, |n| n > MAX_PAYLOAD_LEN) {
        return Err(DecodeError::PayloadTooLarge);
    }
    if r0 != 0 || r1 != 0 {
        return Err(DecodeError::ReservedNotZero);
    }
    match ty {
        t::RESP_HEADERS | t::RESP_BODY => return Err(DecodeError::ReservedType),
        t::HELLO
        | t::HELLO_ACK
        | t::REQ_HEADERS
        | t::REQ_BODY
        | t::VERDICT
        | t::ABORT
        | t::PING
        | t::PONG
        | t::ERROR => {}
        _ if ty >= t::EXTENSION_MIN => {}
        _ => return Err(DecodeError::UnknownType),
    }
    if !stream_id_allowed(ty, stream_id) {
        return Err(DecodeError::InvalidStreamId);
    }
    if ty == t::REQ_BODY && usize::try_from(payload_len).map_or(true, |n| n > MAX_BODY_LEN) {
        return Err(DecodeError::BodyTooLarge);
    }
    Ok(FrameHeader {
        payload_len,
        ty,
        flags,
        stream_id,
    })
}

/// Whether a frame of type `ty` may use `stream_id` (codec rule, not the
/// session rules of spec 5.4).
pub(crate) const fn stream_id_allowed(ty: u8, stream_id: u64) -> bool {
    match ty {
        t::HELLO | t::HELLO_ACK => stream_id == 0,
        t::REQ_HEADERS | t::REQ_BODY | t::VERDICT | t::ABORT => stream_id != 0,
        _ => true,
    }
}

fn decode_payload<'a>(h: &FrameHeader, payload: &'a [u8]) -> Result<Payload<'a>, DecodeError> {
    let mut r = Reader::new(payload);
    let p = match h.ty {
        t::HELLO => {
            if r.array::<4>()? != MAGIC {
                return Err(DecodeError::BadMagic);
            }
            Payload::Hello(Hello {
                version: r.u16()?,
                connector_kind: r.str16()?,
                connector_version: r.str16()?,
                server_version: r.str16()?,
                pid: r.u32()?,
            })
        }
        t::HELLO_ACK => Payload::HelloAck(HelloAck {
            version: r.u16()?,
            daemon_version: r.str16()?,
            instance_id: r.str16()?,
            max_streams: r.u32()?,
        }),
        t::REQ_HEADERS => Payload::ReqHeaders(req_headers(h.flags, &mut r)?),
        t::REQ_BODY => Payload::ReqBody(ReqBody {
            last: h.flags & flags::LAST != 0,
            truncated: h.flags & flags::TRUNCATED != 0,
            data: payload,
        }),
        t::VERDICT => {
            let action = Action::from_u8(r.u8()?);
            let status = r.u16()?;
            let id = r.array::<16>()?;
            let score = r.u8()?;
            if score > MAX_SCORE {
                return Err(DecodeError::ScoreOutOfRange);
            }
            Payload::Verdict(Verdict {
                action,
                status,
                id,
                score,
                reason: r.str16()?,
                body_limit: r.u32()?,
            })
        }
        t::ABORT => Payload::Abort,
        t::PING => Payload::Ping(r.array()?),
        t::PONG => Payload::Pong(r.array()?),
        t::ERROR => Payload::Error(ErrorFrame {
            code: ErrorCode(r.u16()?),
            message: r.str16()?,
        }),
        // parse_header let through only the types above and extensions.
        ty => Payload::Extension {
            ty,
            flags: h.flags,
            payload,
        },
    };
    // Anything left in `r` is trailing bytes, ignored (spec 5.5).
    Ok(p)
}

fn req_headers<'a>(fl: u8, r: &mut Reader<'a>) -> Result<ReqHeaders<'a>, DecodeError> {
    let site = r.str16()?;
    let peer = r.address()?;
    let client = r.address()?;
    let server_port = r.u16()?;
    let http_version = HttpVersion::from_u8(r.u8()?).ok_or(DecodeError::BadHttpVersion)?;
    let method = r.str16()?;
    let target = r.str32()?;
    let content_length = match r.i64()? {
        -1 => None,
        n => Some(u64::try_from(n).map_err(|_| DecodeError::BadContentLength)?),
    };
    let count = r.u16()?;
    // Validate every header now so that the iterator cannot fail later.
    let start = r.remaining();
    for _ in 0..count {
        r.str16()?;
        r.str32()?;
    }
    let used = start.len().saturating_sub(r.remaining().len());
    let bytes = start.get(..used).ok_or(DecodeError::ShortPayload)?;
    Ok(ReqHeaders {
        no_body: fl & flags::NO_BODY != 0,
        tls: fl & flags::TLS != 0,
        site,
        peer,
        client,
        server_port,
        http_version,
        method,
        target,
        content_length,
        headers: Headers::from_wire(count, bytes),
    })
}

/// A cursor over a payload. Every read is bounds-checked and fails with
/// [`DecodeError::ShortPayload`] past the end.
#[derive(Clone)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    const fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let (a, b) = self
            .buf
            .split_at_checked(n)
            .ok_or(DecodeError::ShortPayload)?;
        self.buf = b;
        Ok(a)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let (a, b) = self
            .buf
            .split_first_chunk::<N>()
            .ok_or(DecodeError::ShortPayload)?;
        self.buf = b;
        Ok(*a)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        let [b] = self.array()?;
        Ok(b)
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        self.array().map(u32::from_le_bytes)
    }

    fn i64(&mut self) -> Result<i64, DecodeError> {
        self.array().map(i64::from_le_bytes)
    }

    pub(crate) fn str16(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.u16()?;
        self.bytes(usize::from(n))
    }

    pub(crate) fn str32(&mut self) -> Result<&'a [u8], DecodeError> {
        let n = self.u32()?;
        let n = usize::try_from(n).map_err(|_| DecodeError::ShortPayload)?;
        self.bytes(n)
    }

    fn address(&mut self) -> Result<Address, DecodeError> {
        match self.u8()? {
            0 => Ok(None),
            4 => {
                let ip = Ipv4Addr::from(self.array::<4>()?);
                let port = self.u16()?;
                Ok(Some(SocketAddr::V4(SocketAddrV4::new(ip, port))))
            }
            6 => {
                let ip = Ipv6Addr::from(self.array::<16>()?);
                let port = self.u16()?;
                Ok(Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0))))
            }
            _ => Err(DecodeError::BadAddressFamily),
        }
    }
}
