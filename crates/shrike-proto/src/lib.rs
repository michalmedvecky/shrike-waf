//! Connector protocol codec, version 1 (spec section 5).
//!
//! The crate builds without the standard library and without `alloc`, so
//! that it can be linked into web server modules. It has no dependencies.
//!
//! - [`decode`] reads one frame from the front of a buffer that may hold a
//!   partial frame and says how many more bytes it needs. [`decode_frame`]
//!   is the same for a buffer that must hold the whole frame.
//! - Decoded frames borrow from the input buffer ([`Frame`]); nothing is
//!   copied and nothing is allocated.
//! - [`Frame::encode`] writes a frame into a caller's `&mut [u8]`.
//!   [`ReqHeadersEncoder`] writes a REQ_HEADERS frame one header at a time,
//!   and [`Frame::header`] with [`FrameHeader::encode`] gives the 16 header
//!   bytes alone, for vectored writes.
//!
//! The codec checks everything a single frame can get wrong: lengths, the
//! reserved header bytes, frame types, field values, and which stream ids a
//! frame type may use. It does not check the session: who may send which
//! frame, increasing stream ids and the stream lifecycle (spec 5.4) belong
//! to the daemon and the connector.
//!
//! # Forward compatibility (spec 5.5)
//!
//! - Frame types `0x80` and above decode to [`Payload::Extension`]; a
//!   receiver that does not know the type ignores the frame.
//! - Bytes after the known fields of a payload are ignored.
//! - Flag bits a frame type does not define are ignored. They are not kept,
//!   so re-encoding such a frame clears them.
//! - VERDICT actions other than 0 to 3 decode to [`Action::Unknown`]; a
//!   connector treats them as BLOCK (spec 5.3).
//!
//! The encoder is stricter than the decoder in one place: it refuses a
//! BLOCK or DECEIVE verdict whose status is not 400 to 599 (or is 444),
//! while the decoder accepts any status and [`Verdict::block_status`] gives
//! the connector's fallback.
//!
//! The clarifications this codec implements where spec 5 is silent are
//! recorded in `dev-docs/contracts/connector-protocol.md`.
#![no_std]
#![forbid(unsafe_code)]
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::todo,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss
)]

mod decode;
mod encode;
mod error;
mod frame;

pub use decode::{Decoded, decode, decode_frame, decode_header};
pub use encode::ReqHeadersEncoder;
pub use error::{DecodeError, EncodeError};
pub use frame::{
    Action, Address, ErrorCode, ErrorFrame, Frame, FrameHeader, HeaderIter, Headers, Hello,
    HelloAck, HttpVersion, Payload, ReqBody, ReqHeaders, Verdict,
};

/// The protocol version this crate implements.
pub const PROTOCOL_VERSION: u16 = 1;

/// The magic bytes at the start of a HELLO payload.
pub const MAGIC: [u8; 4] = *b"SWAF";

/// Length of the frame header in bytes.
pub const HEADER_LEN: usize = 16;

/// Largest payload a frame may declare (1 MiB).
pub const MAX_PAYLOAD_LEN: usize = 1 << 20;

/// Largest frame on the wire: header plus the largest payload. A reader
/// never needs to buffer more than this for one frame.
pub const MAX_FRAME_LEN: usize = HEADER_LEN + MAX_PAYLOAD_LEN;

/// Largest REQ_BODY payload (64 KiB).
pub const MAX_BODY_LEN: usize = 1 << 16;

/// Highest VERDICT score.
pub const MAX_SCORE: u8 = 100;

/// Frame type numbers (spec 5.3).
pub mod frame_type {
    /// HELLO, connector to daemon.
    pub const HELLO: u8 = 0x01;
    /// HELLO_ACK, daemon to connector.
    pub const HELLO_ACK: u8 = 0x02;
    /// REQ_HEADERS, connector to daemon.
    pub const REQ_HEADERS: u8 = 0x10;
    /// REQ_BODY, connector to daemon.
    pub const REQ_BODY: u8 = 0x11;
    /// VERDICT, daemon to connector.
    pub const VERDICT: u8 = 0x20;
    /// RESP_HEADERS, reserved: an error in version 1.
    pub const RESP_HEADERS: u8 = 0x30;
    /// RESP_BODY, reserved: an error in version 1.
    pub const RESP_BODY: u8 = 0x31;
    /// ABORT, connector to daemon.
    pub const ABORT: u8 = 0x40;
    /// PING, either direction.
    pub const PING: u8 = 0x50;
    /// PONG, either direction.
    pub const PONG: u8 = 0x51;
    /// ERROR, either direction.
    pub const ERROR: u8 = 0x7F;
    /// First extension type. Every type from here to `0xFF` is an extension.
    pub const EXTENSION_MIN: u8 = 0x80;
}

/// Flag bits (spec 5.3). Bits not listed here are ignored on receipt.
pub mod flags {
    /// REQ_HEADERS: the request has no body.
    pub const NO_BODY: u8 = 0x01;
    /// REQ_HEADERS: the client connection uses TLS.
    pub const TLS: u8 = 0x02;
    /// REQ_BODY: this is the last body frame of the stream.
    pub const LAST: u8 = 0x01;
    /// REQ_BODY: the connector stopped at the body limit and more body exists.
    pub const TRUNCATED: u8 = 0x02;
}

#[cfg(test)]
mod tests;
