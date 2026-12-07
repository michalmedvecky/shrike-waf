//! Decode and encode errors.

use core::fmt;

/// Why a byte sequence is not a valid version 1 frame.
///
/// Every variant has a stable [`name`](DecodeError::name), used by the golden
/// frames in `testdata/proto/invalid/`. A receiver that gets any of these
/// errors closes the connection (spec 11.2 case 9): framing cannot be trusted
/// after a malformed frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeError {
    /// The buffer ends before the frame does. Only [`decode_frame`] and
    /// [`decode_header`] return it; [`decode`] reports
    /// [`Decoded::Incomplete`] instead.
    ///
    /// [`decode`]: crate::decode
    /// [`decode_frame`]: crate::decode_frame
    /// [`decode_header`]: crate::decode_header
    /// [`Decoded::Incomplete`]: crate::Decoded::Incomplete
    Truncated,
    /// The header declares a payload longer than 1 MiB.
    PayloadTooLarge,
    /// The two reserved header bytes are not zero.
    ReservedNotZero,
    /// The frame type is reserved in version 1 (`0x30`, `0x31`).
    ReservedType,
    /// The frame type is below `0x80` and not defined by version 1.
    UnknownType,
    /// The stream id is not allowed for the frame type: HELLO and HELLO_ACK
    /// need stream 0; REQ_HEADERS, REQ_BODY, VERDICT and ABORT need a
    /// non-zero stream.
    InvalidStreamId,
    /// A HELLO payload does not start with `SWAF`.
    BadMagic,
    /// An address family byte is not 0, 4 or 6.
    BadAddressFamily,
    /// A field, string or header extends past the end of the payload.
    ShortPayload,
    /// A REQ_BODY payload is longer than 64 KiB.
    BodyTooLarge,
    /// A VERDICT score is above 100.
    ScoreOutOfRange,
    /// A REQ_HEADERS HTTP version is not 10, 11, 20 or 30.
    BadHttpVersion,
    /// A REQ_HEADERS content length is below -1.
    BadContentLength,
}

impl DecodeError {
    /// The stable name of the error, as used in golden frames.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Truncated => "truncated",
            Self::PayloadTooLarge => "payload_too_large",
            Self::ReservedNotZero => "reserved_not_zero",
            Self::ReservedType => "reserved_type",
            Self::UnknownType => "unknown_type",
            Self::InvalidStreamId => "invalid_stream_id",
            Self::BadMagic => "bad_magic",
            Self::BadAddressFamily => "bad_address_family",
            Self::ShortPayload => "short_payload",
            Self::BodyTooLarge => "body_too_large",
            Self::ScoreOutOfRange => "score_out_of_range",
            Self::BadHttpVersion => "bad_http_version",
            Self::BadContentLength => "bad_content_length",
        }
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Truncated => "frame truncated",
            Self::PayloadTooLarge => "payload length exceeds 1 MiB",
            Self::ReservedNotZero => "reserved header bytes are not zero",
            Self::ReservedType => "frame type is reserved in protocol version 1",
            Self::UnknownType => "unknown frame type below 0x80",
            Self::InvalidStreamId => "stream id not allowed for frame type",
            Self::BadMagic => "HELLO magic is not SWAF",
            Self::BadAddressFamily => "address family is not 0, 4 or 6",
            Self::ShortPayload => "field extends past the end of the payload",
            Self::BodyTooLarge => "REQ_BODY payload exceeds 64 KiB",
            Self::ScoreOutOfRange => "VERDICT score exceeds 100",
            Self::BadHttpVersion => "HTTP version is not 10, 11, 20 or 30",
            Self::BadContentLength => "content length is below -1",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for DecodeError {}

/// Why a frame cannot be encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EncodeError {
    /// The output buffer is too small; the frame needs `needed` bytes.
    BufferTooSmall {
        /// Bytes the whole frame needs, header included.
        needed: usize,
    },
    /// The payload would be longer than 1 MiB.
    PayloadTooLarge,
    /// A `str16` field is longer than 65535 bytes, or a `str32` field longer
    /// than `u32::MAX` bytes.
    StringTooLong,
    /// A REQ_HEADERS frame has more than 65535 headers.
    TooManyHeaders,
    /// A REQ_BODY payload is longer than 64 KiB.
    BodyTooLarge,
    /// A VERDICT score is above 100.
    ScoreOutOfRange,
    /// A REQ_HEADERS content length is below -1.
    BadContentLength,
    /// A BLOCK or DECEIVE verdict has a status outside 400 to 599, or 444.
    BadBlockStatus,
    /// The stream id is not allowed for the frame type.
    InvalidStreamId,
    /// An extension frame type is below `0x80`.
    InvalidExtensionType,
    /// [`Action::Unknown`](crate::Action::Unknown) holds a value that has a
    /// named variant (0 to 3); use the named variant.
    NonCanonicalAction,
}

impl EncodeError {
    /// The stable name of the error, as used in golden frames
    /// (`"encode_error"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::BufferTooSmall { .. } => "buffer_too_small",
            Self::PayloadTooLarge => "payload_too_large",
            Self::StringTooLong => "string_too_long",
            Self::TooManyHeaders => "too_many_headers",
            Self::BodyTooLarge => "body_too_large",
            Self::ScoreOutOfRange => "score_out_of_range",
            Self::BadContentLength => "bad_content_length",
            Self::BadBlockStatus => "bad_block_status",
            Self::InvalidStreamId => "invalid_stream_id",
            Self::InvalidExtensionType => "invalid_extension_type",
            Self::NonCanonicalAction => "non_canonical_action",
        }
    }
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferTooSmall { needed } => {
                write!(f, "output buffer too small: frame needs {needed} bytes")
            }
            Self::PayloadTooLarge => f.write_str("payload length exceeds 1 MiB"),
            Self::StringTooLong => f.write_str("string too long for its length field"),
            Self::TooManyHeaders => f.write_str("more than 65535 headers"),
            Self::BodyTooLarge => f.write_str("REQ_BODY payload exceeds 64 KiB"),
            Self::ScoreOutOfRange => f.write_str("VERDICT score exceeds 100"),
            Self::BadContentLength => f.write_str("content length is below -1"),
            Self::BadBlockStatus => {
                f.write_str("BLOCK status is not 400 to 599, or is 444; use 403")
            }
            Self::InvalidStreamId => f.write_str("stream id not allowed for frame type"),
            Self::InvalidExtensionType => f.write_str("extension frame type is below 0x80"),
            Self::NonCanonicalAction => {
                f.write_str("Action::Unknown holds a named action; use the named variant")
            }
        }
    }
}

impl core::error::Error for EncodeError {}
