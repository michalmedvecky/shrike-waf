//! Serde helper: byte strings as JSON strings.
//!
//! Serializing replaces invalid UTF-8 with U+FFFD, so a name that is not
//! UTF-8 does not survive a round trip unchanged. Deserializing takes the
//! string's UTF-8 bytes.

use bytes::Bytes;
use serde::{Deserialize, Deserializer, Serializer};

pub(crate) fn serialize<S: Serializer>(value: &Bytes, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&String::from_utf8_lossy(value))
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Bytes, D::Error> {
    String::deserialize(deserializer).map(Bytes::from)
}
