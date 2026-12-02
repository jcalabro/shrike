//! Streaming Archive (STAR) codec (`application/vnd.dasl.star`).
//!
//! Generic framing layer for DASL STAR archives:
//! `[ 2a 6c 01 00 | varint | DRISL(meta) ] ( [ 0x01 | varint | key | varint | val ] )* [ 0x00 ]`

pub mod error;
pub mod reader;
pub mod writer;

pub use error::StarError;
pub use reader::{Pair, ReadOptions, Reader};
pub use writer::Writer;

/// Standard MIME media type for STAR archives.
pub const MEDIA_TYPE: &str = "application/vnd.dasl.star";

/// 4-byte STAR magic header (`*l\x01\x00`).
pub const MAGIC: [u8; 4] = [0x2a, 0x6c, 0x01, 0x00];

pub(crate) const CONTROL_END: u8 = 0x00;
pub(crate) const CONTROL_PAIR: u8 = 0x01;

/// Validate that `meta_bytes` is canonical ATProto DRISL CBOR representing a map
/// (no floats) containing a string `"$type"` field (empty string allowed in
/// generic STAR), and return the `"$type"` string.
pub(crate) fn validate_meta_bytes(meta_bytes: &[u8]) -> Result<String, StarError> {
    if meta_bytes.is_empty() {
        return Err(StarError::InvalidMeta("empty metadata frame".into()));
    }
    crate::cbor::validate_atproto_record(meta_bytes)
        .map_err(|e| StarError::InvalidMeta(format!("not canonical ATProto DRISL: {e}")))?;
    let val = crate::cbor::decode(meta_bytes)
        .map_err(|e| StarError::InvalidMeta(format!("not canonical DRISL: {e}")))?;
    let crate::cbor::Value::Map(entries) = val else {
        return Err(StarError::InvalidMeta("metadata must be a CBOR map".into()));
    };
    for (k, v) in entries {
        if k == "$type" {
            return match v {
                crate::cbor::Value::Text(t) => Ok(t.to_owned()),
                _ => Err(StarError::InvalidMeta(
                    "metadata \"$type\" must be a text string".into(),
                )),
            };
        }
    }
    Err(StarError::InvalidMeta(
        "metadata map missing required \"$type\" string".into(),
    ))
}
