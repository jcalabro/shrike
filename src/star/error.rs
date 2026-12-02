use thiserror::Error;

/// Errors produced when reading or writing a STAR archive.
#[derive(Debug, Error)]
pub enum StarError {
    /// The 4-byte STAR magic header (`2a 6c 01 00`) was invalid.
    #[error("invalid STAR magic bytes")]
    InvalidMagic,

    /// A frame length varint was malformed, non-minimal, or exceeded 9 bytes.
    #[error("invalid STAR varint: {0}")]
    InvalidVarint(String),

    /// The metadata frame was not canonical DRISL CBOR or lacked a string `$type`.
    #[error("invalid STAR metadata: {0}")]
    InvalidMeta(String),

    /// An entry control byte was neither `0x00` (EOF) nor `0x01` (pair).
    #[error("invalid STAR control byte: 0x{0:02x}")]
    InvalidControlByte(u8),

    /// A frame declared a length exceeding the configured [`crate::star::ReadOptions`] cap.
    #[error("STAR {kind} frame length {len} exceeds maximum {max}")]
    FrameTooLarge {
        kind: &'static str,
        len: u64,
        max: usize,
    },

    /// The archive ended unexpectedly before a complete header, pair, or EOF marker.
    #[error("unexpected end of STAR archive")]
    UnexpectedEof,

    /// Extra bytes appeared after the `0x00` EOF control byte.
    #[error("unexpected trailing bytes after STAR EOF")]
    TrailingBytes,

    /// Underlying CBOR/DRISL decoding error.
    #[error("CBOR error: {0}")]
    Cbor(#[from] crate::cbor::CborError),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
