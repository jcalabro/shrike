use std::io::{BufWriter, Write};

use crate::cbor::varint::encode_varint;
use crate::star::{CONTROL_END, CONTROL_PAIR, MAGIC, StarError, validate_meta_bytes};

/// Streaming STAR archive writer.
///
/// Consumes `self` in [`Writer::finish`] so writing pairs after the `0x00` EOF
/// marker is impossible at compile time. Poisons itself if any write fails so a
/// caller cannot accidentally produce a corrupt archive after a partial write.
pub struct Writer<W: Write> {
    inner: BufWriter<W>,
    poisoned: bool,
}

impl<W: Write> Writer<W> {
    /// Start a new STAR archive with the given canonical DRISL metadata bytes.
    ///
    /// Validates `meta_bytes` before writing the magic header and metadata frame.
    pub fn new(writer: W, meta_bytes: &[u8]) -> Result<Self, StarError> {
        validate_meta_bytes(meta_bytes)?;
        let mut inner = BufWriter::new(writer);
        inner.write_all(&MAGIC)?;
        write_frame(&mut inner, meta_bytes)?;
        Ok(Self {
            inner,
            poisoned: false,
        })
    }

    /// Write a single key/value pair (`0x01 | varint | key | varint | value`).
    pub fn write_pair(&mut self, key: &[u8], value: &[u8]) -> Result<(), StarError> {
        if self.poisoned {
            return Err(StarError::Io(std::io::Error::other(
                "STAR writer poisoned after previous write error",
            )));
        }
        let res = (|| -> Result<(), StarError> {
            self.inner.write_all(&[CONTROL_PAIR])?;
            write_frame(&mut self.inner, key)?;
            write_frame(&mut self.inner, value)?;
            Ok(())
        })();
        if res.is_err() {
            self.poisoned = true;
        }
        res
    }

    /// Write the `0x00` EOF terminator, flush, and return the underlying writer.
    pub fn finish(mut self) -> Result<W, StarError> {
        if self.poisoned {
            return Err(StarError::Io(std::io::Error::other(
                "STAR writer poisoned after previous write error",
            )));
        }
        self.inner.write_all(&[CONTROL_END])?;
        self.inner.flush()?;
        self.inner
            .into_inner()
            .map_err(|e| StarError::Io(e.into_error()))
    }
}

fn write_frame<W: Write>(writer: &mut W, data: &[u8]) -> Result<(), StarError> {
    let mut len_buf = Vec::with_capacity(9);
    encode_varint(data.len() as u64, &mut len_buf);
    writer.write_all(&len_buf)?;
    writer.write_all(data)?;
    Ok(())
}
