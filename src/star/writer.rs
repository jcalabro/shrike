use std::io::{BufWriter, Write};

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
    #[inline]
    pub fn write_pair(&mut self, key: &[u8], value: &[u8]) -> Result<(), StarError> {
        if self.poisoned {
            return Err(StarError::Io(std::io::Error::other(
                "STAR writer poisoned after previous write error",
            )));
        }
        let res = (|| -> Result<(), StarError> {
            let mut khdr = [0u8; 11];
            khdr[0] = CONTROL_PAIR;
            let klen = 1 + put_varint(key.len() as u64, &mut khdr[1..]);
            self.inner.write_all(&khdr[..klen])?;
            self.inner.write_all(key)?;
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

#[inline(always)]
fn put_varint(mut value: u64, out: &mut [u8]) -> usize {
    let mut i = 0;
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out[i] = byte;
        i += 1;
        if value == 0 {
            return i;
        }
    }
}

#[inline]
fn write_frame<W: Write>(writer: &mut W, data: &[u8]) -> Result<(), StarError> {
    let mut len_buf = [0u8; 10];
    let n = put_varint(data.len() as u64, &mut len_buf);
    writer.write_all(&len_buf[..n])?;
    writer.write_all(data)?;
    Ok(())
}
