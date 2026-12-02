use crate::cbor::CborError;

/// Encode an unsigned varint into the given Vec.
pub fn encode_varint(mut value: u64, buf: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Decode an unsigned varint from the beginning of the slice.
/// Returns (value, bytes_consumed).
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), CborError> {
    if buf.is_empty() {
        return Err(CborError::InvalidCbor("empty buffer for varint".into()));
    }

    let mut value: u64 = 0;
    let mut shift = 0u32;

    for (i, &byte) in buf.iter().enumerate() {
        if shift >= 63 && (byte & 0x7F) > 1 {
            return Err(CborError::InvalidCbor("varint overflow".into()));
        }
        value |= ((byte & 0x7F) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
        shift += 7;
        if shift > 63 {
            return Err(CborError::InvalidCbor("varint overflow".into()));
        }
    }

    Err(CborError::InvalidCbor("truncated varint".into()))
}

/// Decode a canonically (minimally) encoded unsigned varint per the
/// multiformats unsigned-varint spec (at most 9 bytes / 63 bits, and a
/// multi-byte encoding must not terminate with a zero byte).
pub fn decode_varint_minimal(buf: &[u8]) -> Result<(u64, usize), CborError> {
    if buf.is_empty() {
        return Err(CborError::InvalidCbor("empty buffer for varint".into()));
    }

    let mut value: u64 = 0;
    let mut shift = 0u32;

    for (i, &byte) in buf.iter().enumerate() {
        if i >= 9 {
            return Err(CborError::InvalidCbor("varint too long".into()));
        }
        if byte & 0x80 == 0 {
            if i > 0 && byte == 0 {
                return Err(CborError::InvalidCbor("non-minimal varint encoding".into()));
            }
            value |= (byte as u64) << shift;
            return Ok((value, i + 1));
        }
        if i == 8 {
            return Err(CborError::InvalidCbor("varint too long".into()));
        }
        value |= ((byte & 0x7F) as u64) << shift;
        shift += 7;
    }

    Err(CborError::InvalidCbor("truncated varint".into()))
}

/// Read a canonically (minimally) encoded unsigned varint from a [`std::io::Read`]
/// stream (at most 9 bytes / 63 bits, rejecting overlong encodings like `80 00`).
pub fn read_varint_minimal<R: std::io::Read>(reader: &mut R) -> Result<u64, CborError> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    let mut byte = [0u8; 1];

    for i in 0..9usize {
        loop {
            match reader.read(&mut byte) {
                Ok(0) => {
                    return Err(CborError::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        if i == 0 {
                            "empty input for varint"
                        } else {
                            "truncated varint"
                        },
                    )));
                }
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(CborError::Io(e)),
            }
        }
        let b = byte[0];
        if b & 0x80 == 0 {
            if i > 0 && b == 0 {
                return Err(CborError::InvalidCbor("non-minimal varint encoding".into()));
            }
            value |= (b as u64) << shift;
            return Ok(value);
        }
        value |= ((b & 0x7F) as u64) << shift;
        shift += 7;
    }

    Err(CborError::InvalidCbor("varint too long".into()))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        let values = [
            0u64,
            1,
            127,
            128,
            255,
            256,
            16383,
            16384,
            u32::MAX as u64,
            u32::MAX as u64 + 1,
            i64::MAX as u64,
        ];
        for v in values {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (decoded, len) = decode_varint(&buf).unwrap();
            assert_eq!(decoded, v, "roundtrip failed for {v}");
            assert_eq!(len, buf.len());
        }
    }

    #[test]
    fn varint_empty_input() {
        assert!(decode_varint(&[]).is_err());
    }

    #[test]
    fn varint_truncated() {
        assert!(decode_varint(&[0x80]).is_err());
    }

    #[test]
    fn varint_single_byte() {
        let (val, len) = decode_varint(&[0x00]).unwrap();
        assert_eq!(val, 0);
        assert_eq!(len, 1);

        let (val, len) = decode_varint(&[0x7F]).unwrap();
        assert_eq!(val, 127);
        assert_eq!(len, 1);
    }

    #[test]
    fn varint_two_bytes() {
        let (val, len) = decode_varint(&[0x80, 0x01]).unwrap();
        assert_eq!(val, 128);
        assert_eq!(len, 2);
    }

    #[test]
    fn varint_minimal_slice_and_stream_roundtrip() {
        let values = [
            0u64,
            1,
            127,
            128,
            255,
            16383,
            16384,
            u32::MAX as u64,
            (1u64 << 63) - 1,
        ];
        for v in values {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (d1, len) = decode_varint_minimal(&buf).unwrap();
            assert_eq!(d1, v);
            assert_eq!(len, buf.len());

            let mut cursor = std::io::Cursor::new(&buf);
            let d2 = read_varint_minimal(&mut cursor).unwrap();
            assert_eq!(d2, v);
            assert_eq!(cursor.position() as usize, buf.len());
        }
    }

    #[test]
    fn varint_minimal_rejects_overlong_and_overflow() {
        for bad in [
            &[][..],
            &[0x80],
            &[0x80, 0x00],
            &[0x81, 0x00],
            &[0x80, 0x80, 0x00],
            // 10-byte varint (exceeds 9-byte / 63-bit cap)
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
            // 9 bytes all with continuation bit set
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert!(
                decode_varint_minimal(bad).is_err(),
                "slice should reject {bad:02x?}"
            );
            let mut cursor = std::io::Cursor::new(bad);
            assert!(
                read_varint_minimal(&mut cursor).is_err(),
                "stream should reject {bad:02x?}"
            );
        }
        // 9 continuation bytes must return the same "varint too long" error on both paths.
        let nine_cont = [0xffu8; 9];
        let slice_err = decode_varint_minimal(&nine_cont).unwrap_err().to_string();
        let stream_err = read_varint_minimal(&mut std::io::Cursor::new(&nine_cont))
            .unwrap_err()
            .to_string();
        assert!(slice_err.contains("too long"), "got: {slice_err}");
        assert!(stream_err.contains("too long"), "got: {stream_err}");
    }

    #[test]
    fn read_varint_minimal_retries_interrupted_and_reads_byte_by_byte() {
        struct FlakyReader<'a> {
            data: &'a [u8],
            pos: usize,
            interrupted: bool,
        }
        impl std::io::Read for FlakyReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "retry",
                    ));
                }
                if self.pos >= self.data.len() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.data[self.pos];
                self.pos += 1;
                Ok(1)
            }
        }

        // 9-byte max: 0xff * 8, 0x7f == (1 << 63) - 1
        let max_bytes = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f];
        let mut r = FlakyReader {
            data: &max_bytes,
            pos: 0,
            interrupted: false,
        };
        assert_eq!(read_varint_minimal(&mut r).unwrap(), (1u64 << 63) - 1);
    }
}
