//! Bump-allocated DRISL decoding.
//!
//! When the `bumpalo` feature is enabled, this module provides [`BumpValue`]
//! and [`Decoder::decode_bump`] for zero-heap-allocation decoding. All
//! collections (arrays, maps) are allocated as slices in the bump arena,
//! avoiding per-Vec malloc/free and Drop overhead.
//!
//! This is the optimal path for hot loops like firehose decode, where you
//! process one frame at a time and can reset the arena between frames.
//!
//! ```no_run
//! # #[cfg(feature = "bumpalo")]
//! # {
//! use bumpalo::Bump;
//! use crate::cbor::Decoder;
//!
//! let bump = Bump::new();
//! let data: &[u8] = &[0xa1, 0x61, 0x61, 0x01]; // {"a": 1}
//! let mut dec = Decoder::new(data);
//! let val = dec.decode_bump(&bump).unwrap();
//! // val borrows from both `data` (text/bytes) and `bump` (collections)
//! // reset the arena to free everything at once:
//! // bump.reset();
//! # }
//! ```

use bumpalo::Bump;

use crate::cbor::CborError;
use crate::cbor::cid::Cid;
use crate::cbor::decode::{DecodeErr, Decoder, ErrKind, MAX_DEPTH, str_from_utf8_fast, tag_err};

/// Decoded DRISL value with bump-allocated collections.
///
/// Text and bytes borrow from the input buffer (`'data`), while arrays
/// and maps are allocated as slices in the bump arena (`'bump`).
/// This eliminates all heap allocation during decode.
#[derive(Debug, Clone, PartialEq)]
pub enum BumpValue<'bump, 'data> {
    Unsigned(u64),
    Signed(i64),
    Float(f64),
    Bool(bool),
    Null,
    Text(&'data str),
    Bytes(&'data [u8]),
    Cid(Cid),
    Array(&'bump [BumpValue<'bump, 'data>]),
    Map(&'bump [(&'data str, BumpValue<'bump, 'data>)]),
}

impl<'data> Decoder<'data> {
    /// Decode one DRISL value, allocating collections into the bump arena.
    ///
    /// This is functionally identical to [`Decoder::decode`] but avoids all
    /// heap allocation — arrays and maps are bump-allocated slices instead
    /// of `Vec`s. For hot loops, reset the arena between iterations to
    /// reclaim memory without per-element Drop overhead.
    #[inline]
    pub fn decode_bump<'bump>(
        &mut self,
        bump: &'bump Bump,
    ) -> Result<BumpValue<'bump, 'data>, CborError> {
        self.decode_bump_fast(bump, 0)
            .map_err(DecodeErr::into_cbor_error)
    }

    #[inline]
    fn decode_bump_fast<'bump>(
        &mut self,
        bump: &'bump Bump,
        depth: usize,
    ) -> Result<BumpValue<'bump, 'data>, DecodeErr> {
        if depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth));
        }
        let b = self.read_byte_fast()?;
        self.decode_bump_item(bump, b, depth)
    }

    #[inline(always)]
    fn decode_bump_item<'bump>(
        &mut self,
        bump: &'bump Bump,
        initial_byte: u8,
        depth: usize,
    ) -> Result<BumpValue<'bump, 'data>, DecodeErr> {
        if initial_byte < 24 {
            return Ok(BumpValue::Unsigned(u64::from(initial_byte)));
        }
        let major = initial_byte >> 5;
        let additional = initial_byte & 0x1f;

        match major {
            0 => {
                let n = self.read_argument_fast(additional)?;
                if n > i64::MAX as u64 {
                    return Err(DecodeErr::new(ErrKind::UnsignedRange));
                }
                Ok(BumpValue::Unsigned(n))
            }
            1 => {
                let n = self.read_argument_fast(additional)?;
                if n > i64::MAX as u64 {
                    return Err(DecodeErr::new(ErrKind::NegativeRange));
                }
                Ok(BumpValue::Signed(-1 - (n as i64)))
            }
            2 => Ok(BumpValue::Bytes(self.read_string_fast(additional)?)),
            3 => {
                let bytes = self.read_string_fast(additional)?;
                Ok(BumpValue::Text(str_from_utf8_fast(bytes)?))
            }
            4 => self.decode_bump_array(bump, additional, depth),
            5 => self.decode_bump_map(bump, additional, depth),
            6 => {
                let tag_num = self.read_argument_fast(additional)?;
                if tag_num != 42 {
                    return Err(tag_err(tag_num));
                }
                Ok(BumpValue::Cid(self.read_tag42_body_fast()?))
            }
            _ => match additional {
                20 => Ok(BumpValue::Bool(false)),
                21 => Ok(BumpValue::Bool(true)),
                22 => Ok(BumpValue::Null),
                24 => Err(DecodeErr::new(ErrKind::Simple24)),
                25 => Err(DecodeErr::new(ErrKind::HalfFloat)),
                26 => Err(DecodeErr::new(ErrKind::SingleFloat)),
                27 => {
                    let bytes = self.read_fixed_fast::<8>()?;
                    let val = f64::from_bits(u64::from_be_bytes(bytes));
                    if val.is_nan() {
                        return Err(DecodeErr::new(ErrKind::NanFloat));
                    }
                    if val.is_infinite() {
                        return Err(DecodeErr::new(ErrKind::InfFloat));
                    }
                    Ok(BumpValue::Float(val))
                }
                31 => Err(DecodeErr::new(ErrKind::Indefinite)),
                _ => Err(DecodeErr::with_arg(
                    ErrKind::SimpleOther,
                    u32::from(additional),
                )),
            },
        }
    }

    fn decode_bump_array<'bump>(
        &mut self,
        bump: &'bump Bump,
        additional: u8,
        depth: usize,
    ) -> Result<BumpValue<'bump, 'data>, DecodeErr> {
        let len_usize = self.collection_len_fast(additional, ErrKind::ArrayTooLong)?;
        if len_usize > self.remaining() {
            return Err(DecodeErr::new(ErrKind::ArrayExceedsInput));
        }
        let next_depth = depth + 1;
        if len_usize > 0 && next_depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth));
        }
        let items = bump.alloc_slice_try_fill_with(len_usize, |_| {
            let b = self.read_byte_fast()?;
            self.decode_bump_item(bump, b, next_depth)
        })?;
        Ok(BumpValue::Array(items))
    }

    fn decode_bump_map<'bump>(
        &mut self,
        bump: &'bump Bump,
        additional: u8,
        depth: usize,
    ) -> Result<BumpValue<'bump, 'data>, DecodeErr> {
        let len_usize = self.collection_len_fast(additional, ErrKind::MapTooLong)?;
        if len_usize > self.remaining() / 2 {
            return Err(DecodeErr::new(ErrKind::MapExceedsInput));
        }
        let next_depth = depth + 1;
        let mut prev_key_bytes: &[u8] = &[];
        let entries = bump.alloc_slice_try_fill_with(len_usize, |_| {
            let key = self.read_map_key_fast(&mut prev_key_bytes)?;
            if next_depth >= MAX_DEPTH {
                return Err(DecodeErr::new(ErrKind::MaxDepth));
            }
            let b = self.read_byte_fast()?;
            let value = self.decode_bump_item(bump, b, next_depth)?;
            Ok((key, value))
        })?;
        Ok(BumpValue::Map(entries))
    }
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
    use crate::cbor::{Codec, encode_value, value::Value};

    fn decode_bump_one<'bump, 'data>(
        data: &'data [u8],
        bump: &'bump Bump,
    ) -> BumpValue<'bump, 'data> {
        let mut dec = Decoder::new(data);
        let val = dec.decode_bump(bump).unwrap();
        assert!(dec.is_empty(), "trailing data");
        val
    }

    #[test]
    fn bump_decode_unsigned() {
        let bump = Bump::new();
        assert_eq!(decode_bump_one(&[0x00], &bump), BumpValue::Unsigned(0));
        assert_eq!(decode_bump_one(&[0x17], &bump), BumpValue::Unsigned(23));
    }

    #[test]
    fn bump_decode_negative() {
        let bump = Bump::new();
        assert_eq!(decode_bump_one(&[0x20], &bump), BumpValue::Signed(-1));
    }

    #[test]
    fn bump_decode_text() {
        let bump = Bump::new();
        match decode_bump_one(b"\x65hello", &bump) {
            BumpValue::Text(s) => assert_eq!(s, "hello"),
            other => panic!("expected text, got {other:?}"),
        }
    }

    #[test]
    fn bump_decode_bytes() {
        let bump = Bump::new();
        match decode_bump_one(&[0x42, 0xDE, 0xAD], &bump) {
            BumpValue::Bytes(b) => assert_eq!(b, &[0xDE, 0xAD]),
            other => panic!("expected bytes, got {other:?}"),
        }
    }

    #[test]
    fn bump_decode_bool_and_null() {
        let bump = Bump::new();
        assert_eq!(decode_bump_one(&[0xf5], &bump), BumpValue::Bool(true));
        assert_eq!(decode_bump_one(&[0xf4], &bump), BumpValue::Bool(false));
        assert_eq!(decode_bump_one(&[0xf6], &bump), BumpValue::Null);
    }

    #[test]
    fn bump_decode_array() {
        let bump = Bump::new();
        let buf = [0x83, 0x01, 0x02, 0x03];
        match decode_bump_one(&buf, &bump) {
            BumpValue::Array(items) => {
                assert_eq!(items.len(), 3);
                assert_eq!(items[0], BumpValue::Unsigned(1));
                assert_eq!(items[1], BumpValue::Unsigned(2));
                assert_eq!(items[2], BumpValue::Unsigned(3));
            }
            other => panic!("expected array, got {other:?}"),
        }
    }

    #[test]
    fn bump_decode_map() {
        let bump = Bump::new();
        // {"a": 1}
        let buf = [0xa1, 0x61, 0x61, 0x01];
        match decode_bump_one(&buf, &bump) {
            BumpValue::Map(entries) => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].0, "a");
                assert_eq!(entries[0].1, BumpValue::Unsigned(1));
            }
            other => panic!("expected map, got {other:?}"),
        }
    }

    #[test]
    fn bump_decode_cid() {
        let bump = Bump::new();
        let cid = Cid::compute(Codec::Drisl, b"test");
        let val = Value::Cid(cid);
        let encoded = encode_value(&val).unwrap();
        match decode_bump_one(&encoded, &bump) {
            BumpValue::Cid(decoded_cid) => assert_eq!(decoded_cid, cid),
            other => panic!("expected CID, got {other:?}"),
        }
    }

    #[test]
    fn bump_reject_unsorted_map_keys() {
        let bump = Bump::new();
        // {"b": 1, "a": 2}
        let buf = [0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02];
        let mut dec = Decoder::new(&buf);
        assert!(dec.decode_bump(&bump).is_err());
    }

    #[test]
    fn bump_reject_indefinite_length() {
        let bump = Bump::new();
        let mut dec = Decoder::new(&[0x9f]); // indefinite array
        assert!(dec.decode_bump(&bump).is_err());
    }

    #[test]
    fn bump_complex_roundtrip_matches_standard() {
        let bump = Bump::new();
        let cid = Cid::compute(Codec::Drisl, b"test");
        let original = Value::Map(vec![
            ("age", Value::Unsigned(30)),
            ("cid", Value::Cid(cid)),
            ("name", Value::Text("alice")),
            (
                "tags",
                Value::Array(vec![Value::Text("rust"), Value::Bool(true), Value::Null]),
            ),
        ]);
        let encoded = encode_value(&original).unwrap();

        // Standard decode
        let std_val = crate::cbor::decode(&encoded).unwrap();

        // Bump decode
        let mut dec = Decoder::new(&encoded);
        let bump_val = dec.decode_bump(&bump).unwrap();
        assert!(dec.is_empty());

        // Verify same structure
        match (&std_val, &bump_val) {
            (Value::Map(std_entries), BumpValue::Map(bump_entries)) => {
                assert_eq!(std_entries.len(), bump_entries.len());
                for (s, b) in std_entries.iter().zip(bump_entries.iter()) {
                    assert_eq!(s.0, b.0, "key mismatch");
                }
            }
            _ => panic!("expected maps"),
        }

        // Re-encode standard and verify bytes match
        let re_encoded = encode_value(&std_val).unwrap();
        assert_eq!(encoded, re_encoded);
    }

    #[test]
    fn bump_deeply_nested_rejects() {
        let bump = Bump::new();
        let mut buf = vec![0x81; 65]; // 65 x "array of 1"
        buf.push(0x00);
        let mut dec = Decoder::new(&buf);
        assert!(dec.decode_bump(&bump).is_err());
    }

    #[test]
    fn bump_rejects_array_len_exceeding_input() {
        // Array header declaring 10 elements, but only 2 follow. The standard
        // decoder errors with EOF; the bump decoder must NOT silently truncate
        // to a 2-element array. Regression test for H1 (silent truncation).
        let bump = Bump::new();
        let buf = [0x8a, 0x01, 0x02]; // array(10), then 1, 2
        let mut dec = Decoder::new(&buf);
        let result = dec.decode_bump(&bump);
        assert!(
            result.is_err(),
            "bump decoder must reject an over-long array, got {result:?}"
        );
        // And it must agree with the standard decoder, which also errors.
        assert!(crate::cbor::decode(&buf).is_err());
    }

    #[test]
    fn bump_rejects_map_len_exceeding_input() {
        // Map header declaring 10 entries, but only one (a:1) follows.
        let bump = Bump::new();
        let buf = [0xaa, 0x61, 0x61, 0x01]; // map(10), "a", 1
        let mut dec = Decoder::new(&buf);
        assert!(
            dec.decode_bump(&bump).is_err(),
            "bump decoder must reject an over-long map"
        );
        assert!(crate::cbor::decode(&buf).is_err());
    }

    #[test]
    fn bump_and_standard_agree_on_arbitrary_inputs() {
        // Differential test: for a spread of byte inputs, decode() and
        // decode_bump() must both succeed (with matching structure) or both
        // fail. This locks in the H1 fix and any future divergence.
        let inputs: &[&[u8]] = &[
            &[0x00],
            &[0x8a, 0x01, 0x02],       // truncated array
            &[0xaa, 0x61, 0x61, 0x01], // truncated map
            &[0x83, 0x01, 0x02, 0x03], // valid array
            &[0xa1, 0x61, 0x61, 0x01], // valid map
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // huge array len
            &[0x82, 0x80, 0x80],       // nested empty arrays
            &[0x5f],                   // indefinite bytes
            &[],                       // empty
        ];
        for input in inputs {
            let std_res = crate::cbor::decode(input);
            let bump = Bump::new();
            let mut dec = Decoder::new(input);
            let bump_res = dec.decode_bump(&bump).and_then(|v| {
                if dec.is_empty() {
                    Ok(v)
                } else {
                    Err(CborError::InvalidCbor("trailing data after value".into()))
                }
            });
            assert_eq!(
                std_res.is_ok(),
                bump_res.is_ok(),
                "decode/decode_bump disagree on {input:?}: std={:?} bump_ok={}",
                std_res.is_ok(),
                bump_res.is_ok()
            );
        }
    }
}
