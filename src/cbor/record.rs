//! Zero-allocation ATProto record CBOR validation.
//!
//! Validates that raw bytes are canonical DRISL CBOR representing a top-level
//! map conforming to the ATProto data model (no floats, sorted text keys,
//! minimal integer encodings, valid CIDv1 links, no trailing bytes).

use crate::cbor::{CborError, Decoder};

/// Maximum nesting depth (matches [`Decoder`]).
const MAX_DEPTH: usize = 64;

/// Maximum collection length (matches [`Decoder`]).
const MAX_COLLECTION_LEN: usize = 500_000;

/// Validate that `data` is a canonical DRISL CBOR encoding of an ATProto record
/// (top-level map, no floats, valid UTF-8, sorted unique text keys, valid tag-42
/// CIDv1 links, minimal integer encodings, and no trailing bytes).
///
/// Performs zero heap allocations.
pub fn validate_atproto_record(data: &[u8]) -> Result<(), CborError> {
    if data.is_empty() {
        return Err(CborError::InvalidCbor("unexpected end of input".into()));
    }
    if data[0] >> 5 != 5 {
        return Err(CborError::InvalidCbor(
            "ATProto record must be a top-level CBOR map".into(),
        ));
    }
    let mut dec = Decoder::new(data);
    validate_item(&mut dec, 0)?;
    if !dec.is_empty() {
        return Err(CborError::InvalidCbor("trailing data after record".into()));
    }
    Ok(())
}

fn validate_item(dec: &mut Decoder<'_>, depth: usize) -> Result<(), CborError> {
    if depth >= MAX_DEPTH {
        return Err(CborError::InvalidCbor(
            "maximum nesting depth exceeded".into(),
        ));
    }
    let initial_byte = dec.read_byte()?;
    let major = initial_byte >> 5;
    let additional = initial_byte & 0x1f;

    match major {
        0 => {
            let n = dec.read_argument(additional)?;
            if n > i64::MAX as u64 {
                return Err(CborError::InvalidCbor(
                    "unsigned integer exceeds i64 range".into(),
                ));
            }
            Ok(())
        }
        1 => {
            let n = dec.read_argument(additional)?;
            if n > i64::MAX as u64 {
                return Err(CborError::InvalidCbor(
                    "negative integer too large for i64".into(),
                ));
            }
            Ok(())
        }
        2 => {
            let len = dec.read_argument(additional)?;
            let len = usize::try_from(len)
                .map_err(|_| CborError::InvalidCbor("length exceeds platform limits".into()))?;
            dec.read_slice(len)?;
            Ok(())
        }
        3 => {
            let len = dec.read_argument(additional)?;
            let len = usize::try_from(len)
                .map_err(|_| CborError::InvalidCbor("length exceeds platform limits".into()))?;
            let bytes = dec.read_slice(len)?;
            if !bytes.is_ascii() && simdutf8::basic::from_utf8(bytes).is_err() {
                return Err(CborError::InvalidCbor(
                    "invalid UTF-8 in text string".into(),
                ));
            }
            Ok(())
        }
        4 => {
            let len = dec.read_argument(additional)?;
            let len = usize::try_from(len)
                .map_err(|_| CborError::InvalidCbor("length exceeds platform limits".into()))?;
            if len > MAX_COLLECTION_LEN {
                return Err(CborError::InvalidCbor(
                    "array length exceeds maximum".into(),
                ));
            }
            let next_depth = depth + 1;
            for _ in 0..len {
                validate_item(dec, next_depth)?;
            }
            Ok(())
        }
        5 => {
            let len = dec.read_argument(additional)?;
            let len = usize::try_from(len)
                .map_err(|_| CborError::InvalidCbor("length exceeds platform limits".into()))?;
            if len > MAX_COLLECTION_LEN {
                return Err(CborError::InvalidCbor("map length exceeds maximum".into()));
            }
            let next_depth = depth + 1;
            let mut prev_key: &[u8] = &[];
            for _ in 0..len {
                let _key = dec.read_map_key_utf8(&mut prev_key)?;
                validate_item(dec, next_depth)?;
            }
            Ok(())
        }
        6 => {
            let tag_num = dec.read_argument(additional)?;
            if tag_num != 42 {
                return Err(CborError::InvalidCbor(format!(
                    "unsupported CBOR tag: {tag_num} (only tag 42 is allowed)"
                )));
            }
            dec.read_tag42_body()?;
            Ok(())
        }
        7 => match additional {
            20..=22 => Ok(()),
            25..=27 => Err(CborError::DataModel(
                "floats are not allowed in ATProto records".into(),
            )),
            31 => Err(CborError::InvalidCbor(
                "indefinite length not allowed in DRISL".into(),
            )),
            _ => Err(CborError::InvalidCbor(format!(
                "unsupported simple value: {additional}"
            ))),
        },
        _ => Err(CborError::InvalidCbor("invalid major type".into())),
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
    use crate::cbor::{Cid, Codec, Value, encode_value};

    #[test]
    fn accepts_valid_record() {
        let cid = Cid::compute(Codec::Drisl, b"hello");
        let rec = Value::Map(vec![
            ("$type", Value::Text("app.bsky.feed.post")),
            ("bytes", Value::Bytes(&[1, 2, 3])),
            ("cid", Value::Cid(cid)),
            ("flag", Value::Bool(true)),
            (
                "list",
                Value::Array(vec![Value::Unsigned(1), Value::Signed(-5), Value::Null]),
            ),
            ("text", Value::Text("hello world")),
        ]);
        let bytes = encode_value(&rec).unwrap();
        validate_atproto_record(&bytes).unwrap();
    }

    #[test]
    fn accepts_empty_map() {
        validate_atproto_record(&[0xa0]).unwrap();
    }

    #[test]
    fn rejects_non_map_top_level() {
        assert!(validate_atproto_record(&[]).is_err());
        assert!(validate_atproto_record(&[0x00]).is_err()); // int
        assert!(validate_atproto_record(&[0x80]).is_err()); // array
        assert!(validate_atproto_record(&[0x60]).is_err()); // text
        assert!(validate_atproto_record(&[0xf6]).is_err()); // null
    }

    #[test]
    fn rejects_floats_at_any_depth() {
        // {"a": 1.5}
        let rec = Value::Map(vec![("a", Value::Float(1.5))]);
        let bytes = encode_value(&rec).unwrap();
        assert!(matches!(
            validate_atproto_record(&bytes),
            Err(CborError::DataModel(_))
        ));

        // {"a": [0.0]}
        let nested = Value::Map(vec![("a", Value::Array(vec![Value::Float(0.0)]))]);
        let bytes = encode_value(&nested).unwrap();
        assert!(matches!(
            validate_atproto_record(&bytes),
            Err(CborError::DataModel(_))
        ));
    }

    #[test]
    fn rejects_unsorted_and_duplicate_keys() {
        // {"b": 1, "a": 2}
        assert!(validate_atproto_record(&[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02]).is_err());
        // {"a": 1, "a": 2}
        assert!(validate_atproto_record(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]).is_err());
    }

    #[test]
    fn rejects_trailing_bytes() {
        assert!(validate_atproto_record(&[0xa0, 0x00]).is_err());
    }

    #[test]
    fn rejects_deep_nesting() {
        let mut data = vec![0xa1, 0x61, b'a'];
        data.extend(std::iter::repeat_n(0x81, 64));
        data.push(0x00);
        assert!(validate_atproto_record(&data).is_err());
    }

    fn has_float(v: &Value<'_>) -> bool {
        match v {
            Value::Float(_) => true,
            Value::Array(items) => items.iter().any(has_float),
            Value::Map(entries) => entries.iter().any(|(_, val)| has_float(val)),
            _ => false,
        }
    }

    proptest::proptest! {
        #[test]
        fn validate_atproto_record_matches_decode_plus_checks(
            data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)
        ) {
            let expected = match crate::cbor::decode(&data) {
                Ok(v @ Value::Map(_)) => !has_float(&v),
                _ => false,
            };
            proptest::prop_assert_eq!(validate_atproto_record(&data).is_ok(), expected);
        }
    }
}
