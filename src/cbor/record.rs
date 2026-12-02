//! Zero-allocation ATProto record CBOR validation.
//!
//! Validates that raw bytes are canonical DRISL CBOR representing a top-level
//! map conforming to the ATProto data model (no floats, sorted text keys,
//! minimal integer encodings, valid CIDv1 links, no trailing bytes).

use crate::cbor::decode::{MAX_DEPTH, utf8};
use crate::cbor::{CborError, Decoder};

/// Validate that `data` is a canonical DRISL CBOR encoding of an ATProto record
/// (top-level map, no floats, valid UTF-8, sorted unique text keys, valid tag-42
/// CIDv1 links, minimal integer encodings, and no trailing bytes).
///
/// Allocates nothing on success.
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
            dec.read_string(additional)?;
            Ok(())
        }
        3 => {
            let bytes = dec.read_string(additional)?;
            utf8(bytes)?;
            Ok(())
        }
        4 => {
            let len = dec.collection_len(additional, "array length exceeds maximum")?;
            let next_depth = depth + 1;
            for _ in 0..len {
                validate_item(dec, next_depth)?;
            }
            Ok(())
        }
        5 => {
            let len = dec.collection_len(additional, "map length exceeds maximum")?;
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
            25 => Err(CborError::InvalidCbor(
                "half-precision floats not allowed in DRISL".into(),
            )),
            26 => Err(CborError::InvalidCbor(
                "single-precision floats not allowed in DRISL".into(),
            )),
            27 => {
                let bytes = dec.read_fixed::<8>()?;
                let val = f64::from_bits(u64::from_be_bytes(bytes));
                if val.is_nan() {
                    return Err(CborError::InvalidCbor("NaN not allowed in DRISL".into()));
                }
                if val.is_infinite() {
                    return Err(CborError::InvalidCbor(
                        "Infinity not allowed in DRISL".into(),
                    ));
                }
                Err(CborError::DataModel(
                    "floats are not allowed in ATProto records".into(),
                ))
            }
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
    use proptest::prelude::*;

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
        assert!(validate_atproto_record(&[0x00]).is_err());
        assert!(validate_atproto_record(&[0x80]).is_err());
        assert!(validate_atproto_record(&[0x60]).is_err());
        assert!(validate_atproto_record(&[0xf6]).is_err());
    }

    #[test]
    fn float_error_classification_matches_drisl() {
        // Finite f64 is valid DRISL but rejected as DataModel.
        let rec = Value::Map(vec![("a", Value::Float(1.5))]);
        let bytes = encode_value(&rec).unwrap();
        assert!(matches!(
            validate_atproto_record(&bytes),
            Err(CborError::DataModel(_))
        ));

        let nested = Value::Map(vec![("a", Value::Array(vec![Value::Float(0.0)]))]);
        let bytes = encode_value(&nested).unwrap();
        assert!(matches!(
            validate_atproto_record(&bytes),
            Err(CborError::DataModel(_))
        ));

        // Half (0xf9), single (0xfa), truncated f64, NaN, Inf are InvalidCbor.
        for bad in [
            vec![0xa1, 0x61, b'a', 0xf9, 0x00, 0x00],
            vec![0xa1, 0x61, b'a', 0xfa, 0x00, 0x00, 0x00, 0x00],
            vec![0xa1, 0x61, b'a', 0xfb, 0x00, 0x00], // truncated
            vec![
                0xa1, 0x61, b'a', 0xfb, 0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ], // NaN
            vec![
                0xa1, 0x61, b'a', 0xfb, 0x7f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ], // +Inf
        ] {
            assert!(
                matches!(
                    validate_atproto_record(&bad),
                    Err(CborError::InvalidCbor(_))
                ),
                "expected InvalidCbor for {bad:02x?}"
            );
        }
    }

    #[test]
    fn rejects_unsorted_and_duplicate_keys() {
        assert!(validate_atproto_record(&[0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02]).is_err());
        assert!(validate_atproto_record(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02]).is_err());
    }

    #[test]
    fn rejects_trailing_bytes() {
        assert!(validate_atproto_record(&[0xa0, 0x00]).is_err());
    }

    #[test]
    fn depth_boundary_63_ok_64_err() {
        // Top-level map is depth 0; 62 nested arrays put leaf at depth 63 (accepted).
        let mut ok_data = vec![0xa1, 0x61, b'a'];
        ok_data.extend(std::iter::repeat_n(0x81, 62));
        ok_data.push(0x00);
        validate_atproto_record(&ok_data).unwrap();

        // One more nested array puts leaf at depth 64 (rejected).
        let mut err_data = vec![0xa1, 0x61, b'a'];
        err_data.extend(std::iter::repeat_n(0x81, 63));
        err_data.push(0x00);
        assert!(validate_atproto_record(&err_data).is_err());
    }

    #[test]
    fn rejects_malformed_drisl_edge_cases() {
        for bad in [
            // Map length > MAX_COLLECTION_LEN (500_001 = 0x0007a121)
            vec![0xba, 0x00, 0x07, 0xa1, 0x21],
            // Array length > MAX_COLLECTION_LEN inside map
            vec![0xa1, 0x61, b'a', 0x9a, 0x00, 0x07, 0xa1, 0x21],
            // Non-minimal int 0x18 0x05
            vec![0xa1, 0x61, b'a', 0x18, 0x05],
            // Unsigned integer > i64::MAX
            vec![
                0xa1, 0x61, b'a', 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
            // Unsupported tag 43
            vec![0xa1, 0x61, b'a', 0xd8, 43, 0x40],
            // Indefinite-length bytes / text / array / map
            vec![0xa1, 0x61, b'a', 0x5f, 0xff],
            vec![0xa1, 0x61, b'a', 0x7f, 0xff],
            vec![0xa1, 0x61, b'a', 0x9f, 0xff],
            vec![0xbf, 0xff],
            // Unsupported simple values 0xf7 (undefined), 0xf8 0x20
            vec![0xa1, 0x61, b'a', 0xf7],
            vec![0xa1, 0x61, b'a', 0xf8, 0x20],
            // Invalid UTF-8 in key and value
            vec![0xa1, 0x61, 0xff, 0x01],
            vec![0xa1, 0x61, b'a', 0x61, 0xff],
        ] {
            assert!(
                matches!(
                    validate_atproto_record(&bad),
                    Err(CborError::InvalidCbor(_))
                ),
                "expected InvalidCbor for {bad:02x?}"
            );
        }

        // CIDv0 inside tag 42 (34 bytes starting with 0x12 0x20, missing v1) -> InvalidCid.
        let mut cidv0 = vec![0xa1, 0x61, b'a', 0xd8, 42, 0x58, 35, 0x00, 0x12, 0x20];
        cidv0.extend_from_slice(&[0u8; 32]);
        assert!(
            matches!(
                validate_atproto_record(&cidv0),
                Err(CborError::InvalidCid(_))
            ),
            "expected InvalidCid for CIDv0"
        );
    }

    #[derive(Debug, Clone)]
    enum OwnedVal {
        Unsigned(u64),
        Signed(i64),
        Float(f64),
        Bool(bool),
        Null,
        Text(String),
        Bytes(Vec<u8>),
        Cid(Cid),
        Array(Vec<OwnedVal>),
        Map(Vec<(String, OwnedVal)>),
    }

    impl OwnedVal {
        fn has_float(&self) -> bool {
            match self {
                Self::Float(_) => true,
                Self::Array(items) => items.iter().any(Self::has_float),
                Self::Map(entries) => entries.iter().any(|(_, v)| v.has_float()),
                _ => false,
            }
        }

        fn to_borrowed(&self) -> Value<'_> {
            match self {
                Self::Unsigned(n) => Value::Unsigned(*n),
                Self::Signed(n) => Value::Signed(*n),
                Self::Float(f) => Value::Float(*f),
                Self::Bool(b) => Value::Bool(*b),
                Self::Null => Value::Null,
                Self::Text(s) => Value::Text(s),
                Self::Bytes(b) => Value::Bytes(b),
                Self::Cid(c) => Value::Cid(*c),
                Self::Array(items) => Value::Array(items.iter().map(Self::to_borrowed).collect()),
                Self::Map(entries) => Value::Map(
                    entries
                        .iter()
                        .map(|(k, v)| (k.as_str(), v.to_borrowed()))
                        .collect(),
                ),
            }
        }
    }

    fn arb_val() -> impl Strategy<Value = OwnedVal> {
        let leaf = prop_oneof![
            (0u64..=i64::MAX as u64).prop_map(OwnedVal::Unsigned),
            any::<i64>().prop_map(OwnedVal::Signed),
            (-1e6f64..1e6f64).prop_map(OwnedVal::Float),
            any::<bool>().prop_map(OwnedVal::Bool),
            Just(OwnedVal::Null),
            "[a-z0-9_]{0,16}".prop_map(OwnedVal::Text),
            prop::collection::vec(any::<u8>(), 0..16).prop_map(OwnedVal::Bytes),
            prop::collection::vec(any::<u8>(), 0..16)
                .prop_map(|b| OwnedVal::Cid(Cid::compute(Codec::Drisl, &b))),
        ];
        leaf.prop_recursive(4, 32, 4, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..4).prop_map(OwnedVal::Array),
                prop::collection::btree_map("[a-z]{1,6}", inner, 0..4)
                    .prop_map(|m| OwnedVal::Map(m.into_iter().collect())),
            ]
        })
    }

    fn has_float(v: &Value<'_>) -> bool {
        match v {
            Value::Float(_) => true,
            Value::Array(items) => items.iter().any(has_float),
            Value::Map(entries) => entries.iter().any(|(_, val)| has_float(val)),
            _ => false,
        }
    }

    proptest! {
        #[test]
        fn validate_atproto_record_matches_decode_on_random_bytes(
            data in prop::collection::vec(any::<u8>(), 0..512)
        ) {
            let expected = match crate::cbor::decode(&data) {
                Ok(v @ Value::Map(_)) => !has_float(&v),
                _ => false,
            };
            prop_assert_eq!(validate_atproto_record(&data).is_ok(), expected);
        }

        #[test]
        fn validate_atproto_record_matches_structured_records_and_mutations(
            entries in prop::collection::btree_map("[a-z]{1,6}", arb_val(), 0..6),
            flip_idx in any::<usize>(),
            flip_byte in any::<u8>(),
        ) {
            let map = OwnedVal::Map(entries.into_iter().collect());
            let mut bytes = encode_value(&map.to_borrowed()).unwrap();
            prop_assert_eq!(validate_atproto_record(&bytes).is_ok(), !map.has_float());

            // Flip a single byte and verify agreement with full decode.
            if !bytes.is_empty() {
                let idx = flip_idx % bytes.len();
                bytes[idx] ^= flip_byte;
                let expected = match crate::cbor::decode(&bytes) {
                    Ok(v @ Value::Map(_)) => !has_float(&v),
                    _ => false,
                };
                prop_assert_eq!(validate_atproto_record(&bytes).is_ok(), expected);
            }
        }
    }
}
