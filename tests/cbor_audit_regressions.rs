#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bumpalo::Bump;
use shrike::cbor::json::parse_cid;
use shrike::cbor::{Decoder, Encoder, Value, encode_text_map};

// Bug 1: Decoder::decode must restore depth when an error occurs inside a nested
// container, so subsequent decodes on the same Decoder are not poisoned.
#[test]
fn decoder_does_not_leak_depth_on_error() {
    // 63 nested 1-element arrays ending in an invalid break byte (0xff),
    // followed by a completely valid 1-element array [0] (0x81, 0x00).
    let mut data = vec![0x81u8; 63];
    data.push(0xff); // invalid inside nested array
    data.extend_from_slice(&[0x81, 0x00]); // valid [0]

    let mut dec = Decoder::new(&data);
    assert!(dec.decode().is_err());

    // The remaining bytes are a valid depth-1 array `[0]`. If `depth` was leaked
    // by the failed decode above, this fails with "maximum nesting depth exceeded".
    let val = dec
        .decode()
        .expect("subsequent valid decode must not fail with leaked depth");
    assert_eq!(val, Value::Array(vec![Value::Unsigned(0)]));
}

// Bug 2: encode_text_map must reject duplicate keys rather than emitting invalid DRISL.
#[test]
fn encode_text_map_rejects_duplicate_keys() {
    let mut buf = Vec::new();
    let mut enc = Encoder::new(&mut buf);
    let res = encode_text_map(&mut enc, &["a", "a"], |enc, _| enc.encode_u64(1));
    assert!(res.is_err(), "duplicate keys in encode_text_map must error");
}

// Bug 3: parse_cid must reject CIDs with non-minimal varints (e.g. version 1
// encoded as 2-byte varint [0x81, 0x00]).
#[test]
fn parse_cid_rejects_non_minimal_varint() {
    // [0x81, 0x00] is a non-minimal varint for version 1, followed by
    // dag-cbor (0x71), sha2-256 (0x12), len 32 (0x20), and 32 zero bytes.
    let mut raw = vec![0x81u8, 0x00, 0x71, 0x12, 0x20];
    raw.extend_from_slice(&[0u8; 32]);
    let mut b32 = data_encoding::BASE32_NOPAD.encode(&raw);
    b32.make_ascii_lowercase();
    let cid_str = format!("b{b32}");

    assert!(
        parse_cid(&cid_str).is_err(),
        "non-minimal varint CID string {cid_str} must be rejected"
    );
}

// Bug 4: decode_bump must check map length against remaining()/2 before
// allocating bump arena slice slots, since every map entry requires >= 2 bytes.
#[test]
fn bump_map_rejects_impossible_len_before_alloc() {
    // Declare a map of 1000 entries (0xb9 0x03 0xe8) with only 1000 trailing bytes
    // (1000 entries require at least 2000 bytes).
    let mut data = vec![0xb9u8, 0x03, 0xe8];
    data.extend_from_slice(&[0x00; 1000]);

    let bump = Bump::new();
    let mut dec = Decoder::new(&data);
    assert!(dec.decode_bump(&bump).is_err());
    assert_eq!(
        bump.allocated_bytes(),
        0,
        "impossible map header must be rejected before allocating in bump arena"
    );
}
