//! Interop, streaming-torture, DoS-bound, and property tests for `shrike::star`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{self, Cursor, Read};

use proptest::prelude::*;
use serde::Deserialize;
use shrike::cbor::{Value, encode_value};
use shrike::star::{MAGIC, Pair, ReadOptions, Reader, StarError, Writer};

#[derive(Deserialize)]
struct ValidFixture {
    comment: String,
    star_hex: String,
    decoded: DecodedStar,
}

#[derive(Deserialize)]
struct DecodedStar {
    meta: serde_json::Value,
    pairs: Vec<DecodedPair>,
}

#[derive(Deserialize)]
struct DecodedPair {
    key_hex: String,
    value_hex: String,
}

#[derive(Deserialize)]
struct InvalidFixture {
    comment: String,
    star_hex: String,
}

/// Adapter that yields at most `chunk_size` bytes per `read()` call.
struct ChunkedReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_size: usize,
}

impl<'a> ChunkedReader<'a> {
    fn new(data: &'a [u8], chunk_size: usize) -> Self {
        Self {
            data,
            pos: 0,
            chunk_size: chunk_size.max(1),
        }
    }
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() || buf.is_empty() {
            return Ok(0);
        }
        let n = (self.data.len() - self.pos)
            .min(self.chunk_size)
            .min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn hex_decode(s: &str) -> Vec<u8> {
    data_encoding::HEXLOWER_PERMISSIVE
        .decode(s.as_bytes())
        .unwrap()
}

fn read_all<R: Read>(
    reader: R,
    opts: ReadOptions,
) -> Result<(Vec<u8>, String, Vec<Pair>), StarError> {
    let r = Reader::open(reader, opts)?;
    let meta_bytes = r.meta_bytes().to_vec();
    let meta_type = r.meta_type().to_owned();
    let pairs: Result<Vec<_>, _> = r.collect();
    Ok((meta_bytes, meta_type, pairs?))
}

#[test]
fn star_interop_valid_fixtures() {
    let fixtures: Vec<ValidFixture> =
        serde_json::from_str(&std::fs::read_to_string("testdata/space/star_valid.json").unwrap())
            .unwrap();
    assert!(!fixtures.is_empty());

    for fix in &fixtures {
        let raw = hex_decode(&fix.star_hex);
        let expected_type = fix.decoded.meta["$type"].as_str().unwrap();
        let expected_pairs: Vec<Pair> = fix
            .decoded
            .pairs
            .iter()
            .map(|p| Pair {
                key: hex_decode(&p.key_hex),
                value: hex_decode(&p.value_hex),
            })
            .collect();

        // Whole slice, 1-byte chunks, and prime-sized 7-byte chunks.
        for chunk in [raw.len().max(1), 1, 7] {
            let (meta_bytes, meta_type, pairs) =
                read_all(ChunkedReader::new(&raw, chunk), ReadOptions::default()).unwrap_or_else(
                    |e| {
                        panic!(
                            "valid fixture {:?} (chunk={chunk}) failed: {e}",
                            fix.comment
                        )
                    },
                );
            assert_eq!(meta_type, expected_type, "{}", fix.comment);
            assert_eq!(pairs, expected_pairs, "{}", fix.comment);

            // Round-trip writer must reproduce exact bytes.
            if chunk == 1 {
                let mut w = Writer::new(Vec::new(), &meta_bytes).unwrap();
                for p in &pairs {
                    w.write_pair(&p.key, &p.value).unwrap();
                }
                let written = w.finish().unwrap();
                assert_eq!(written, raw, "writer mismatch on {}", fix.comment);
            }
        }

        // Truncating at any byte offset 0..raw.len() must fail cleanly.
        for cut in 0..raw.len() {
            assert!(
                read_all(Cursor::new(&raw[..cut]), ReadOptions::default()).is_err(),
                "truncation at {cut}/{} should fail for {}",
                raw.len(),
                fix.comment
            );
        }
    }
}

#[test]
fn star_interop_invalid_fixtures() {
    let fixtures: Vec<InvalidFixture> =
        serde_json::from_str(&std::fs::read_to_string("testdata/space/star_invalid.json").unwrap())
            .unwrap();
    assert!(!fixtures.is_empty());

    for fix in &fixtures {
        let raw = hex_decode(&fix.star_hex);
        for chunk in [raw.len().max(1), 1] {
            assert!(
                read_all(ChunkedReader::new(&raw, chunk), ReadOptions::default()).is_err(),
                "invalid fixture {:?} (chunk={chunk}) should fail",
                fix.comment
            );
        }
    }
}

#[test]
fn star_pre_allocation_bounds_reject_giant_frames_without_allocating() {
    // 4 GiB = 0x1_0000_0000 -> varint [0x80, 0x80, 0x80, 0x80, 0x10]
    let giant_varint = [0x80u8, 0x80, 0x80, 0x80, 0x10];

    // 1. Giant meta frame
    let mut bad_meta = Vec::from(MAGIC);
    bad_meta.extend_from_slice(&giant_varint);
    let err = Reader::open(
        Cursor::new(&bad_meta),
        ReadOptions {
            max_meta_len: Some(64 * 1024),
            ..Default::default()
        },
    )
    .err()
    .unwrap();
    assert!(
        matches!(err, StarError::FrameTooLarge { kind: "meta", .. }),
        "unexpected error: {err:?}"
    );

    // 2. Giant key frame
    let meta = encode_value(&Value::Map(vec![("$type", Value::Text("t"))])).unwrap();
    let mut bad_key = Vec::from(MAGIC);
    shrike::cbor::varint::encode_varint(meta.len() as u64, &mut bad_key);
    bad_key.extend_from_slice(&meta);
    bad_key.push(0x01);
    bad_key.extend_from_slice(&giant_varint);
    let mut r = Reader::open(
        Cursor::new(&bad_key),
        ReadOptions {
            max_key_len: Some(4 * 1024),
            ..Default::default()
        },
    )
    .unwrap();
    let err = r.next_pair().unwrap_err();
    assert!(
        matches!(err, StarError::FrameTooLarge { kind: "key", .. }),
        "unexpected error: {err:?}"
    );

    // 3. Giant value frame
    let mut bad_val = Vec::from(MAGIC);
    shrike::cbor::varint::encode_varint(meta.len() as u64, &mut bad_val);
    bad_val.extend_from_slice(&meta);
    bad_val.push(0x01);
    bad_val.push(0x01);
    bad_val.push(b'k');
    bad_val.extend_from_slice(&giant_varint);
    let mut r = Reader::open(
        Cursor::new(&bad_val),
        ReadOptions {
            max_value_len: Some(1024 * 1024),
            ..Default::default()
        },
    )
    .unwrap();
    let err = r.next_pair().unwrap_err();
    assert!(
        matches!(err, StarError::FrameTooLarge { kind: "value", .. }),
        "unexpected error: {err:?}"
    );
}

proptest! {
    #[test]
    fn star_roundtrip_arbitrary_pairs(
        meta_type in "[a-zA-Z0-9._-]{0,32}",
        pairs in prop::collection::vec(
            (prop::collection::vec(any::<u8>(), 0..64), prop::collection::vec(any::<u8>(), 0..256)),
            0..20
        ),
        chunk_size in 1usize..17,
    ) {
        let meta = encode_value(&Value::Map(vec![("$type", Value::Text(&meta_type))])).unwrap();
        let mut w = Writer::new(Vec::new(), &meta).unwrap();
        for (k, v) in &pairs {
            w.write_pair(k, v).unwrap();
        }
        let encoded = w.finish().unwrap();

        let (got_meta, got_type, got_pairs) =
            read_all(ChunkedReader::new(&encoded, chunk_size), ReadOptions::default()).unwrap();
        prop_assert_eq!(got_meta, meta);
        prop_assert_eq!(got_type, meta_type);
        prop_assert_eq!(got_pairs.len(), pairs.len());
        for (got, (k, v)) in got_pairs.iter().zip(pairs.iter()) {
            prop_assert_eq!(&got.key, k);
            prop_assert_eq!(&got.value, v);
        }
    }
}
