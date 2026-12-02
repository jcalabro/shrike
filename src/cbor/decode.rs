use crate::cbor::value::Value;
use crate::cbor::{CborError, Cid};

/// Maximum nesting depth for arrays and maps. Protects against stack
/// overflow from maliciously crafted deeply nested CBOR input.
/// AT Protocol records rarely nest beyond 5-6 levels; 64 is generous
/// while staying safe within default thread stack sizes (~8 MB).
pub(crate) const MAX_DEPTH: usize = 64;

/// Maximum number of elements in a single array or map. Protects against
/// OOM from crafted input claiming millions of tiny elements (each
/// `Value` is ~48 bytes in memory, so 1M elements = ~48 MB regardless
/// of input size). AT Protocol collections are bounded well below this.
pub(crate) const MAX_COLLECTION_LEN: usize = 500_000;

/// A value as [`Decoder::decode_shallow`] reads it.
pub(crate) enum Shallow<'a> {
    /// Text, as bytes checked to be UTF-8.
    Text(&'a [u8]),
    /// An array of this many items.
    Array(usize),
    /// A map of this many entries.
    Map(usize),
    /// Any other value.
    Scalar(Value<'a>),
}

/// Out-of-line error constructor to keep `String` allocation and drop glue out
/// of hot decode functions.
#[cold]
#[inline(never)]
fn err_invalid(msg: &'static str) -> CborError {
    CborError::InvalidCbor(msg.into())
}

#[cold]
#[inline(never)]
fn err_non_minimal(val: u64, form: &'static str) -> CborError {
    CborError::InvalidCbor(format!(
        "non-minimal integer encoding: value {val} should use {form} form"
    ))
}

#[cold]
#[inline(never)]
fn err_reserved_info(additional: u8) -> CborError {
    CborError::InvalidCbor(format!("reserved additional info value: {additional}"))
}

/// The UTF-8 check of text that need not become a `&str`, which ASCII passes
/// quickly.
#[inline]
pub(crate) fn utf8(bytes: &[u8]) -> Result<&[u8], CborError> {
    if bytes.is_ascii() || simdutf8::basic::from_utf8(bytes).is_ok() {
        Ok(bytes)
    } else {
        Err(err_invalid("invalid UTF-8 in text string"))
    }
}

/// Strict DRISL decoder. Rejects non-canonical input.
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Decoder<'a> {
    /// Create a decoder over the given input buffer.
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self {
        Decoder {
            buf,
            pos: 0,
            depth: 0,
        }
    }

    /// Decode one DRISL value from the buffer.
    #[inline]
    pub fn decode(&mut self) -> Result<Value<'a>, CborError> {
        self.decode_at_depth(self.depth)
    }

    #[inline]
    fn decode_at_depth(&mut self, depth: usize) -> Result<Value<'a>, CborError> {
        if depth >= MAX_DEPTH {
            return Err(err_invalid("maximum nesting depth exceeded"));
        }
        let initial_byte = self.read_byte()?;
        let major = initial_byte >> 5;
        let additional = initial_byte & 0x1f;

        match major {
            0 => {
                let n = self.read_argument(additional)?;
                // AT Protocol integers are signed 64-bit; a CBOR unsigned value
                // above i64::MAX is out of range. Reject it rather than letting
                // it round-trip and later wrap to a negative via `n as i64` in
                // the generated API layer (silent data corruption). Matches the
                // atmos reference decoder.
                if n > i64::MAX as u64 {
                    return Err(err_invalid("unsigned integer exceeds i64 range"));
                }
                Ok(Value::Unsigned(n))
            }
            1 => {
                let n = self.read_argument(additional)?;
                // -(n+1) must fit in i64. i64::MIN = -9223372036854775808, so max n is 9223372036854775807
                let val = if n <= i64::MAX as u64 {
                    -1 - (n as i64)
                } else {
                    return Err(err_invalid("negative integer too large for i64"));
                };
                Ok(Value::Signed(val))
            }
            2 => Ok(Value::Bytes(self.read_string(additional)?)),
            3 => {
                let bytes = self.read_string(additional)?;
                // simdutf8 validates UTF-8 with SIMD instructions (AVX2/SSE4.2
                // on x86, NEON on aarch64): ~4x throughput on strings > 64 bytes.
                let text = match simdutf8::basic::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(_) => return Err(err_invalid("invalid UTF-8 in text string")),
                };
                Ok(Value::Text(text))
            }
            4 => {
                let len_usize = self.collection_len(additional, "array length exceeds maximum")?;
                let capacity = len_usize.min(self.remaining());
                let mut items = Vec::with_capacity(capacity);
                let next_depth = depth + 1;
                for _ in 0..len_usize {
                    items.push(self.decode_at_depth(next_depth)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let len_usize = self.collection_len(additional, "map length exceeds maximum")?;
                let capacity = len_usize.min(self.remaining() / 2);
                let mut entries = Vec::with_capacity(capacity);
                let next_depth = depth + 1;
                // Track the raw CBOR-encoded key bytes for canonical order
                // checking. Comparing encoded bytes directly is faster than
                // decoding keys and calling cbor_key_cmp (which recomputes
                // header lengths).
                let mut prev_key_bytes: &[u8] = &[];
                for _ in 0..len_usize {
                    let key = self.read_map_key(&mut prev_key_bytes)?;
                    let value = self.decode_at_depth(next_depth)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            6 => {
                // Tag — only tag 42 is allowed
                let tag_num = self.read_argument(additional)?;
                if tag_num != 42 {
                    return Err(CborError::InvalidCbor(format!(
                        "unsupported CBOR tag: {tag_num} (only tag 42 is allowed)"
                    )));
                }
                Ok(Value::Cid(self.read_tag42_body()?))
            }
            7 => {
                // Simple values and floats
                match additional {
                    20 => Ok(Value::Bool(false)),
                    21 => Ok(Value::Bool(true)),
                    22 => Ok(Value::Null),
                    24 => {
                        // Simple value in next byte — not allowed in DRISL
                        // (simple values other than false/true/null are rejected)
                        Err(CborError::InvalidCbor("unsupported simple value".into()))
                    }
                    25 => {
                        // Half-precision float — rejected
                        Err(CborError::InvalidCbor(
                            "half-precision floats not allowed in DRISL".into(),
                        ))
                    }
                    26 => {
                        // Single-precision float — rejected
                        Err(CborError::InvalidCbor(
                            "single-precision floats not allowed in DRISL".into(),
                        ))
                    }
                    27 => {
                        // Double-precision float
                        let bytes = self.read_fixed::<8>()?;
                        let val = f64::from_bits(u64::from_be_bytes(bytes));
                        if val.is_nan() {
                            return Err(CborError::InvalidCbor("NaN not allowed in DRISL".into()));
                        }
                        if val.is_infinite() {
                            return Err(CborError::InvalidCbor(
                                "Infinity not allowed in DRISL".into(),
                            ));
                        }
                        Ok(Value::Float(val))
                    }
                    31 => Err(CborError::InvalidCbor(
                        "indefinite length not allowed in DRISL".into(),
                    )),
                    _ => {
                        // Other simple values (0-19, 23) are not allowed
                        Err(CborError::InvalidCbor(format!(
                            "unsupported simple value: {additional}"
                        )))
                    }
                }
            }
            _ => Err(CborError::InvalidCbor("invalid major type".into())),
        }
    }

    /// A CID tag wraps a byte string directly, never another container or tag.
    /// Parsing that fixed shape avoids recursion that bypasses the depth budget.
    #[inline]
    pub(crate) fn read_tag42_body(&mut self) -> Result<Cid, CborError> {
        // Fast path: standard CIDv1 (dag-cbor or raw, SHA-256) is always 39 bytes:
        // 0x58, 0x25 (bytes(37)) + 0x00 (prefix) + 0x01 (v1) + codec + 0x12, 0x20 + 32-byte hash.
        if let Some(slice) = self.buf.get(self.pos..self.pos + 39)
            && let [0x58, 0x25, 0x00, 0x01, 0x71 | 0x55, 0x12, 0x20, ..] = slice
        {
            self.pos += 39;
            return Cid::from_bytes(&slice[3..]);
        }
        self.read_tag42_body_slow()
    }

    #[cold]
    #[inline(never)]
    fn read_tag42_body_slow(&mut self) -> Result<Cid, CborError> {
        let inner = self.read_byte()?;
        if inner >> 5 != 2 {
            return Err(err_invalid("tag 42 must wrap a bytestring"));
        }
        let len = self.read_argument(inner & 0x1f)?;
        let len =
            usize::try_from(len).map_err(|_| err_invalid("length exceeds platform limits"))?;
        Cid::from_tag42_bytes(self.read_slice(len)?)
    }

    /// `decode`, with the same checks and errors, except that text stays bytes,
    /// and an array or map yields only its length and enters its nesting
    /// level: the caller reads each item (a map key with `read_map_key_utf8`,
    /// then a value), then `leave`s.
    pub(crate) fn decode_shallow(&mut self) -> Result<Shallow<'a>, CborError> {
        match self.buf.get(self.pos) {
            Some(&byte @ 0x60..=0xbf) if self.depth < MAX_DEPTH => {
                self.pos += 1;
                let additional = byte & 0x1f;
                Ok(match byte >> 5 {
                    3 => Shallow::Text(utf8(self.read_string(additional)?)?),
                    4 => Shallow::Array(self.enter(additional, "array length exceeds maximum")?),
                    _ => Shallow::Map(self.enter(additional, "map length exceeds maximum")?),
                })
            }
            // Other values, and the depth and end of input errors.
            _ => self.decode().map(Shallow::Scalar),
        }
    }

    fn enter(&mut self, additional: u8, too_long: &str) -> Result<usize, CborError> {
        let len = self.collection_len(additional, too_long)?;
        self.depth += 1;
        Ok(len)
    }

    /// Leave the array or map `decode_shallow` entered.
    pub(crate) fn leave(&mut self) {
        self.depth -= 1;
    }

    #[inline(always)]
    pub(crate) fn read_string(&mut self, additional: u8) -> Result<&'a [u8], CborError> {
        let len = self.read_argument(additional)?;
        let len = usize::try_from(len)
            .map_err(|_| CborError::InvalidCbor("length exceeds platform limits".into()))?;
        self.read_slice(len)
    }

    #[inline(always)]
    pub(crate) fn collection_len(
        &mut self,
        additional: u8,
        too_long: &str,
    ) -> Result<usize, CborError> {
        let len = self.read_argument(additional)?;
        let len = usize::try_from(len)
            .map_err(|_| CborError::InvalidCbor("length exceeds platform limits".into()))?;
        if len > MAX_COLLECTION_LEN {
            return Err(CborError::InvalidCbor(too_long.into()));
        }
        Ok(len)
    }

    /// Read typed fields without allocating a top-level generic map. The
    /// iterator shares the strict key/depth/length checks used by `decode`.
    #[cfg(any(feature = "api", test))]
    pub(crate) fn map_entries(&mut self) -> Result<MapEntries<'_, 'a>, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(CborError::InvalidCbor(
                "maximum nesting depth exceeded".into(),
            ));
        }
        let byte = self.read_byte()?;
        if byte >> 5 != 5 {
            return Err(CborError::InvalidCbor("expected map".into()));
        }
        let len = self.read_argument(byte & 0x1f)?;
        if len > MAX_COLLECTION_LEN as u64 {
            return Err(CborError::InvalidCbor("map length exceeds maximum".into()));
        }
        let parent_depth = self.depth;
        self.depth += 1;
        Ok(MapEntries {
            parent_depth,
            decoder: self,
            remaining: len as usize,
            previous: &[],
        })
    }

    /// `read_map_key`, returning the key as bytes checked to be UTF-8.
    pub(crate) fn read_map_key_utf8(
        &mut self,
        prev_key_bytes: &mut &'a [u8],
    ) -> Result<&'a [u8], CborError> {
        utf8(self.read_map_key_bytes(prev_key_bytes)?)
    }

    #[inline]
    fn read_map_key(&mut self, prev_key_bytes: &mut &'a [u8]) -> Result<&'a str, CborError> {
        let bytes = self.read_map_key_bytes(prev_key_bytes)?;
        simdutf8::basic::from_utf8(bytes)
            .map_err(|_| CborError::InvalidCbor("invalid UTF-8 in text string".into()))
    }

    #[inline]
    fn read_map_key_bytes(&mut self, prev_key_bytes: &mut &'a [u8]) -> Result<&'a [u8], CborError> {
        let key_start = self.pos;
        let key_byte = self.read_byte()?;
        let key_major = key_byte >> 5;
        if key_major != 3 {
            return Err(err_invalid("map keys must be text strings"));
        }
        let key_additional = key_byte & 0x1f;
        let key_len = self.read_argument(key_additional)?;
        let key_len_usize =
            usize::try_from(key_len).map_err(|_| err_invalid("length exceeds platform limits"))?;
        let key_bytes = self.read_slice(key_len_usize)?;
        let key_encoded = &self.buf[key_start..self.pos];

        // Check canonical order by comparing raw CBOR-encoded key
        // bytes. DRISL canonical ordering is defined as: shorter
        // encoded form first, then lexicographic — which is exactly
        // what byte-wise comparison of the encoded keys gives us.
        if !prev_key_bytes.is_empty() {
            match (*prev_key_bytes).cmp(key_encoded) {
                std::cmp::Ordering::Greater => {
                    return Err(err_invalid("map keys not in canonical sort order"));
                }
                std::cmp::Ordering::Equal => {
                    return Err(err_invalid("duplicate map key"));
                }
                std::cmp::Ordering::Less => {}
            }
        }
        *prev_key_bytes = key_encoded;

        Ok(key_bytes)
    }

    /// Typed text decoding without constructing a generic Value. Shares the
    /// same canonical length, UTF-8, bounds, and depth rules as decode().
    #[cfg(feature = "api")]
    #[inline]
    pub(crate) fn text(&mut self) -> Result<&'a str, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(CborError::InvalidCbor(
                "maximum nesting depth exceeded".into(),
            ));
        }
        let byte = self.read_byte()?;
        if byte >> 5 != 3 {
            return Err(CborError::InvalidCbor("expected text".into()));
        }
        let len = usize::try_from(self.read_argument(byte & 0x1f)?)
            .map_err(|_| CborError::InvalidCbor("length exceeds platform limits".into()))?;
        let bytes = self.read_slice(len)?;
        simdutf8::basic::from_utf8(bytes)
            .map_err(|_| CborError::InvalidCbor("invalid UTF-8 in text string".into()))
    }

    /// How many bytes have been consumed so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Whether all input has been consumed.
    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Return a reference to the full input buffer.
    pub fn raw_input(&self) -> &'a [u8] {
        self.buf
    }

    /// How many bytes remain in the buffer.
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    // --- Internal helpers ---

    #[inline(always)]
    pub(crate) fn read_byte(&mut self) -> Result<u8, CborError> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(err_invalid("unexpected end of input"));
        };
        self.pos += 1;
        Ok(b)
    }

    #[inline(always)]
    pub(crate) fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], CborError> {
        if self.buf.len() - self.pos < N {
            return Err(err_invalid("unexpected end of input"));
        }
        let mut arr = [0u8; N];
        arr.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += N;
        Ok(arr)
    }

    #[inline(always)]
    pub(crate) fn read_slice(&mut self, len: usize) -> Result<&'a [u8], CborError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| err_invalid("length overflow"))?;
        if end > self.buf.len() {
            return Err(err_invalid("unexpected end of input"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Read the argument value from additional info, enforcing minimal encoding.
    #[inline(always)]
    pub(crate) fn read_argument(&mut self, additional: u8) -> Result<u64, CborError> {
        match additional {
            0..=23 => Ok(additional as u64),
            24 => {
                let val = self.read_byte()? as u64;
                if val < 24 {
                    return Err(err_non_minimal(val, "inline"));
                }
                Ok(val)
            }
            25 => {
                let bytes = self.read_fixed::<2>()?;
                let val = u16::from_be_bytes(bytes) as u64;
                if val <= 255 {
                    return Err(err_non_minimal(val, "1-byte"));
                }
                Ok(val)
            }
            26 => {
                let bytes = self.read_fixed::<4>()?;
                let val = u32::from_be_bytes(bytes) as u64;
                if val <= 65535 {
                    return Err(err_non_minimal(val, "2-byte"));
                }
                Ok(val)
            }
            27 => {
                let bytes = self.read_fixed::<8>()?;
                let val = u64::from_be_bytes(bytes);
                if val <= 4294967295 {
                    return Err(err_non_minimal(val, "4-byte"));
                }
                Ok(val)
            }
            28..=30 => Err(err_reserved_info(additional)),
            31 => Err(err_invalid("indefinite length not allowed in DRISL")),
            _ => Err(err_invalid("invalid additional info")),
        }
    }
}

/// Lending the decoder through this iterator keeps depth accounting active
/// while each value is decoded, and restores it on success or early error.
#[cfg(any(feature = "api", test))]
pub(crate) struct MapEntries<'d, 'a> {
    decoder: &'d mut Decoder<'a>,
    parent_depth: usize,
    remaining: usize,
    previous: &'a [u8],
}

#[cfg(any(feature = "api", test))]
impl<'a> MapEntries<'_, 'a> {
    /// Consume a known, canonically encoded schema key when it is next. A miss
    /// leaves the decoder unchanged for the ordinary unknown-field path.
    /// `encoded` is a complete text key emitted by the code generator.
    #[cfg(feature = "api")]
    #[inline]
    pub(crate) fn try_field(
        &mut self,
        encoded: &'static [u8],
        decode: impl FnOnce(&mut Decoder<'a>) -> Result<(), CborError>,
    ) -> Result<bool, CborError> {
        if self.remaining == 0 || !self.decoder.buf[self.decoder.pos..].starts_with(encoded) {
            return Ok(false);
        }
        if !self.previous.is_empty() && self.previous >= encoded {
            return Err(CborError::InvalidCbor(
                "duplicate or noncanonical map key".into(),
            ));
        }
        self.remaining -= 1;
        self.decoder.pos += encoded.len();
        self.previous = encoded;
        let result = decode(self.decoder);
        if result.is_err() {
            self.remaining = 0;
        }
        result.map(|()| true)
    }

    /// Generated code can prove known literal keys are UTF-8 by matching bytes.
    /// It MUST validate unknown keys before using or preserving them. Wire
    /// lengths, duplicate rejection, ordering, and nesting remain checked here.
    #[cfg(feature = "api")]
    #[inline]
    pub(crate) fn next_raw<T>(
        &mut self,
        decode: impl FnOnce(&'a [u8], &mut Decoder<'a>) -> Result<T, CborError>,
    ) -> Option<Result<T, CborError>> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let result = self
            .decoder
            .read_map_key_bytes(&mut self.previous)
            .and_then(|key| decode(key, self.decoder));
        if result.is_err() {
            self.remaining = 0;
        }
        Some(result)
    }

    /// Decode each field in place. Nested typed maps share the same depth
    /// budget and key checks; the callback must consume exactly one value.
    pub(crate) fn next_with<T>(
        &mut self,
        decode: impl FnOnce(&'a str, &mut Decoder<'a>) -> Result<T, CborError>,
    ) -> Option<Result<T, CborError>> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let result = self
            .decoder
            .read_map_key(&mut self.previous)
            .and_then(|key| decode(key, self.decoder));
        if result.is_err() {
            self.remaining = 0;
        }
        Some(result)
    }
}

#[cfg(any(feature = "api", test))]
impl<'a> Iterator for MapEntries<'_, 'a> {
    type Item = Result<(&'a str, Value<'a>), CborError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_with(|key, decoder| Ok((key, decoder.decode()?)))
    }
}

#[cfg(any(feature = "api", test))]
impl Drop for MapEntries<'_, '_> {
    fn drop(&mut self) {
        self.decoder.depth = self.parent_depth;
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
    use crate::cbor::{Codec, encode_value};

    fn decode_one(data: &[u8]) -> Value<'_> {
        crate::cbor::decode(data).unwrap()
    }

    fn check_map_paths(data: &[u8]) {
        let mut materialized = Decoder::new(data);
        let expected = materialized.decode().and_then(|v| match v {
            Value::Map(entries) => Ok(entries),
            _ => Err(CborError::InvalidCbor("expected map".into())),
        });
        let mut streamed = Decoder::new(data);
        let actual = streamed
            .map_entries()
            .and_then(|it| it.collect::<Result<Vec<_>, _>>());
        match (expected, actual) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a, b);
                assert_eq!(materialized.remaining(), streamed.remaining());
            }
            (Err(_), Err(_)) => {}
            (a, b) => panic!("map paths disagree for {data:?}: {a:?} vs {b:?}"),
        }
        assert_eq!(streamed.depth, 0);
    }

    #[test]
    fn streaming_map_boundaries_and_truncation() {
        for data in [
            vec![0xa0],
            vec![0xa1, 0x61, b'a', 1],
            vec![0xa2, 0x61, b'a', 1, 0x61, b'a', 2],
            vec![0xa2, 0x61, b'b', 1, 0x61, b'a', 2],
            vec![0xa1, 0x61, 0xff, 1],
            vec![0xa1, 1, 1],
            vec![0xba, 0, 0x10, 0, 0],
            vec![0xb8, 1, 0x61, b'a', 1],
        ] {
            for end in 0..=data.len() {
                check_map_paths(&data[..end]);
            }
        }
        for depth in [0, 1, 62, 63, 64, 65] {
            let mut data = vec![0xa1, 0x61, b'a'];
            data.extend(std::iter::repeat_n(0x81, depth));
            data.push(0);
            check_map_paths(&data);
        }
        let fixture = include_bytes!("../../benches/fixtures/record_like.cbor");
        for end in 0..=fixture.len() {
            check_map_paths(&fixture[..end]);
        }
    }

    #[cfg(feature = "api")]
    fn check_typed_paths(data: &[u8]) {
        use crate::api::app::bsky::FeedLike;
        let expected = crate::cbor::decode(data)
            .and_then(FeedLike::from_cbor_value)
            .and_then(|v| v.to_cbor());
        let actual = FeedLike::from_cbor(data).and_then(|v| v.to_cbor());
        match (expected, actual) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(_), Err(_)) => {}
            (a, b) => panic!("typed paths disagree for {data:?}: {a:?} vs {b:?}"),
        }
    }

    #[cfg(feature = "api")]
    #[test]
    fn typed_stream_matches_materialized_on_mutated_records() {
        let fixture = include_bytes!("../../benches/fixtures/record_like.cbor");
        let mut data = fixture.to_vec();
        for index in 0..data.len() {
            check_typed_paths(&data[..index]);
            for byte in 0..=255 {
                data[index] = byte;
                check_typed_paths(&data);
            }
            data[index] = fixture[index];
        }
        check_typed_paths(fixture);
        // Unknown nested fields must observe the same global depth budget,
        // including inside a known struct decoded directly from the stream.
        for depth in [0, 60, 61, 62, 63, 64, 65] {
            let mut like = crate::api::app::bsky::FeedLike::from_cbor(fixture).unwrap();
            let mut nested = vec![0x81; depth];
            nested.push(0);
            like.subject.extra_cbor.push(("unknown".into(), nested));
            check_typed_paths(&like.to_cbor().unwrap());
        }
    }

    #[test]
    fn streaming_map_sequence_and_early_drop() {
        let mut decoder = Decoder::new(&[0xa1, 0x61, b'a', 1, 2]);
        assert_eq!(
            decoder
                .map_entries()
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            vec![("a", Value::Unsigned(1))]
        );
        assert_eq!(decoder.decode().unwrap(), Value::Unsigned(2));
        let mut decoder = Decoder::new(&[0xa1, 0x61, b'a', 1]);
        drop(decoder.map_entries().unwrap());
        assert_eq!(decoder.depth, 0);
        // Early drop does not promise to skip unread fields.
        assert_eq!(decoder.remaining(), 3);
    }

    proptest::proptest! {
        #[test]
        fn streaming_map_matches_materialized(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..1024)) {
            check_map_paths(&data);
            for count in [0xa1, 0xa2, 0xa5] {
                let mut map = vec![count];
                map.extend_from_slice(&data);
                check_map_paths(&map);
            }
        }
    }

    #[test]
    fn decode_unsigned() {
        assert_eq!(decode_one(&[0x00]), Value::Unsigned(0));
        assert_eq!(decode_one(&[0x17]), Value::Unsigned(23));
        assert_eq!(decode_one(&[0x18, 0x18]), Value::Unsigned(24));
        assert_eq!(decode_one(&[0x18, 0xff]), Value::Unsigned(255));
        assert_eq!(decode_one(&[0x19, 0x01, 0x00]), Value::Unsigned(256));
    }

    #[test]
    fn decode_negative() {
        assert_eq!(decode_one(&[0x20]), Value::Signed(-1));
        assert_eq!(decode_one(&[0x37]), Value::Signed(-24));
        assert_eq!(decode_one(&[0x38, 0x18]), Value::Signed(-25));
    }

    #[test]
    fn decode_text() {
        match decode_one(b"\x65hello") {
            Value::Text(s) => assert_eq!(s, "hello"),
            other => panic!("expected text, got {other:?}"),
        }
    }

    #[test]
    fn decode_bytes() {
        match decode_one(&[0x42, 0xDE, 0xAD]) {
            Value::Bytes(b) => assert_eq!(b, &[0xDE, 0xAD]),
            other => panic!("expected bytes, got {other:?}"),
        }
    }

    #[test]
    fn decode_bool_and_null() {
        assert_eq!(decode_one(&[0xf5]), Value::Bool(true));
        assert_eq!(decode_one(&[0xf4]), Value::Bool(false));
        assert_eq!(decode_one(&[0xf6]), Value::Null);
    }

    #[test]
    fn decode_float64() {
        let buf = [0xfb, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(decode_one(&buf), Value::Float(0.0));
    }

    #[test]
    fn decode_array() {
        let buf = [0x83, 0x01, 0x02, 0x03];
        match decode_one(&buf) {
            Value::Array(items) => {
                assert_eq!(items.len(), 3);
                assert_eq!(items[0], Value::Unsigned(1));
            }
            other => panic!("expected array, got {other:?}"),
        }
    }

    #[test]
    fn decode_map() {
        // {"a": 1}
        let buf = [0xa1, 0x61, 0x61, 0x01];
        match decode_one(&buf) {
            Value::Map(entries) => {
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].0, "a");
                assert_eq!(entries[0].1, Value::Unsigned(1));
            }
            other => panic!("expected map, got {other:?}"),
        }
    }

    // --- Rejection tests ---

    #[test]
    fn reject_indefinite_length() {
        assert!(crate::cbor::decode(&[0x5f]).is_err()); // indefinite bytes
        assert!(crate::cbor::decode(&[0x7f]).is_err()); // indefinite text
        assert!(crate::cbor::decode(&[0x9f]).is_err()); // indefinite array
        assert!(crate::cbor::decode(&[0xbf]).is_err()); // indefinite map
    }

    #[test]
    fn reject_non_minimal_int() {
        // 23 encoded with additional info 24 (should be inline)
        assert!(crate::cbor::decode(&[0x18, 0x17]).is_err());
        // 255 encoded with additional info 25 (should use 1-byte form)
        assert!(crate::cbor::decode(&[0x19, 0x00, 0xff]).is_err());
    }

    #[test]
    fn reject_unsorted_map_keys() {
        // {"b": 1, "a": 2}
        let buf = [0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02];
        assert!(crate::cbor::decode(&buf).is_err());
    }

    #[test]
    fn reject_duplicate_map_keys() {
        // {"a": 1, "a": 2}
        let buf = [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02];
        assert!(crate::cbor::decode(&buf).is_err());
    }

    #[test]
    fn reject_non_string_map_key() {
        // {1: 2}
        let buf = [0xa1, 0x01, 0x02];
        assert!(crate::cbor::decode(&buf).is_err());
    }

    #[test]
    fn reject_half_float() {
        assert!(crate::cbor::decode(&[0xf9, 0x00, 0x00]).is_err());
    }

    #[test]
    fn reject_single_float() {
        assert!(crate::cbor::decode(&[0xfa, 0x00, 0x00, 0x00, 0x00]).is_err());
    }

    #[test]
    fn reject_nan() {
        assert!(
            crate::cbor::decode(&[0xfb, 0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err()
        );
    }

    #[test]
    fn reject_infinity() {
        // +Infinity
        assert!(
            crate::cbor::decode(&[0xfb, 0x7f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err()
        );
        // -Infinity
        assert!(
            crate::cbor::decode(&[0xfb, 0xff, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err()
        );
    }

    #[test]
    fn reject_tag_not_42() {
        // Tag 1 (datetime)
        assert!(crate::cbor::decode(&[0xc1, 0x00]).is_err());
    }

    #[test]
    fn reject_trailing_data() {
        assert!(crate::cbor::decode(&[0x01, 0x02]).is_err());
    }

    // --- Additional spec-mandated rejection tests (L1) ---

    #[test]
    fn reject_empty_input() {
        assert!(crate::cbor::decode(&[]).is_err());
    }

    #[test]
    fn reject_invalid_utf8_text() {
        // major 3 (text), len 2, then bytes 0xFF 0xFE (not valid UTF-8).
        assert!(crate::cbor::decode(&[0x62, 0xFF, 0xFE]).is_err());
    }

    #[test]
    fn reject_reserved_additional_info() {
        // additional info 28, 29, 30 are reserved across major types.
        for major in [0x00u8, 0x20, 0x40, 0x60] {
            for ai in [28u8, 29, 30] {
                assert!(
                    crate::cbor::decode(&[major | ai]).is_err(),
                    "major {major:#x} ai {ai} must be rejected"
                );
            }
        }
    }

    #[test]
    fn reject_tag42_non_bytestring() {
        // tag 42 (0xd8 0x2a) wrapping an integer instead of a bytestring.
        assert!(crate::cbor::decode(&[0xd8, 0x2a, 0x01]).is_err());
    }

    #[test]
    fn reject_nested_cid_tags_without_recursing() {
        // Found by the record JSON differential fuzzer. Tags must wrap bytes
        // directly; nesting them must not bypass the container depth limit.
        let mut bytes = [0xd8, 0x2a].repeat(65_536);
        bytes.push(0x40);
        assert!(crate::cbor::decode(&bytes).is_err());
        let arena = bumpalo::Bump::new();
        assert!(Decoder::new(&bytes).decode_bump(&arena).is_err());
        for inner in [0x00, 0x60, 0x80, 0xa0, 0xf6, 0xd8] {
            let bytes = [0xd8, 0x2a, inner];
            assert!(crate::cbor::decode(&bytes).is_err());
            assert!(Decoder::new(&bytes).decode_bump(&arena).is_err());
        }
    }

    #[test]
    fn reject_tag42_bad_multibase_prefix() {
        // tag 42 + bytestring of 37 bytes whose leading byte is 0x01 (must be
        // 0x00 multibase prefix).
        let mut buf = vec![0xd8, 0x2a, 0x58, 0x25, 0x01];
        buf.extend_from_slice(&[0u8; 36]);
        assert!(crate::cbor::decode(&buf).is_err());
    }

    #[test]
    fn map_key_order_boundary_23_24_bytes() {
        // A 23-byte key sorts before a 24-byte key (the latter needs a 2-byte
        // header), so {<23-byte>:0, <24-byte>:0} is canonical and must decode;
        // the reverse order must be rejected.
        let k23 = "a".repeat(23);
        let k24 = "a".repeat(24);
        let canonical = {
            let mut enc = Vec::new();
            let mut e = crate::cbor::Encoder::new(&mut enc);
            e.encode_map_header(2).unwrap();
            e.encode_text(&k23).unwrap();
            e.encode_u64(0).unwrap();
            e.encode_text(&k24).unwrap();
            e.encode_u64(0).unwrap();
            enc
        };
        assert!(crate::cbor::decode(&canonical).is_ok());

        let reversed = {
            let mut enc = Vec::new();
            let mut e = crate::cbor::Encoder::new(&mut enc);
            e.encode_map_header(2).unwrap();
            e.encode_text(&k24).unwrap();
            e.encode_u64(0).unwrap();
            e.encode_text(&k23).unwrap();
            e.encode_u64(0).unwrap();
            enc
        };
        assert!(
            crate::cbor::decode(&reversed).is_err(),
            "longer-then-shorter key order must be rejected"
        );
    }

    // --- Roundtrip tests ---

    #[test]
    fn roundtrip_complex() {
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
        let decoded = crate::cbor::decode(&encoded).unwrap();
        // Re-encode and compare bytes to verify roundtrip
        let re_encoded = encode_value(&decoded).unwrap();
        assert_eq!(encoded, re_encoded);
    }

    #[test]
    fn roundtrip_deterministic() {
        let val = Value::Map(vec![("b", Value::Unsigned(2)), ("a", Value::Unsigned(1))]);
        let first = encode_value(&val).unwrap();
        for _ in 0..10 {
            assert_eq!(encode_value(&val).unwrap(), first);
        }
    }

    // --- Security: depth and length limits ---

    #[test]
    fn reject_deeply_nested_arrays() {
        // Build [[[[...]]]] nested 65 levels deep — just over MAX_DEPTH (64)
        let mut buf = vec![0x81; 65]; // 65 x "array of 1 element"
        buf.push(0x00); // innermost value: unsigned 0
        let result = crate::cbor::decode(&buf);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("nesting depth"),
            "expected depth error, got: {err}"
        );
    }

    #[test]
    fn reject_deeply_nested_maps() {
        // Build {"a":{"a":{"a":...}}} nested 65 levels deep
        let map_entry: [u8; 3] = [0xa1, 0x61, 0x61]; // map(1) + text("a")
        let mut buf: Vec<u8> = map_entry.iter().copied().cycle().take(3 * 65).collect();
        buf.push(0x00); // innermost value: unsigned 0
        let result = crate::cbor::decode(&buf);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("nesting depth"),
            "expected depth error, got: {err}"
        );
    }

    #[test]
    fn accept_moderate_nesting() {
        // 50 levels of nesting should be fine (well under MAX_DEPTH=64)
        let mut buf = vec![0x81; 50]; // 50 x "array of 1"
        buf.push(0x00); // unsigned 0
        assert!(crate::cbor::decode(&buf).is_ok());
    }

    #[test]
    fn reject_huge_array_length() {
        // Array claiming 2^32 elements — exceeds MAX_COLLECTION_LEN
        let buf = [
            0x9a, // array, 4-byte length
            0x00, 0x10, 0x00, 0x00, // 1,048,576 elements
        ];
        let result = crate::cbor::decode(&buf);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("exceeds maximum"),
            "expected length error, got: {err}"
        );
    }

    #[test]
    fn reject_unsigned_over_i64_max() {
        // 0x1b + 8 bytes: u64 value just above i64::MAX (0x8000000000000000).
        // AT Protocol integers are signed 64-bit; this must be rejected, not
        // round-tripped (the generated layer would wrap it negative via `as i64`).
        let buf = [0x1b, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(crate::cbor::decode(&buf).is_err());
        // u64::MAX must also be rejected.
        let buf_max = [0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(crate::cbor::decode(&buf_max).is_err());
    }

    #[test]
    fn accept_unsigned_at_i64_max() {
        // i64::MAX (0x7fffffffffffffff) is the largest valid integer and must
        // decode successfully.
        let buf = [0x1b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(decode_one(&buf), Value::Unsigned(i64::MAX as u64));
    }

    #[test]
    fn reject_huge_map_length() {
        // Map claiming 1M entries
        let buf = [
            0xba, // map, 4-byte length
            0x00, 0x10, 0x00, 0x00, // 1,048,576 entries
        ];
        let result = crate::cbor::decode(&buf);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("exceeds maximum"),
            "expected length error, got: {err}"
        );
    }
}
