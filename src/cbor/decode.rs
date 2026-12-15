use crate::cbor::cid::Codec;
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

/// Compact 8-byte internal decode error so every hot internal `Result<T, DecodeErr>`
/// returns in CPU registers without stack `sret` spills or `String` drop glue.
#[derive(Clone, Copy)]
pub(crate) struct DecodeErr {
    kind: ErrKind,
    arg: u32,
}

#[derive(Clone, Copy)]
#[repr(u8)]
pub(crate) enum ErrKind {
    Eof,
    MaxDepth,
    LengthOverflow,
    PlatformLimits,
    ArrayTooLong,
    MapTooLong,
    ArrayExceedsInput,
    MapExceedsInput,
    NonMinimalInline,
    NonMinimal1,
    NonMinimal2,
    NonMinimal4,
    ReservedInfo,
    Indefinite,
    UnsignedRange,
    NegativeRange,
    InvalidUtf8,
    MapKeyNotText,
    KeyOrder,
    DuplicateKey,
    #[cfg(any(feature = "api", test))]
    ExpectedMap,
    ExpectedText,
    ExpectedBytes,
    ExpectedInt,
    #[cfg(any(feature = "api", feature = "streaming", feature = "sync"))]
    ExpectedBool,
    #[cfg(any(feature = "api", feature = "streaming", feature = "sync"))]
    ExpectedArray,
    ExpectedCid,
    UnsupportedTag,
    UnsupportedTagLarge,
    Tag42NotBytes,
    Tag42Prefix,
    CidLen,
    CidVersion,
    CidCodec,
    CidHash,
    Simple24,
    SimpleOther,
    HalfFloat,
    SingleFloat,
    NanFloat,
    InfFloat,
    FloatDisallowed,
}

impl DecodeErr {
    #[inline(always)]
    pub(crate) const fn new(kind: ErrKind) -> Self {
        Self { kind, arg: 0 }
    }

    #[inline(always)]
    pub(crate) const fn with_arg(kind: ErrKind, arg: u32) -> Self {
        Self { kind, arg }
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn into_cbor_error(self) -> CborError {
        match self.kind {
            ErrKind::Eof => CborError::InvalidCbor("unexpected end of input".into()),
            ErrKind::MaxDepth => CborError::InvalidCbor("maximum nesting depth exceeded".into()),
            ErrKind::LengthOverflow => CborError::InvalidCbor("length overflow".into()),
            ErrKind::PlatformLimits => {
                CborError::InvalidCbor("length exceeds platform limits".into())
            }
            ErrKind::ArrayTooLong => CborError::InvalidCbor("array length exceeds maximum".into()),
            ErrKind::MapTooLong => CborError::InvalidCbor("map length exceeds maximum".into()),
            ErrKind::ArrayExceedsInput => {
                CborError::InvalidCbor("array length exceeds remaining input".into())
            }
            ErrKind::MapExceedsInput => {
                CborError::InvalidCbor("map length exceeds remaining input".into())
            }
            ErrKind::NonMinimalInline => CborError::InvalidCbor(format!(
                "non-minimal integer encoding: value {} should use inline form",
                self.arg
            )),
            ErrKind::NonMinimal1 => CborError::InvalidCbor(format!(
                "non-minimal integer encoding: value {} should use 1-byte form",
                self.arg
            )),
            ErrKind::NonMinimal2 => CborError::InvalidCbor(format!(
                "non-minimal integer encoding: value {} should use 2-byte form",
                self.arg
            )),
            ErrKind::NonMinimal4 => CborError::InvalidCbor(format!(
                "non-minimal integer encoding: value {} should use 4-byte form",
                self.arg
            )),
            ErrKind::ReservedInfo => {
                CborError::InvalidCbor(format!("reserved additional info value: {}", self.arg))
            }
            ErrKind::Indefinite => {
                CborError::InvalidCbor("indefinite length not allowed in DRISL".into())
            }
            ErrKind::UnsignedRange => {
                CborError::InvalidCbor("unsigned integer exceeds i64 range".into())
            }
            ErrKind::NegativeRange => {
                CborError::InvalidCbor("negative integer too large for i64".into())
            }
            ErrKind::InvalidUtf8 => CborError::InvalidCbor("invalid UTF-8 in text string".into()),
            ErrKind::MapKeyNotText => {
                CborError::InvalidCbor("map keys must be text strings".into())
            }
            ErrKind::KeyOrder => {
                CborError::InvalidCbor("map keys not in canonical sort order".into())
            }
            ErrKind::DuplicateKey => CborError::InvalidCbor("duplicate map key".into()),
            #[cfg(any(feature = "api", test))]
            ErrKind::ExpectedMap => CborError::InvalidCbor("expected map".into()),
            ErrKind::ExpectedText => CborError::InvalidCbor("expected text".into()),
            ErrKind::ExpectedBytes => CborError::InvalidCbor("expected bytes".into()),
            ErrKind::ExpectedInt => CborError::InvalidCbor("expected integer".into()),
            #[cfg(any(feature = "api", feature = "streaming", feature = "sync"))]
            ErrKind::ExpectedBool => CborError::InvalidCbor("expected boolean".into()),
            #[cfg(any(feature = "api", feature = "streaming", feature = "sync"))]
            ErrKind::ExpectedArray => CborError::InvalidCbor("expected array".into()),
            ErrKind::ExpectedCid => CborError::InvalidCbor("expected CID link".into()),
            ErrKind::UnsupportedTag => CborError::InvalidCbor(format!(
                "unsupported CBOR tag: {} (only tag 42 is allowed)",
                self.arg
            )),
            ErrKind::UnsupportedTagLarge => {
                CborError::InvalidCbor("unsupported CBOR tag (only tag 42 is allowed)".into())
            }
            ErrKind::Tag42NotBytes => {
                CborError::InvalidCbor("tag 42 must wrap a bytestring".into())
            }
            ErrKind::Tag42Prefix => CborError::InvalidCid("missing tag 42 prefix".into()),
            ErrKind::CidLen => CborError::InvalidCid("wrong length".into()),
            ErrKind::CidVersion => CborError::InvalidCid("unsupported CID version".into()),
            ErrKind::CidCodec => CborError::InvalidCid("unsupported codec".into()),
            ErrKind::CidHash => CborError::InvalidCid("unsupported hash".into()),
            ErrKind::Simple24 => CborError::InvalidCbor("unsupported simple value".into()),
            ErrKind::SimpleOther => {
                CborError::InvalidCbor(format!("unsupported simple value: {}", self.arg))
            }
            ErrKind::HalfFloat => {
                CborError::InvalidCbor("half-precision floats not allowed in DRISL".into())
            }
            ErrKind::SingleFloat => {
                CborError::InvalidCbor("single-precision floats not allowed in DRISL".into())
            }
            ErrKind::NanFloat => CborError::InvalidCbor("NaN not allowed in DRISL".into()),
            ErrKind::InfFloat => CborError::InvalidCbor("Infinity not allowed in DRISL".into()),
            ErrKind::FloatDisallowed => {
                CborError::DataModel("floats are not allowed in ATProto records".into())
            }
        }
    }
}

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

/// Fast UTF-8 validation to `&str`: avoids `simdutf8`'s atomic `FnPtr` indirect
/// call overhead on short strings (< 64B, where `simdutf8` delegates back to
/// `core::str::from_utf8` anyway), while using SIMD for strings >= 64B.
#[inline(always)]
pub(crate) fn str_from_utf8_fast(bytes: &[u8]) -> Result<&str, DecodeErr> {
    let ok = if bytes.len() < 64 {
        std::str::from_utf8(bytes).ok()
    } else {
        simdutf8::basic::from_utf8(bytes).ok()
    };
    ok.ok_or(DecodeErr::new(ErrKind::InvalidUtf8))
}

/// Fast UTF-8 check when `&[u8]` is sufficient.
#[inline(always)]
pub(crate) fn utf8_fast(bytes: &[u8]) -> Result<&[u8], DecodeErr> {
    if bytes.is_ascii()
        || (bytes.len() < 64 && std::str::from_utf8(bytes).is_ok())
        || (bytes.len() >= 64 && simdutf8::basic::from_utf8(bytes).is_ok())
    {
        Ok(bytes)
    } else {
        Err(DecodeErr::new(ErrKind::InvalidUtf8))
    }
}

/// Fast UTF-8 validation returning `CborError` for generated API decoders.
#[cfg(feature = "api")]
#[inline]
pub(crate) fn str_from_utf8_cbor(bytes: &[u8]) -> Result<&str, CborError> {
    str_from_utf8_fast(bytes).map_err(DecodeErr::into_cbor_error)
}

/// Match common ATProto CBOR map keys directly to `'static` `&str` literals,
/// bypassing UTF-8 validation completely on >99% of real map keys.
#[inline(always)]
pub(crate) fn match_known_key(bytes: &[u8]) -> Option<&'static str> {
    Some(match bytes {
        b"e" => "e",
        b"k" => "k",
        b"l" => "l",
        b"p" => "p",
        b"t" => "t",
        b"v" => "v",
        b"op" => "op",
        b"alt" => "alt",
        b"cid" => "cid",
        b"did" => "did",
        b"ops" => "ops",
        b"ref" => "ref",
        b"rev" => "rev",
        b"seq" => "seq",
        b"sig" => "sig",
        b"uri" => "uri",
        b"url" => "url",
        b"val" => "val",
        b"cts" => "cts",
        b"exp" => "exp",
        b"neg" => "neg",
        b"src" => "src",
        b"ver" => "ver",
        b"data" => "data",
        b"name" => "name",
        b"path" => "path",
        b"prev" => "prev",
        b"repo" => "repo",
        b"root" => "root",
        b"size" => "size",
        b"tags" => "tags",
        b"text" => "text",
        b"time" => "time",
        b"$type" => "$type",
        b"blobs" => "blobs",
        b"embed" => "embed",
        b"image" => "image",
        b"index" => "index",
        b"langs" => "langs",
        b"media" => "media",
        b"reply" => "reply",
        b"since" => "since",
        b"thumb" => "thumb",
        b"title" => "title",
        b"value" => "value",
        b"video" => "video",
        b"width" => "width",
        b"action" => "action",
        b"active" => "active",
        b"author" => "author",
        b"avatar" => "avatar",
        b"banner" => "banner",
        b"blocks" => "blocks",
        b"commit" => "commit",
        b"facets" => "facets",
        b"handle" => "handle",
        b"height" => "height",
        b"images" => "images",
        b"labels" => "labels",
        b"parent" => "parent",
        b"reason" => "reason",
        b"record" => "record",
        b"status" => "status",
        b"tooBig" => "tooBig",
        b"values" => "values",
        b"byteEnd" => "byteEnd",
        b"subject" => "subject",
        b"version" => "version",
        b"captions" => "captions",
        b"external" => "external",
        b"features" => "features",
        b"mimeType" => "mimeType",
        b"byteStart" => "byteStart",
        b"createdAt" => "createdAt",
        b"indexedAt" => "indexedAt",
        b"operation" => "operation",
        b"collection" => "collection",
        b"aspectRatio" => "aspectRatio",
        b"description" => "description",
        b"displayName" => "displayName",
        _ => return None,
    })
}

/// Validate that `data` is canonical DRISL CBOR representing a top-level map
/// with no trailing bytes, without allocating any `Value` or `Vec`.
pub(crate) fn validate_drisl_map(data: &[u8]) -> Result<(), CborError> {
    if data.is_empty() {
        return Err(err_invalid("unexpected end of input"));
    }
    if data[0] >> 5 != 5 {
        return Err(err_invalid("expected map"));
    }
    let mut dec = Decoder::new(data);
    dec.skip_fast::<true>(0)
        .map_err(DecodeErr::into_cbor_error)?;
    if !dec.is_empty() {
        return Err(err_invalid("trailing data after value"));
    }
    Ok(())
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
        self.decode_fast(self.depth)
            .map_err(DecodeErr::into_cbor_error)
    }

    /// Validate and skip one DRISL value without allocating.
    #[inline]
    pub(crate) fn skip_value(&mut self) -> Result<(), CborError> {
        self.skip_fast::<true>(self.depth)
            .map_err(DecodeErr::into_cbor_error)
    }

    /// Decode a non-container scalar or delegate containers (`major 4` / `5`).
    #[inline(always)]
    fn decode_scalar_or_container(
        &mut self,
        initial_byte: u8,
        depth: usize,
    ) -> Result<Value<'a>, DecodeErr> {
        // Ultra-fast path for inline small unsigned integers (0..=23).
        if initial_byte < 24 {
            return Ok(Value::Unsigned(u64::from(initial_byte)));
        }
        let major = initial_byte >> 5;
        let additional = initial_byte & 0x1f;
        match major {
            0 => {
                let n = self.read_argument_fast(additional)?;
                if n > i64::MAX as u64 {
                    return Err(DecodeErr::new(ErrKind::UnsignedRange));
                }
                Ok(Value::Unsigned(n))
            }
            1 => {
                let n = self.read_argument_fast(additional)?;
                if n > i64::MAX as u64 {
                    return Err(DecodeErr::new(ErrKind::NegativeRange));
                }
                Ok(Value::Signed(-1 - (n as i64)))
            }
            2 => Ok(Value::Bytes(self.read_string_fast(additional)?)),
            3 => {
                let bytes = self.read_string_fast(additional)?;
                Ok(Value::Text(str_from_utf8_fast(bytes)?))
            }
            4 => self.decode_array_fast(additional, depth),
            5 => self.decode_map_fast(additional, depth),
            6 => {
                let tag_num = self.read_argument_fast(additional)?;
                if tag_num != 42 {
                    return Err(tag_err(tag_num));
                }
                Ok(Value::Cid(self.read_tag42_body_fast()?))
            }
            _ => self.decode_simple_fast(additional),
        }
    }

    #[inline]
    fn decode_fast(&mut self, depth: usize) -> Result<Value<'a>, DecodeErr> {
        if depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth));
        }
        let initial_byte = self.read_byte_fast()?;
        self.decode_scalar_or_container(initial_byte, depth)
    }

    fn decode_array_fast(&mut self, additional: u8, depth: usize) -> Result<Value<'a>, DecodeErr> {
        let len_usize = self.collection_len_fast(additional, ErrKind::ArrayTooLong)?;
        let capacity = len_usize.min(self.remaining());
        let mut items = Vec::with_capacity(capacity);
        let next_depth = depth + 1;
        for _ in 0..len_usize {
            if next_depth >= MAX_DEPTH {
                return Err(DecodeErr::new(ErrKind::MaxDepth));
            }
            let b = self.read_byte_fast()?;
            items.push(self.decode_scalar_or_container(b, next_depth)?);
        }
        Ok(Value::Array(items))
    }

    fn decode_map_fast(&mut self, additional: u8, depth: usize) -> Result<Value<'a>, DecodeErr> {
        let len_usize = self.collection_len_fast(additional, ErrKind::MapTooLong)?;
        let next_depth = depth + 1;
        let capacity = len_usize.min(self.remaining() / 2);
        let mut entries = Vec::with_capacity(capacity);
        let mut prev_key_bytes: &[u8] = &[];
        for _ in 0..len_usize {
            let key = self.read_map_key_fast(&mut prev_key_bytes)?;
            if next_depth >= MAX_DEPTH {
                return Err(DecodeErr::new(ErrKind::MaxDepth));
            }
            let b = self.read_byte_fast()?;
            let value = self.decode_scalar_or_container(b, next_depth)?;
            entries.push((key, value));
        }
        Ok(Value::Map(entries))
    }

    #[inline]
    fn decode_simple_fast(&mut self, additional: u8) -> Result<Value<'a>, DecodeErr> {
        match additional {
            20 => Ok(Value::Bool(false)),
            21 => Ok(Value::Bool(true)),
            22 => Ok(Value::Null),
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
                Ok(Value::Float(val))
            }
            31 => Err(DecodeErr::new(ErrKind::Indefinite)),
            _ => Err(DecodeErr::with_arg(
                ErrKind::SimpleOther,
                u32::from(additional),
            )),
        }
    }

    /// Zero-allocation validator/skipper for canonical DRISL values.
    /// When `ALLOW_FLOAT` is `false`, finite `f64` values return `DataModel` error
    /// (matching `validate_atproto_record`).
    pub(crate) fn skip_fast<const ALLOW_FLOAT: bool>(
        &mut self,
        depth: usize,
    ) -> Result<(), DecodeErr> {
        if depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth));
        }
        let b = self.read_byte_fast()?;
        self.skip_with_byte::<ALLOW_FLOAT>(b, depth)
    }

    #[inline]
    fn skip_with_byte<const ALLOW_FLOAT: bool>(
        &mut self,
        initial_byte: u8,
        depth: usize,
    ) -> Result<(), DecodeErr> {
        if initial_byte < 24 {
            return Ok(());
        }
        let major = initial_byte >> 5;
        let additional = initial_byte & 0x1f;
        match major {
            0 => {
                let n = self.read_argument_fast(additional)?;
                if n > i64::MAX as u64 {
                    return Err(DecodeErr::new(ErrKind::UnsignedRange));
                }
                Ok(())
            }
            1 => {
                let n = self.read_argument_fast(additional)?;
                if n > i64::MAX as u64 {
                    return Err(DecodeErr::new(ErrKind::NegativeRange));
                }
                Ok(())
            }
            2 => {
                self.read_string_fast(additional)?;
                Ok(())
            }
            3 => {
                let bytes = self.read_string_fast(additional)?;
                utf8_fast(bytes)?;
                Ok(())
            }
            4 => {
                let len = self.collection_len_fast(additional, ErrKind::ArrayTooLong)?;
                let next_depth = depth + 1;
                for _ in 0..len {
                    if next_depth >= MAX_DEPTH {
                        return Err(DecodeErr::new(ErrKind::MaxDepth));
                    }
                    let b = self.read_byte_fast()?;
                    self.skip_with_byte::<ALLOW_FLOAT>(b, next_depth)?;
                }
                Ok(())
            }
            5 => {
                let len = self.collection_len_fast(additional, ErrKind::MapTooLong)?;
                let next_depth = depth + 1;
                let mut prev_key: &[u8] = &[];
                for _ in 0..len {
                    let key_bytes = self.read_map_key_bytes_fast(&mut prev_key)?;
                    utf8_fast(key_bytes)?;
                    if next_depth >= MAX_DEPTH {
                        return Err(DecodeErr::new(ErrKind::MaxDepth));
                    }
                    let b = self.read_byte_fast()?;
                    self.skip_with_byte::<ALLOW_FLOAT>(b, next_depth)?;
                }
                Ok(())
            }
            6 => {
                let tag_num = self.read_argument_fast(additional)?;
                if tag_num != 42 {
                    return Err(tag_err(tag_num));
                }
                self.read_tag42_body_fast()?;
                Ok(())
            }
            _ => match additional {
                20..=22 => Ok(()),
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
                    if !ALLOW_FLOAT {
                        return Err(DecodeErr::new(ErrKind::FloatDisallowed));
                    }
                    Ok(())
                }
                31 => Err(DecodeErr::new(ErrKind::Indefinite)),
                _ => Err(DecodeErr::with_arg(
                    ErrKind::SimpleOther,
                    u32::from(additional),
                )),
            },
        }
    }

    /// A CID tag wraps a byte string directly, never another container or tag.
    /// Parsing that fixed shape avoids recursion that bypasses the depth budget.
    #[inline(always)]
    pub(crate) fn read_tag42_body_fast(&mut self) -> Result<Cid, DecodeErr> {
        // Fast path: standard CIDv1 (dag-cbor or raw, SHA-256) is always 39 bytes:
        // 0x58, 0x25 (bytes(37)) + 0x00 (prefix) + 0x01 (v1) + codec + 0x12, 0x20 + 32-byte hash.
        if let Some(slice) = self.buf.get(self.pos..self.pos + 39)
            && let [
                0x58,
                0x25,
                0x00,
                0x01,
                codec_b @ (0x71 | 0x55),
                0x12,
                0x20,
                rest @ ..,
            ] = slice
            && let Ok(hash) = <[u8; 32]>::try_from(rest)
        {
            self.pos += 39;
            let codec = if *codec_b == 0x71 {
                Codec::Drisl
            } else {
                Codec::Raw
            };
            return Ok(Cid::from_parts(codec, hash));
        }
        self.read_tag42_body_slow()
    }

    #[cold]
    #[inline(never)]
    fn read_tag42_body_slow(&mut self) -> Result<Cid, DecodeErr> {
        let inner = self.read_byte_fast()?;
        if inner >> 5 != 2 {
            return Err(DecodeErr::new(ErrKind::Tag42NotBytes));
        }
        let len = self.read_argument_fast(inner & 0x1f)?;
        let len = usize::try_from(len).map_err(|_| DecodeErr::new(ErrKind::PlatformLimits))?;
        let bytes = self.read_slice_fast(len)?;
        if bytes.is_empty() || bytes[0] != 0x00 {
            return Err(DecodeErr::new(ErrKind::Tag42Prefix));
        }
        let cid_bytes = &bytes[1..];
        if cid_bytes.len() != 36 {
            return Err(DecodeErr::new(ErrKind::CidLen));
        }
        if cid_bytes[0] != 0x01 {
            return Err(DecodeErr::new(ErrKind::CidVersion));
        }
        let codec = match cid_bytes[1] {
            0x71 => Codec::Drisl,
            0x55 => Codec::Raw,
            _ => return Err(DecodeErr::new(ErrKind::CidCodec)),
        };
        if cid_bytes[2] != 0x12 || cid_bytes[3] != 0x20 {
            return Err(DecodeErr::new(ErrKind::CidHash));
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&cid_bytes[4..]);
        Ok(Cid::from_parts(codec, hash))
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
                    3 => Shallow::Text(
                        utf8_fast(
                            self.read_string_fast(additional)
                                .map_err(DecodeErr::into_cbor_error)?,
                        )
                        .map_err(DecodeErr::into_cbor_error)?,
                    ),
                    4 => Shallow::Array(
                        self.enter_fast(additional, ErrKind::ArrayTooLong)
                            .map_err(DecodeErr::into_cbor_error)?,
                    ),
                    _ => Shallow::Map(
                        self.enter_fast(additional, ErrKind::MapTooLong)
                            .map_err(DecodeErr::into_cbor_error)?,
                    ),
                })
            }
            // Other values, and the depth and end of input errors.
            _ => self.decode().map(Shallow::Scalar),
        }
    }

    #[inline(always)]
    fn enter_fast(&mut self, additional: u8, too_long: ErrKind) -> Result<usize, DecodeErr> {
        let len = self.collection_len_fast(additional, too_long)?;
        self.depth += 1;
        Ok(len)
    }

    /// Leave the array or map `decode_shallow` entered.
    #[inline]
    pub(crate) fn leave(&mut self) {
        self.depth -= 1;
    }

    #[inline(always)]
    pub(crate) fn read_string_fast(&mut self, additional: u8) -> Result<&'a [u8], DecodeErr> {
        let len = self.read_argument_fast(additional)?;
        let len = usize::try_from(len).map_err(|_| DecodeErr::new(ErrKind::PlatformLimits))?;
        self.read_slice_fast(len)
    }

    #[inline(always)]
    pub(crate) fn collection_len_fast(
        &mut self,
        additional: u8,
        too_long: ErrKind,
    ) -> Result<usize, DecodeErr> {
        let len = self.read_argument_fast(additional)?;
        let len = usize::try_from(len).map_err(|_| DecodeErr::new(ErrKind::PlatformLimits))?;
        if len > MAX_COLLECTION_LEN {
            return Err(DecodeErr::new(too_long));
        }
        Ok(len)
    }

    /// Read typed fields without allocating a top-level generic map. The
    /// iterator shares the strict key/depth/length checks used by `decode`.
    #[cfg(any(feature = "api", test))]
    #[inline]
    pub(crate) fn map_entries(&mut self) -> Result<MapEntries<'_, 'a>, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        let byte = self.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
        if byte >> 5 != 5 {
            return Err(DecodeErr::new(ErrKind::ExpectedMap).into_cbor_error());
        }
        let len = self
            .read_argument_fast(byte & 0x1f)
            .map_err(DecodeErr::into_cbor_error)?;
        if len > MAX_COLLECTION_LEN as u64 {
            return Err(DecodeErr::new(ErrKind::MapTooLong).into_cbor_error());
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
    #[inline]
    pub(crate) fn read_map_key_utf8(
        &mut self,
        prev_key_bytes: &mut &'a [u8],
    ) -> Result<&'a [u8], CborError> {
        let bytes = self
            .read_map_key_bytes_fast(prev_key_bytes)
            .map_err(DecodeErr::into_cbor_error)?;
        utf8_fast(bytes).map_err(DecodeErr::into_cbor_error)
    }

    #[inline(always)]
    pub(crate) fn read_map_key_fast(
        &mut self,
        prev_key_bytes: &mut &'a [u8],
    ) -> Result<&'a str, DecodeErr> {
        let bytes = self.read_map_key_bytes_fast(prev_key_bytes)?;
        if let Some(known) = match_known_key(bytes) {
            return Ok(known);
        }
        str_from_utf8_fast(bytes)
    }

    #[cfg(any(feature = "api", test))]
    #[inline]
    fn read_map_key(&mut self, prev_key_bytes: &mut &'a [u8]) -> Result<&'a str, CborError> {
        self.read_map_key_fast(prev_key_bytes)
            .map_err(DecodeErr::into_cbor_error)
    }

    #[inline(always)]
    pub(crate) fn read_map_key_bytes_fast(
        &mut self,
        prev_key_bytes: &mut &'a [u8],
    ) -> Result<&'a [u8], DecodeErr> {
        let key_start = self.pos;
        let key_byte = self.read_byte_fast()?;
        if key_byte >> 5 != 3 {
            return Err(DecodeErr::new(ErrKind::MapKeyNotText));
        }
        let key_len = self.read_argument_fast(key_byte & 0x1f)?;
        let key_len_usize =
            usize::try_from(key_len).map_err(|_| DecodeErr::new(ErrKind::PlatformLimits))?;
        let key_bytes = self.read_slice_fast(key_len_usize)?;
        let key_encoded = &self.buf[key_start..self.pos];

        // Check canonical order by comparing raw CBOR-encoded key bytes.
        // Fast path: key_encoded[0] encodes length (0x60 | len for len < 24),
        // so keys of different lengths settle on byte 0 without `memcmp`, and
        // same-length keys almost always differ on byte 1 (first char).
        if !prev_key_bytes.is_empty() {
            let p0 = prev_key_bytes[0];
            let k0 = key_encoded[0];
            if p0 > k0 {
                return Err(DecodeErr::new(ErrKind::KeyOrder));
            }
            if p0 == k0 {
                if prev_key_bytes.len() >= 2 && key_encoded.len() >= 2 {
                    let p1 = prev_key_bytes[1];
                    let k1 = key_encoded[1];
                    if p1 > k1 {
                        return Err(DecodeErr::new(ErrKind::KeyOrder));
                    }
                    if p1 == k1 {
                        match prev_key_bytes[2..].cmp(&key_encoded[2..]) {
                            std::cmp::Ordering::Less => {}
                            std::cmp::Ordering::Greater => {
                                return Err(DecodeErr::new(ErrKind::KeyOrder));
                            }
                            std::cmp::Ordering::Equal => {
                                return Err(DecodeErr::new(ErrKind::DuplicateKey));
                            }
                        }
                    }
                } else {
                    // Only empty key "" (0x60, len 1) has p0 == k0 and len < 2.
                    return Err(DecodeErr::new(ErrKind::DuplicateKey));
                }
            }
        }
        *prev_key_bytes = key_encoded;

        Ok(key_bytes)
    }

    /// Typed text decoding without constructing a generic Value. Shares the
    /// same canonical length, UTF-8, bounds, and depth rules as decode().
    #[inline]
    pub(crate) fn text(&mut self) -> Result<&'a str, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        let byte = self.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
        if byte >> 5 != 3 {
            return Err(DecodeErr::new(ErrKind::ExpectedText).into_cbor_error());
        }
        let bytes = self
            .read_string_fast(byte & 0x1f)
            .map_err(DecodeErr::into_cbor_error)?;
        str_from_utf8_fast(bytes).map_err(DecodeErr::into_cbor_error)
    }

    /// Typed byte-string decoding without constructing a generic Value.
    #[inline]
    pub(crate) fn bytes(&mut self) -> Result<&'a [u8], CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        let byte = self.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
        if byte >> 5 != 2 {
            return Err(DecodeErr::new(ErrKind::ExpectedBytes).into_cbor_error());
        }
        self.read_string_fast(byte & 0x1f)
            .map_err(DecodeErr::into_cbor_error)
    }

    /// Typed signed 64-bit integer decoding without constructing a generic Value.
    #[cfg(any(feature = "api", feature = "streaming", feature = "sync"))]
    #[inline]
    pub(crate) fn i64(&mut self) -> Result<i64, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        let byte = self.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
        if byte < 24 {
            return Ok(i64::from(byte));
        }
        let major = byte >> 5;
        let additional = byte & 0x1f;
        match major {
            0 => {
                let n = self
                    .read_argument_fast(additional)
                    .map_err(DecodeErr::into_cbor_error)?;
                if n > i64::MAX as u64 {
                    return Err(DecodeErr::new(ErrKind::UnsignedRange).into_cbor_error());
                }
                Ok(n as i64)
            }
            1 => {
                let n = self
                    .read_argument_fast(additional)
                    .map_err(DecodeErr::into_cbor_error)?;
                if n > i64::MAX as u64 {
                    return Err(DecodeErr::new(ErrKind::NegativeRange).into_cbor_error());
                }
                Ok(-1 - (n as i64))
            }
            _ => Err(DecodeErr::new(ErrKind::ExpectedInt).into_cbor_error()),
        }
    }

    /// Typed unsigned 64-bit integer decoding (major 0, <= i64::MAX).
    #[inline]
    pub(crate) fn u64(&mut self) -> Result<u64, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        let byte = self.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
        if byte < 24 {
            return Ok(u64::from(byte));
        }
        if byte >> 5 != 0 {
            return Err(DecodeErr::new(ErrKind::ExpectedInt).into_cbor_error());
        }
        let n = self
            .read_argument_fast(byte & 0x1f)
            .map_err(DecodeErr::into_cbor_error)?;
        if n > i64::MAX as u64 {
            return Err(DecodeErr::new(ErrKind::UnsignedRange).into_cbor_error());
        }
        Ok(n)
    }

    /// Typed boolean decoding without constructing a generic Value.
    #[cfg(any(feature = "api", feature = "streaming", feature = "sync"))]
    #[inline]
    pub(crate) fn bool(&mut self) -> Result<bool, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        match self.read_byte_fast().map_err(DecodeErr::into_cbor_error)? {
            0xf4 => Ok(false),
            0xf5 => Ok(true),
            _ => Err(DecodeErr::new(ErrKind::ExpectedBool).into_cbor_error()),
        }
    }

    /// Typed Tag-42 CID decoding without constructing a generic Value.
    #[inline]
    pub(crate) fn cid(&mut self) -> Result<Cid, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        let byte = self.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
        if byte >> 5 != 6 {
            return Err(DecodeErr::new(ErrKind::ExpectedCid).into_cbor_error());
        }
        let tag_num = self
            .read_argument_fast(byte & 0x1f)
            .map_err(DecodeErr::into_cbor_error)?;
        if tag_num != 42 {
            return Err(tag_err(tag_num).into_cbor_error());
        }
        self.read_tag42_body_fast()
            .map_err(DecodeErr::into_cbor_error)
    }

    /// Consume CBOR null (`0xf6`) if next, returning `true`; otherwise leave
    /// cursor unchanged and return `false`.
    #[inline]
    pub(crate) fn consume_null(&mut self) -> bool {
        if self.buf.get(self.pos) == Some(&0xf6) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// Depth-checked `consume_null` for nested typed schemas.
    #[cfg(feature = "api")]
    #[inline]
    pub(crate) fn consume_null_checked(&mut self) -> Result<bool, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        Ok(self.consume_null())
    }

    /// Probe a CBOR union map's `"$type"` discriminator without allocating a
    /// `Value::Map` or scanning past `"$type"` when matching a known variant.
    #[cfg(feature = "api")]
    pub(crate) fn probe_union(&mut self) -> Result<UnionProbe<'_, 'a>, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        let start = self.pos;
        let mut probe = Decoder {
            buf: self.buf,
            pos: start,
            depth: self.depth,
        };
        let b = probe.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
        if b >> 5 != 5 {
            // Validate scalar/container first so invalid CBOR still fails, then
            // report expected map for union.
            probe
                .skip_with_byte::<true>(b, self.depth)
                .map_err(DecodeErr::into_cbor_error)?;
            return Err(err_invalid("expected map for union"));
        }
        let len = probe
            .collection_len_fast(b & 0x1f, ErrKind::MapTooLong)
            .map_err(DecodeErr::into_cbor_error)?;
        let next_depth = self.depth + 1;
        let mut prev_key: &'a [u8] = &[];
        let mut type_str: &'a str = "";
        let mut idx = 0;
        while idx < len {
            let key_bytes = probe
                .read_map_key_bytes_fast(&mut prev_key)
                .map_err(DecodeErr::into_cbor_error)?;
            utf8_fast(key_bytes).map_err(DecodeErr::into_cbor_error)?;
            if next_depth >= MAX_DEPTH {
                return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
            }
            let vb = probe.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
            if key_bytes == b"$type" {
                if vb >> 5 == 3 {
                    let s_bytes = probe
                        .read_string_fast(vb & 0x1f)
                        .map_err(DecodeErr::into_cbor_error)?;
                    type_str = str_from_utf8_fast(s_bytes).map_err(DecodeErr::into_cbor_error)?;
                } else {
                    probe
                        .skip_with_byte::<true>(vb, next_depth)
                        .map_err(DecodeErr::into_cbor_error)?;
                }
                idx += 1;
                break;
            }
            probe
                .skip_with_byte::<true>(vb, next_depth)
                .map_err(DecodeErr::into_cbor_error)?;
            idx += 1;
            // In canonical CBOR key order, "$type" (0x65 "$type") cannot appear
            // after any key >= 0x65 "$typf".
            if prev_key > &b"\x65$type"[..] {
                break;
            }
        }
        Ok(UnionProbe {
            decoder: self,
            start,
            probe_pos: probe.pos,
            next_depth,
            remaining_entries: len - idx,
            prev_key,
            type_str,
        })
    }

    /// Enter a CBOR array (checking depth and `MAX_COLLECTION_LEN`), returning an
    /// RAII guard that restores `depth` when dropped.
    #[cfg(any(feature = "api", feature = "streaming", feature = "sync"))]
    #[inline]
    pub(crate) fn array_len(&mut self) -> Result<ArrayGuard<'_, 'a>, CborError> {
        if self.depth >= MAX_DEPTH {
            return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
        }
        let byte = self.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
        if byte >> 5 != 4 {
            return Err(DecodeErr::new(ErrKind::ExpectedArray).into_cbor_error());
        }
        let len = self
            .collection_len_fast(byte & 0x1f, ErrKind::ArrayTooLong)
            .map_err(DecodeErr::into_cbor_error)?;
        let parent_depth = self.depth;
        self.depth += 1;
        Ok(ArrayGuard {
            decoder: self,
            parent_depth,
            len,
        })
    }

    /// How many bytes have been consumed so far.
    #[inline]
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Whether all input has been consumed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Return a reference to the full input buffer.
    #[inline]
    pub fn raw_input(&self) -> &'a [u8] {
        self.buf
    }

    /// How many bytes remain in the buffer.
    #[inline]
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    // --- Internal helpers ---

    #[inline(always)]
    pub(crate) fn read_byte_fast(&mut self) -> Result<u8, DecodeErr> {
        let Some(&b) = self.buf.get(self.pos) else {
            return Err(DecodeErr::new(ErrKind::Eof));
        };
        self.pos += 1;
        Ok(b)
    }

    #[inline(always)]
    pub(crate) fn read_fixed_fast<const N: usize>(&mut self) -> Result<[u8; N], DecodeErr> {
        if self.buf.len() - self.pos < N {
            return Err(DecodeErr::new(ErrKind::Eof));
        }
        let mut arr = [0u8; N];
        arr.copy_from_slice(&self.buf[self.pos..self.pos + N]);
        self.pos += N;
        Ok(arr)
    }

    #[inline(always)]
    pub(crate) fn read_slice_fast(&mut self, len: usize) -> Result<&'a [u8], DecodeErr> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(DecodeErr::new(ErrKind::LengthOverflow))?;
        if end > self.buf.len() {
            return Err(DecodeErr::new(ErrKind::Eof));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    /// Read the argument value from additional info, enforcing minimal encoding.
    #[inline(always)]
    pub(crate) fn read_argument_fast(&mut self, additional: u8) -> Result<u64, DecodeErr> {
        match additional {
            0..=23 => Ok(u64::from(additional)),
            24 => {
                let val = u64::from(self.read_byte_fast()?);
                if val < 24 {
                    return Err(DecodeErr::with_arg(ErrKind::NonMinimalInline, val as u32));
                }
                Ok(val)
            }
            25 => {
                let bytes = self.read_fixed_fast::<2>()?;
                let val = u64::from(u16::from_be_bytes(bytes));
                if val <= 255 {
                    return Err(DecodeErr::with_arg(ErrKind::NonMinimal1, val as u32));
                }
                Ok(val)
            }
            26 => {
                let bytes = self.read_fixed_fast::<4>()?;
                let val = u64::from(u32::from_be_bytes(bytes));
                if val <= 65535 {
                    return Err(DecodeErr::with_arg(ErrKind::NonMinimal2, val as u32));
                }
                Ok(val)
            }
            27 => {
                let bytes = self.read_fixed_fast::<8>()?;
                let val = u64::from_be_bytes(bytes);
                if val <= 4294967295 {
                    return Err(DecodeErr::with_arg(ErrKind::NonMinimal4, val as u32));
                }
                Ok(val)
            }
            28..=30 => Err(DecodeErr::with_arg(
                ErrKind::ReservedInfo,
                u32::from(additional),
            )),
            _ => Err(DecodeErr::new(ErrKind::Indefinite)),
        }
    }
}

#[inline(always)]
pub(crate) fn tag_err(tag_num: u64) -> DecodeErr {
    match u32::try_from(tag_num) {
        Ok(n) => DecodeErr::with_arg(ErrKind::UnsupportedTag, n),
        Err(_) => DecodeErr::new(ErrKind::UnsupportedTagLarge),
    }
}

/// RAII depth guard for streaming CBOR arrays via [`Decoder::array_len`].
#[cfg(any(feature = "api", feature = "streaming", feature = "sync"))]
pub(crate) struct ArrayGuard<'d, 'a> {
    pub(crate) decoder: &'d mut Decoder<'a>,
    parent_depth: usize,
    pub(crate) len: usize,
}

#[cfg(any(feature = "api", feature = "streaming", feature = "sync"))]
impl Drop for ArrayGuard<'_, '_> {
    #[inline]
    fn drop(&mut self) {
        self.decoder.depth = self.parent_depth;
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
        if !self.previous.is_empty()
            && (self.previous[0] > encoded[0]
                || (self.previous[0] == encoded[0] && self.previous >= encoded))
        {
            return Err(err_invalid("duplicate or noncanonical map key"));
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
            .read_map_key_bytes_fast(&mut self.previous)
            .map_err(DecodeErr::into_cbor_error)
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

/// Zero-allocation union discriminator probe returned by [`Decoder::probe_union`].
#[cfg(feature = "api")]
pub(crate) struct UnionProbe<'d, 'a> {
    decoder: &'d mut Decoder<'a>,
    start: usize,
    probe_pos: usize,
    next_depth: usize,
    remaining_entries: usize,
    prev_key: &'a [u8],
    type_str: &'a str,
}

#[cfg(feature = "api")]
impl<'d, 'a> UnionProbe<'d, 'a> {
    #[inline]
    pub(crate) fn type_str(&self) -> &'a str {
        self.type_str
    }

    /// Return the parent decoder still positioned at the start of the union map,
    /// ready for the matched variant's streaming `decode_cbor`.
    #[inline]
    pub(crate) fn into_decoder(self) -> &'d mut Decoder<'a> {
        self.decoder
    }

    /// Validate and consume any remaining entries of an unknown/unmatched union
    /// map, advancing the parent decoder past the map and returning `(type_str, raw_cbor)`.
    pub(crate) fn finish_raw(mut self) -> Result<(&'a str, &'a [u8]), CborError> {
        let mut probe = Decoder {
            buf: self.decoder.buf,
            pos: self.probe_pos,
            depth: self.decoder.depth,
        };
        for _ in 0..self.remaining_entries {
            let key_bytes = probe
                .read_map_key_bytes_fast(&mut self.prev_key)
                .map_err(DecodeErr::into_cbor_error)?;
            utf8_fast(key_bytes).map_err(DecodeErr::into_cbor_error)?;
            if self.next_depth >= MAX_DEPTH {
                return Err(DecodeErr::new(ErrKind::MaxDepth).into_cbor_error());
            }
            let vb = probe.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
            probe
                .skip_with_byte::<true>(vb, self.next_depth)
                .map_err(DecodeErr::into_cbor_error)?;
        }
        let end = probe.pos;
        self.decoder.pos = end;
        Ok((self.type_str, &self.decoder.buf[self.start..end]))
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
        const INTERESTING_BYTES: &[u8] = &[
            0x00, 0x01, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1f, 0x20, 0x38, 0x40, 0x58, 0x60,
            0x78, 0x80, 0x98, 0x9f, 0xa0, 0xb8, 0xbf, 0xc0, 0xd8, 0xe0, 0xf4, 0xf5, 0xf6, 0xf9,
            0xfa, 0xfb, 0xff,
        ];
        for index in 0..data.len() {
            check_typed_paths(&data[..index]);
            let orig = fixture[index];
            for byte in INTERESTING_BYTES.iter().copied().chain([
                orig ^ 0x01,
                orig ^ 0x80,
                orig.wrapping_add(1),
                orig.wrapping_sub(1),
            ]) {
                data[index] = byte;
                check_typed_paths(&data);
            }
            data[index] = orig;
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
