use std::io::{BufRead, BufReader, Read};

use crate::cbor::{self, CborError};
use crate::star::{CONTROL_END, CONTROL_PAIR, MAGIC, StarError, validate_meta_bytes};

/// A single key/value pair read from a STAR archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Optional per-frame size caps enforced *before* allocating buffers.
///
/// `None` means unlimited (matching the generic STAR specification);
/// application profiles (such as ATProto Space archives) should set explicit
/// bounds when reading untrusted input.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReadOptions {
    pub max_meta_len: Option<usize>,
    pub max_key_len: Option<usize>,
    pub max_value_len: Option<usize>,
}

/// Streaming STAR archive reader.
///
/// Validates the 4-byte magic header and canonical DRISL metadata frame in
/// [`Reader::open`], then yields key/value [`Pair`]s lazily via
/// [`Reader::next_pair`] or the [`Iterator`] implementation.
pub struct Reader<R: Read> {
    inner: BufReader<R>,
    opts: ReadOptions,
    meta_bytes: Vec<u8>,
    meta_type: String,
    done: bool,
}

impl<R: Read> Reader<R> {
    /// Open a STAR archive, eagerly validating the magic header and metadata frame.
    pub fn open(reader: R, opts: ReadOptions) -> Result<Self, StarError> {
        let mut inner = BufReader::new(reader);

        let mut magic = [0u8; 4];
        read_exact_retry(&mut inner, &mut magic)?;
        if magic != MAGIC {
            return Err(StarError::InvalidMagic);
        }

        let mut meta_bytes = Vec::new();
        read_frame_into(&mut inner, "meta", opts.max_meta_len, &mut meta_bytes)?;
        let meta_type = validate_meta_bytes(&meta_bytes)?;

        Ok(Self {
            inner,
            opts,
            meta_bytes,
            meta_type,
            done: false,
        })
    }

    /// The validated `"$type"` string from the metadata map.
    pub fn meta_type(&self) -> &str {
        &self.meta_type
    }

    /// The raw canonical DRISL bytes of the metadata frame.
    pub fn meta_bytes(&self) -> &[u8] {
        &self.meta_bytes
    }

    /// Decode the metadata frame as a borrowed [`cbor::Value`].
    pub fn meta_value(&self) -> Result<cbor::Value<'_>, StarError> {
        Ok(cbor::decode(&self.meta_bytes)?)
    }

    /// Read the next key/value pair, or `Ok(None)` after verifying the `0x00`
    /// EOF marker and confirming zero trailing bytes.
    pub fn next_pair(&mut self) -> Result<Option<Pair>, StarError> {
        let mut key = Vec::new();
        match self.next_pair_key_into(&mut key)? {
            Some(value) => Ok(Some(Pair { key, value })),
            None => Ok(None),
        }
    }

    /// Read the next pair, writing the key into `key_buf` (reusing its heap
    /// allocation across pairs!) and returning an owned `value` buffer.
    #[inline]
    pub(crate) fn next_pair_key_into(
        &mut self,
        key_buf: &mut Vec<u8>,
    ) -> Result<Option<Vec<u8>>, StarError> {
        if self.done {
            return Ok(None);
        }

        let control = match read_byte_buf(&mut self.inner) {
            Ok(b) => b,
            Err(e) => {
                self.done = true;
                return Err(e);
            }
        };

        match control {
            CONTROL_END => {
                self.done = true;
                loop {
                    match self.inner.fill_buf() {
                        Ok([]) => return Ok(None),
                        Ok(_) => return Err(StarError::TrailingBytes),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(StarError::Io(e)),
                    }
                }
            }
            CONTROL_PAIR => {
                if let Err(e) =
                    read_frame_into(&mut self.inner, "key", self.opts.max_key_len, key_buf)
                {
                    self.done = true;
                    return Err(e);
                }
                let mut value = Vec::new();
                if let Err(e) = read_frame_into(
                    &mut self.inner,
                    "value",
                    self.opts.max_value_len,
                    &mut value,
                ) {
                    self.done = true;
                    return Err(e);
                }
                Ok(Some(value))
            }
            other => {
                self.done = true;
                Err(StarError::InvalidControlByte(other))
            }
        }
    }
}

impl<R: Read> Iterator for Reader<R> {
    type Item = Result<Pair, StarError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.next_pair() {
            Ok(Some(pair)) => Some(Ok(pair)),
            Ok(None) => None,
            Err(e) => Some(Err(e)),
        }
    }
}

impl<R: Read> std::iter::FusedIterator for Reader<R> {}

#[inline]
fn read_byte_buf<B: BufRead>(reader: &mut B) -> Result<u8, StarError> {
    loop {
        match reader.fill_buf() {
            Ok([]) => return Err(StarError::UnexpectedEof),
            Ok(buf) => {
                let b = buf[0];
                reader.consume(1);
                return Ok(b);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StarError::Io(e)),
        }
    }
}

/// Fast minimal-varint reader directly from `BufRead::fill_buf` when buffered.
#[inline]
fn read_varint_buf<B: BufRead>(reader: &mut B) -> Result<u64, StarError> {
    if let Ok(avail) = reader.fill_buf()
        && !avail.is_empty()
    {
        // Single-byte varint fast path (< 128 bytes: nearly all STAR keys!).
        if avail[0] < 0x80 {
            let v = u64::from(avail[0]);
            reader.consume(1);
            return Ok(v);
        }
        if avail.len() >= 9 {
            let (v, used) = cbor::decode_varint_minimal(avail).map_err(|e| match e {
                CborError::InvalidCbor(msg) => StarError::InvalidVarint(msg),
                other => StarError::Cbor(other),
            })?;
            reader.consume(used);
            return Ok(v);
        }
    }
    match cbor::read_varint_minimal(reader) {
        Ok(n) => Ok(n),
        Err(CborError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(StarError::UnexpectedEof)
        }
        Err(CborError::Io(e)) => Err(StarError::Io(e)),
        Err(CborError::InvalidCbor(msg)) => Err(StarError::InvalidVarint(msg)),
        Err(e) => Err(StarError::Cbor(e)),
    }
}

/// Read a length-prefixed STAR frame directly from `BufRead::fill_buf` into `buf`
/// without zeroing an 8 KiB temporary stack buffer on every call.
fn read_frame_into<B: BufRead>(
    reader: &mut B,
    kind: &'static str,
    max_len: Option<usize>,
    buf: &mut Vec<u8>,
) -> Result<(), StarError> {
    let len_u64 = read_varint_buf(reader)?;

    if let Some(max) = max_len
        && len_u64 > max as u64
    {
        return Err(StarError::FrameTooLarge {
            kind,
            len: len_u64,
            max,
        });
    }

    let len = usize::try_from(len_u64).map_err(|_| StarError::FrameTooLarge {
        kind,
        len: len_u64,
        max: usize::MAX,
    })?;

    buf.clear();
    if len == 0 {
        return Ok(());
    }

    // Reserve in bounded increments so a truncated archive claiming a huge
    // length does not trigger a giant upfront allocation.
    buf.reserve(len.min(64 * 1024));
    let mut remaining = len;
    while remaining > 0 {
        let consumed = match reader.fill_buf() {
            Ok([]) => return Err(StarError::UnexpectedEof),
            Ok(avail) => {
                let take = remaining.min(avail.len());
                buf.extend_from_slice(&avail[..take]);
                take
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StarError::Io(e)),
        };
        reader.consume(consumed);
        remaining -= consumed;
    }
    Ok(())
}

fn read_exact_retry<R: Read>(reader: &mut R, mut buf: &mut [u8]) -> Result<(), StarError> {
    while !buf.is_empty() {
        match reader.read(buf) {
            Ok(0) => return Err(StarError::UnexpectedEof),
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StarError::Io(e)),
        }
    }
    Ok(())
}
