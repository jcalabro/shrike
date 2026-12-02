use std::io::{BufReader, Read};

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

        let meta_bytes = read_frame(&mut inner, "meta", opts.max_meta_len)?;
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
        if self.done {
            return Ok(None);
        }

        let mut control = [0u8; 1];
        if let Err(e) = read_exact_retry(&mut self.inner, &mut control) {
            self.done = true;
            return Err(e);
        }

        match control[0] {
            CONTROL_END => {
                self.done = true;
                let mut trailing = [0u8; 1];
                loop {
                    match self.inner.read(&mut trailing) {
                        Ok(0) => return Ok(None),
                        Ok(_) => return Err(StarError::TrailingBytes),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(StarError::Io(e)),
                    }
                }
            }
            CONTROL_PAIR => {
                let key = match read_frame(&mut self.inner, "key", self.opts.max_key_len) {
                    Ok(k) => k,
                    Err(e) => {
                        self.done = true;
                        return Err(e);
                    }
                };
                let value = match read_frame(&mut self.inner, "value", self.opts.max_value_len) {
                    Ok(v) => v,
                    Err(e) => {
                        self.done = true;
                        return Err(e);
                    }
                };
                Ok(Some(Pair { key, value }))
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

fn read_frame<R: Read>(
    reader: &mut R,
    kind: &'static str,
    max_len: Option<usize>,
) -> Result<Vec<u8>, StarError> {
    let len_u64 = match cbor::read_varint_minimal(reader) {
        Ok(n) => n,
        Err(CborError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(StarError::UnexpectedEof);
        }
        Err(CborError::Io(e)) => return Err(StarError::Io(e)),
        Err(CborError::InvalidCbor(msg)) => return Err(StarError::InvalidVarint(msg)),
        Err(e) => return Err(StarError::Cbor(e)),
    };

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

    if len == 0 {
        return Ok(Vec::new());
    }

    // Read in bounded chunks when no explicit cap is configured so a truncated
    // archive declaring a huge length does not trigger a giant upfront allocation.
    let mut buf = Vec::with_capacity(len.min(64 * 1024));
    let mut remaining = len;
    let mut tmp = [0u8; 8192];
    while remaining > 0 {
        let to_read = remaining.min(tmp.len());
        match reader.read(&mut tmp[..to_read]) {
            Ok(0) => return Err(StarError::UnexpectedEof),
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                remaining -= n;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(StarError::Io(e)),
        }
    }
    Ok(buf)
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
