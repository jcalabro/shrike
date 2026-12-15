use crate::cbor::decode::{DecodeErr, Decoder, ErrKind};
use crate::cbor::encode::{put_cid, put_head, put_text};
use crate::cbor::{Cid, Codec};
use crate::crypto::{Signature, SigningKey, VerifyingKey};
use crate::syntax::{Did, Tid};

use crate::repo::RepoError;

/// Signed repository commit.
///
/// Version 3 commits require `rev` and `sig`. Version 2 commits (historical)
/// may have both absent, in which case `sig` is `None` and `rev` defaults to
/// the epoch TID (`Tid::default()`).
#[derive(Debug, Clone)]
pub struct Commit {
    /// DID of the repository owner.
    pub did: Did,
    /// Commit version (2 or 3).
    pub version: u32,
    /// Monotonically increasing revision TID.
    pub rev: Tid,
    /// CID of the previous commit, or None for the first commit.
    pub prev: Option<Cid>,
    /// CID of the MST root node.
    pub data: Cid,
    /// Signature over the unsigned commit bytes. `None` for unsigned v2 commits.
    pub sig: Option<Signature>,
}

/// A signed commit together with its encoded block and CID.
#[derive(Debug, Clone)]
pub struct SignedCommit {
    /// The decoded commit.
    pub commit: Commit,
    /// CID of `bytes`.
    pub cid: Cid,
    /// The commit's DRISL encoding, as stored in the repository.
    pub bytes: Vec<u8>,
}

/// CBOR key order (DAG-CBOR canonical: shorter encoded key first, then lex):
///
///   Full commit: "did"(3), "rev"(3), "sig"(3), "data"(4), "prev"(4), "version"(7)
///   Unsigned:    "did"(3), "rev"(3), "data"(4), "prev"(4), "version"(7)
impl Commit {
    /// Build, sign, and encode a v3 commit of the MST rooted at `data`.
    ///
    /// The caller supplies `rev`, which must sort after the repository's
    /// previous revision.
    pub fn create_signed(
        did: Did,
        rev: Tid,
        data: Cid,
        key: &dyn SigningKey,
    ) -> Result<SignedCommit, RepoError> {
        let mut commit = Commit {
            did,
            version: 3,
            rev,
            // v3 commits always carry prev: null. The field exists for v2
            // backwards compatibility but is "virtually always null" per the
            // repository spec; both atmos and the TS reference always emit null.
            // A non-null prev would change the commit bytes and produce a
            // commit CID that diverges from every other implementation.
            prev: None,
            data,
            sig: None,
        };
        commit.sign(key)?;
        let bytes = commit.to_cbor()?;
        let cid = Cid::compute(Codec::Drisl, &bytes);
        Ok(SignedCommit { commit, cid, bytes })
    }

    /// Encode all fields except sig to DRISL bytes (for signing/verification).
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>, RepoError> {
        let mut buf = Vec::with_capacity(140 + self.did.as_str().len());
        self.write_cbor(&mut buf, None);
        Ok(buf)
    }

    /// Sign this commit, populating the sig field.
    pub fn sign(&mut self, key: &dyn SigningKey) -> Result<(), RepoError> {
        let sig = self.with_unsigned_slice(|unsigned| key.sign(unsigned))?;
        self.sig = Some(sig);
        Ok(())
    }

    /// Verify the signature against the given public key.
    ///
    /// Returns an error if the commit has no signature (v2 unsigned commits).
    pub fn verify(&self, key: &dyn VerifyingKey) -> Result<(), RepoError> {
        let sig = self
            .sig
            .as_ref()
            .ok_or_else(|| RepoError::Commit("commit has no signature".into()))?;
        self.with_unsigned_slice(|unsigned| key.verify(unsigned, sig))?;
        Ok(())
    }

    /// Format unsigned commit bytes directly on a 256-byte stack buffer for
    /// standard DIDs (<= 110 bytes, zero heap allocation!), falling back to `Vec`
    /// for unusually long DIDs.
    #[inline]
    fn with_unsigned_slice<T, E>(&self, f: impl FnOnce(&[u8]) -> Result<T, E>) -> Result<T, E> {
        let did_bytes = self.did.as_str().as_bytes();
        if did_bytes.len() <= 110 {
            let mut buf = [0u8; 256];
            let mut pos = 0usize;
            buf[pos] = 0xa5; // map(5)
            pos += 1;
            // "did"
            buf[pos..pos + 4].copy_from_slice(b"\x63did");
            pos += 4;
            if did_bytes.len() < 24 {
                buf[pos] = 0x60 | (did_bytes.len() as u8);
                pos += 1;
            } else {
                buf[pos] = 0x78;
                buf[pos + 1] = did_bytes.len() as u8;
                pos += 2;
            }
            buf[pos..pos + did_bytes.len()].copy_from_slice(did_bytes);
            pos += did_bytes.len();
            // "rev" -> 13-char ASCII TID
            buf[pos..pos + 4].copy_from_slice(b"\x63rev");
            pos += 4;
            buf[pos] = 0x6d; // text(13)
            pos += 1;
            buf[pos..pos + 13].copy_from_slice(&self.rev.to_ascii());
            pos += 13;
            // "data" -> tag42 CID (41 bytes)
            buf[pos..pos + 5].copy_from_slice(b"\x64data");
            pos += 5;
            pos += put_cid_slice(&mut buf[pos..], &self.data);
            // "prev" -> null or tag42 CID
            buf[pos..pos + 5].copy_from_slice(b"\x64prev");
            pos += 5;
            match &self.prev {
                Some(prev) => pos += put_cid_slice(&mut buf[pos..], prev),
                None => {
                    buf[pos] = 0xf6;
                    pos += 1;
                }
            }
            // "version"
            buf[pos..pos + 8].copy_from_slice(b"\x67version");
            pos += 8;
            let v = u64::from(self.version);
            if v < 24 {
                buf[pos] = v as u8;
                pos += 1;
            } else if v <= 0xff {
                buf[pos] = 0x18;
                buf[pos + 1] = v as u8;
                pos += 2;
            } else if v <= 0xffff {
                let [a, b] = (v as u16).to_be_bytes();
                buf[pos..pos + 3].copy_from_slice(&[0x19, a, b]);
                pos += 3;
            } else {
                let [a, b, c, d] = self.version.to_be_bytes();
                buf[pos..pos + 5].copy_from_slice(&[0x1a, a, b, c, d]);
                pos += 5;
            }
            f(&buf[..pos])
        } else {
            let mut vec = Vec::with_capacity(140 + did_bytes.len());
            self.write_cbor(&mut vec, None);
            f(&vec)
        }
    }

    /// Encode the full commit (including sig) to DRISL bytes.
    #[inline]
    pub fn to_cbor(&self) -> Result<Vec<u8>, RepoError> {
        let Some(ref sig) = self.sig else {
            return Err(RepoError::Commit(
                "cannot encode an unsigned commit with to_cbor; sign it first".into(),
            ));
        };
        let mut buf = Vec::with_capacity(210 + self.did.as_str().len());
        self.write_cbor(&mut buf, Some(sig));
        Ok(buf)
    }

    /// Write canonical DRISL commit bytes directly with pre-sorted keys
    /// (`"did"`, `"rev"`, `["sig"]`, `"data"`, `"prev"`, `"version"`).
    #[inline]
    fn write_cbor(&self, buf: &mut Vec<u8>, sig: Option<&Signature>) {
        buf.push(if sig.is_some() { 0xa6 } else { 0xa5 });
        // "did"
        buf.extend_from_slice(b"\x63did");
        put_text(buf, self.did.as_str());
        // "rev"
        buf.extend_from_slice(b"\x63rev\x6d");
        buf.extend_from_slice(&self.rev.to_ascii());
        // "sig" (if signed)
        if let Some(s) = sig {
            let sb = s.as_bytes();
            buf.extend_from_slice(b"\x63sig");
            put_head(buf, 2, sb.len() as u64);
            buf.extend_from_slice(sb);
        }
        // "data"
        buf.extend_from_slice(b"\x64data");
        put_cid(buf, &self.data);
        // "prev"
        buf.extend_from_slice(b"\x64prev");
        match &self.prev {
            Some(cid) => put_cid(buf, cid),
            None => buf.push(0xf6),
        }
        // "version"
        buf.extend_from_slice(b"\x67version");
        put_head(buf, 0, u64::from(self.version));
    }

    /// Decode a commit from DRISL bytes without intermediate `Value` allocations.
    #[inline]
    pub fn from_cbor(data: &[u8]) -> Result<Self, RepoError> {
        let mut dec = Decoder::new(data);
        let head = dec.read_byte_fast().map_err(DecodeErr::into_cbor_error)?;
        if head >> 5 != 5 {
            let mut check = Decoder::new(data);
            check.skip_value()?;
            if !check.is_empty() {
                return Err(crate::cbor::CborError::InvalidCbor(
                    "trailing data after value".into(),
                )
                .into());
            }
            return Err(RepoError::Commit("commit is not a CBOR map".into()));
        }
        let map_len = dec
            .collection_len_fast(head & 0x1f, ErrKind::MapTooLong)
            .map_err(DecodeErr::into_cbor_error)?;

        let mut did: Option<Did> = None;
        let mut version: Option<u32> = None;
        let mut rev: Option<Tid> = None;
        let mut prev: Option<Cid> = None;
        let mut data_cid: Option<Cid> = None;
        let mut sig: Option<Signature> = None;
        let mut prev_key: &[u8] = &[];

        for _ in 0..map_len {
            let key = dec
                .read_map_key_bytes_fast(&mut prev_key)
                .map_err(DecodeErr::into_cbor_error)?;
            match key {
                b"did" => {
                    let s = read_commit_text(&mut dec, "'did' is not a string")?;
                    did = Some(
                        Did::try_from(s)
                            .map_err(|e| RepoError::Commit(format!("invalid did: {e}")))?,
                    );
                }
                b"rev" => {
                    let s = read_commit_text(&mut dec, "'rev' is not a string")?;
                    rev = Some(
                        Tid::try_from(s)
                            .map_err(|e| RepoError::Commit(format!("invalid rev: {e}")))?,
                    );
                }
                b"sig" => {
                    let b = peek_major(&dec)?;
                    if b >> 5 != 2 {
                        dec.skip_value()?;
                        return Err(RepoError::Commit("'sig' is not bytes".into()));
                    }
                    let bytes = dec.bytes()?;
                    if bytes.len() != 64 {
                        return Err(RepoError::Commit(format!(
                            "sig must be 64 bytes, got {}",
                            bytes.len()
                        )));
                    }
                    let mut arr = [0u8; 64];
                    arr.copy_from_slice(bytes);
                    sig = Some(Signature::from_bytes(arr));
                }
                b"data" => {
                    let b = peek_major(&dec)?;
                    if b >> 5 != 6 {
                        dec.skip_value()?;
                        return Err(RepoError::Commit("'data' is not a CID".into()));
                    }
                    data_cid = Some(dec.cid()?);
                }
                b"prev" => {
                    if !dec.consume_null() {
                        let b = peek_major(&dec)?;
                        if b >> 5 != 6 {
                            dec.skip_value()?;
                            return Err(RepoError::Commit("'prev' is not a CID or null".into()));
                        }
                        prev = Some(dec.cid()?);
                    }
                }
                b"version" => {
                    let b = peek_major(&dec)?;
                    if b >> 5 != 0 {
                        dec.skip_value()?;
                        return Err(RepoError::Commit("'version' is not an integer".into()));
                    }
                    let v = dec.u64()?;
                    if v != 2 && v != 3 {
                        return Err(RepoError::Commit(format!(
                            "unsupported commit version {v}, expected 2 or 3"
                        )));
                    }
                    version = Some(v as u32);
                }
                _ => {
                    crate::cbor::decode::utf8_fast(key).map_err(DecodeErr::into_cbor_error)?;
                    dec.skip_value()?;
                }
            }
        }

        if !dec.is_empty() {
            return Err(
                crate::cbor::CborError::InvalidCbor("trailing data after value".into()).into(),
            );
        }

        let ver = version.ok_or_else(|| RepoError::Commit("missing 'version'".into()))?;
        let did = did.ok_or_else(|| RepoError::Commit("missing 'did'".into()))?;
        let data_cid = data_cid.ok_or_else(|| RepoError::Commit("missing 'data'".into()))?;

        if ver == 3 && rev.is_none() {
            return Err(RepoError::Commit("v3 commit missing required 'rev'".into()));
        }
        if ver == 3 && sig.is_none() {
            return Err(RepoError::Commit("v3 commit missing required 'sig'".into()));
        }

        let rev = rev.unwrap_or_default();

        Ok(Commit {
            did,
            version: ver,
            rev,
            prev,
            data: data_cid,
            sig,
        })
    }
}

#[inline(always)]
fn peek_major(dec: &Decoder<'_>) -> Result<u8, RepoError> {
    dec.raw_input()
        .get(dec.position())
        .copied()
        .ok_or_else(|| DecodeErr::new(ErrKind::Eof).into_cbor_error().into())
}

#[inline(always)]
fn read_commit_text<'a>(dec: &mut Decoder<'a>, msg: &'static str) -> Result<&'a str, RepoError> {
    let b = peek_major(dec)?;
    if b >> 5 != 3 {
        dec.skip_value()?;
        return Err(RepoError::Commit(msg.into()));
    }
    Ok(dec.text()?)
}

#[inline(always)]
fn put_cid_slice(dst: &mut [u8], cid: &Cid) -> usize {
    dst[0..6].copy_from_slice(&[0xd8, 0x2a, 0x58, 0x25, 0x00, 0x01]);
    dst[6] = cid.codec() as u8;
    dst[7] = 0x12;
    dst[8] = 0x20;
    dst[9..41].copy_from_slice(cid.hash());
    41
}
