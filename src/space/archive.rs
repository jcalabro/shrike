//! ATProto Space STAR archive profiles:
//! - Profile 1: `atproto-space-repo` (full space repo snapshot + LtHash verification)
//! - Profile 2: `atproto-space-meta` (3-section space authority metadata export)

use std::io::{Read, Write};

use crate::cbor::{Cid, Codec, Value, encode_value, validate_atproto_record};
use crate::space::SpaceError;
use crate::space::lthash::LtHash;
use crate::space::mac::{COMMIT_VERSION, SpaceCommit};
use crate::star::{ReadOptions, Reader, Writer};
use crate::syntax::{Did, Nsid, RecordKey, SpaceRef, Tid};

/// STAR `$type` for space repo snapshots.
pub const SPACE_REPO_STAR_TYPE: &str = "atproto-space-repo";
/// STAR `$type` for space authority metadata exports.
pub const SPACE_META_STAR_TYPE: &str = "atproto-space-meta";

/// Standard frame limits for both ATProto Space STAR profiles:
/// 64 KiB meta, 4 KiB key, 1 MiB value.
pub const SPACE_STAR_OPTIONS: ReadOptions = ReadOptions {
    max_meta_len: Some(64 * 1024),
    max_key_len: Some(4 * 1024),
    max_value_len: Some(1024 * 1024),
};

/// A single verified record entry inside an `atproto-space-repo` STAR archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoStarRecord {
    pub collection: Nsid,
    pub rkey: RecordKey,
    pub cid: Cid,
    pub cbor: Vec<u8>,
}

/// Complete decoded and LtHash-verified `atproto-space-repo` STAR snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoStarArchive {
    pub commit: SpaceCommit,
    pub records: Vec<RepoStarRecord>,
    pub lthash: LtHash,
}

/// Read, validate, and LtHash-verify an `atproto-space-repo` STAR archive.
///
/// Enforces:
/// - Profile limits (`64 KiB / 4 KiB / 1 MiB`)
/// - `$type == "atproto-space-repo"`, `ver == 1`, valid `repo`, `space`, `rev`, 32B `data`
/// - Strict global bytewise key order (no duplicates)
/// - Valid `{collection}/{rkey}` UTF-8 keys
/// - Canonical float-free ATProto CBOR map values (`validate_atproto_record`)
/// - `LtHash::digest() == commit.data` at EOF
pub fn read_repo_star<R: Read>(reader: R) -> Result<RepoStarArchive, SpaceError> {
    let mut records = Vec::new();
    let (commit, lthash) = verify_repo_star_with(reader, |rec| {
        records.push(rec);
        Ok(())
    })?;
    Ok(RepoStarArchive {
        commit,
        records,
        lthash,
    })
}

/// Stream-verify an `atproto-space-repo` STAR archive without buffering all
/// records in memory, invoking `on_record` for each validated record and
/// asserting `lthash.digest() == commit.data` before returning.
pub fn verify_repo_star_with<R: Read, F>(
    reader: R,
    mut on_record: F,
) -> Result<(SpaceCommit, LtHash), SpaceError>
where
    F: FnMut(RepoStarRecord) -> Result<(), SpaceError>,
{
    let mut star = Reader::open(reader, SPACE_STAR_OPTIONS)?;
    let commit = parse_repo_star_meta(&star)?;

    let mut lthash = LtHash::new();
    let mut prev_key = Vec::with_capacity(64);
    let mut cur_key = Vec::with_capacity(64);
    let mut has_prev = false;

    while let Some(value) = star.next_pair_key_into(&mut cur_key)? {
        if has_prev && cur_key.as_slice() <= prev_key.as_slice() {
            return Err(SpaceError::InvalidArchive(
                "duplicate or out-of-order key in atproto-space-repo STAR".into(),
            ));
        }
        let key_str = std::str::from_utf8(&cur_key).map_err(|_| {
            SpaceError::InvalidArchive("non-UTF-8 key in atproto-space-repo STAR".into())
        })?;
        let (collection, rkey) = parse_record_path(key_str)?;
        validate_atproto_record(&value).map_err(|e| {
            SpaceError::InvalidArchive(format!("invalid ATProto CBOR record at {key_str:?}: {e}"))
        })?;
        let cid = Cid::compute(Codec::Drisl, &value);
        lthash.add(&collection, &rkey, &cid);

        std::mem::swap(&mut prev_key, &mut cur_key);
        has_prev = true;
        on_record(RepoStarRecord {
            collection,
            rkey,
            cid,
            cbor: value,
        })?;
    }

    if lthash.digest() != commit.data {
        return Err(SpaceError::ContentIntegrity(
            "atproto-space-repo STAR LtHash digest does not match commit.data".into(),
        ));
    }
    Ok((commit, lthash))
}

/// Write an `atproto-space-repo` STAR archive, sorting records into strict
/// global bytewise `{collection}/{rkey}` order and validating canonical CBOR.
pub fn write_repo_star<W: Write>(
    writer: W,
    commit: &SpaceCommit,
    records: &[(Nsid, RecordKey, Vec<u8>)],
) -> Result<W, SpaceError> {
    if commit.ver != COMMIT_VERSION {
        return Err(SpaceError::InvalidArchive(format!(
            "unsupported repo STAR version: {}",
            commit.ver
        )));
    }
    let rev_ascii = commit.rev.to_ascii();
    let rev_str = std::str::from_utf8(&rev_ascii).unwrap_or_default();
    let meta = Value::Map(vec![
        ("$type", Value::Text(SPACE_REPO_STAR_TYPE)),
        ("data", Value::Bytes(&commit.data)),
        ("repo", Value::Text(commit.repo.as_str())),
        ("rev", Value::Text(rev_str)),
        ("space", Value::Text(commit.space.as_str())),
        ("ver", Value::Unsigned(COMMIT_VERSION as u64)),
    ]);
    let meta_bytes = encode_value(&meta)?;
    let mut w = Writer::new(writer, &meta_bytes)?;

    let mut order: Vec<usize> = (0..records.len()).collect();
    order.sort_by(|&a, &b| {
        cmp_record_path(
            records[a].0.as_str(),
            records[a].1.as_str(),
            records[b].0.as_str(),
            records[b].1.as_str(),
        )
    });

    let mut key_buf = Vec::with_capacity(64);
    let mut prev_idx: Option<usize> = None;
    for &idx in &order {
        let (c, r, v) = &records[idx];
        if let Some(p) = prev_idx
            && records[p].0 == *c
            && records[p].1 == *r
        {
            return Err(SpaceError::InvalidArchive(
                "duplicate record key in write_repo_star".into(),
            ));
        }
        validate_atproto_record(v)?;
        key_buf.clear();
        key_buf.extend_from_slice(c.as_str().as_bytes());
        key_buf.push(b'/');
        key_buf.extend_from_slice(r.as_str().as_bytes());
        w.write_pair(&key_buf, v)?;
        prev_idx = Some(idx);
    }

    Ok(w.finish()?)
}

/// Compare two `(collection, rkey)` pairs in exact bytewise `"{collection}/{rkey}"` order
/// without allocating formatted strings.
#[inline]
fn cmp_record_path(c1: &str, r1: &str, c2: &str, r2: &str) -> std::cmp::Ordering {
    if c1 == c2 {
        return r1.cmp(r2);
    }
    let b1 = c1.as_bytes();
    let b2 = c2.as_bytes();
    let min = b1.len().min(b2.len());
    match b1[..min].cmp(&b2[..min]) {
        std::cmp::Ordering::Equal => {
            let next1 = b1.get(min).copied().unwrap_or(b'/');
            let next2 = b2.get(min).copied().unwrap_or(b'/');
            next1.cmp(&next2)
        }
        ord => ord,
    }
}

fn parse_repo_star_meta<R: Read>(star: &Reader<R>) -> Result<SpaceCommit, SpaceError> {
    if star.meta_type() != SPACE_REPO_STAR_TYPE {
        return Err(SpaceError::InvalidArchive(format!(
            "expected STAR $type {SPACE_REPO_STAR_TYPE:?}, got {:?}",
            star.meta_type()
        )));
    }
    let Value::Map(entries) = star.meta_value()? else {
        return Err(SpaceError::InvalidArchive("meta must be map".into()));
    };

    let mut ver: Option<i64> = None;
    let mut repo: Option<&str> = None;
    let mut space: Option<&str> = None;
    let mut rev: Option<&str> = None;
    let mut data: Option<&[u8]> = None;

    for (k, v) in entries {
        match (k, v) {
            ("$type", _) => {}
            ("ver", Value::Unsigned(n)) => {
                ver = Some(i64::try_from(n).map_err(|_| {
                    SpaceError::InvalidArchive(format!("unsupported repo STAR version: {n}"))
                })?);
            }
            ("ver", Value::Signed(n)) => ver = Some(n),
            ("repo", Value::Text(s)) => repo = Some(s),
            ("space", Value::Text(s)) => space = Some(s),
            ("rev", Value::Text(s)) => rev = Some(s),
            ("data", Value::Bytes(b)) => data = Some(b),
            _ => {}
        }
    }

    let ver = ver.ok_or_else(|| SpaceError::InvalidArchive("missing meta.ver".into()))?;
    if ver != COMMIT_VERSION {
        return Err(SpaceError::InvalidArchive(format!(
            "unsupported repo STAR version: {ver}"
        )));
    }
    let repo =
        Did::try_from(repo.ok_or_else(|| SpaceError::InvalidArchive("missing meta.repo".into()))?)?;
    let space = SpaceRef::parse(
        space.ok_or_else(|| SpaceError::InvalidArchive("missing meta.space".into()))?,
    )?;
    let rev =
        Tid::try_from(rev.ok_or_else(|| SpaceError::InvalidArchive("missing meta.rev".into()))?)?;
    let data_slice = data.ok_or_else(|| SpaceError::InvalidArchive("missing meta.data".into()))?;
    if data_slice.len() != 32 {
        return Err(SpaceError::InvalidArchive(format!(
            "meta.data must be 32 bytes, got {}",
            data_slice.len()
        )));
    }
    let mut data_arr = [0u8; 32];
    data_arr.copy_from_slice(data_slice);

    Ok(SpaceCommit {
        ver,
        repo,
        space,
        rev,
        data: data_arr,
    })
}

/// Parse a `"{collection}/{rkey}"` record path.
pub fn parse_record_path(path: &str) -> Result<(Nsid, RecordKey), SpaceError> {
    let Some((coll, rest)) = path.split_once('/') else {
        return Err(SpaceError::InvalidArchive(format!(
            "invalid record path (missing '/'): {path:?}"
        )));
    };
    if rest.contains('/') {
        return Err(SpaceError::InvalidArchive(format!(
            "invalid record path (extra '/'): {path:?}"
        )));
    }
    let collection = Nsid::try_from(coll)?;
    let rkey = RecordKey::try_from(rest)?;
    Ok((collection, rkey))
}

// ---------------------------------------------------------------------------
// Profile 2: atproto-space-meta
// ---------------------------------------------------------------------------

/// A policy-state entry in an `atproto-space-meta` archive (canonical CBOR map).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyStateEntry {
    pub key: String,
    pub cbor: Vec<u8>,
}

/// A writer entry in an `atproto-space-meta` archive (`writer/{did}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceMetaWriter {
    pub did: Did,
    pub repo_rev: Tid,
    pub data: [u8; 32],
    pub space_rev: Tid,
}

/// Complete decoded `atproto-space-meta` STAR archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceMetaArchive {
    pub space: SpaceRef,
    /// Canonical ATProto CBOR map bytes for the `"policy"` entry.
    pub policy_cbor: Vec<u8>,
    pub policy_state: Vec<PolicyStateEntry>,
    pub writers: Vec<SpaceMetaWriter>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MetaSection {
    Policy = 0,
    PolicyState = 1,
    Writers = 2,
}

const POLICY_KEY: &str = "policy";
const WRITER_KEY_PREFIX: &str = "writer/";

/// Read and validate an `atproto-space-meta` STAR archive.
///
/// Enforces 3 ordered sections (`policy`, policy-state `{nsid}/{rkey}`,
/// `writer/{did}`) with strict bytewise key order *within each section* (not
/// globally sorted across sections).
pub fn read_space_meta_star<R: Read>(reader: R) -> Result<SpaceMetaArchive, SpaceError> {
    let mut star = Reader::open(reader, SPACE_STAR_OPTIONS)?;
    if star.meta_type() != SPACE_META_STAR_TYPE {
        return Err(SpaceError::InvalidArchive(format!(
            "expected STAR $type {SPACE_META_STAR_TYPE:?}, got {:?}",
            star.meta_type()
        )));
    }
    let space = parse_space_meta_header(&star)?;

    let mut policy_cbor: Option<Vec<u8>> = None;
    let mut policy_state = Vec::new();
    let mut writers = Vec::new();

    let mut current_section: Option<MetaSection> = None;
    let mut prev_key: Option<Vec<u8>> = None;

    while let Some(pair) = star.next_pair()? {
        let key_str = std::str::from_utf8(&pair.key).map_err(|_| {
            SpaceError::InvalidArchive("non-UTF-8 key in atproto-space-meta STAR".into())
        })?;
        let key_section = if key_str == POLICY_KEY {
            MetaSection::Policy
        } else if key_str.starts_with(WRITER_KEY_PREFIX) {
            MetaSection::Writers
        } else {
            MetaSection::PolicyState
        };

        if current_section != Some(key_section) {
            if let Some(cur) = current_section
                && key_section < cur
            {
                return Err(SpaceError::InvalidArchive(format!(
                    "section out of order at {key_str:?}"
                )));
            }
            current_section = Some(key_section);
            prev_key = None;
        }
        if let Some(ref prev) = prev_key
            && pair.key.as_slice() <= prev.as_slice()
        {
            return Err(SpaceError::InvalidArchive(format!(
                "duplicate or out-of-order key in section: {key_str:?}"
            )));
        }
        prev_key = Some(pair.key.clone());

        validate_atproto_record(&pair.value).map_err(|e| {
            SpaceError::InvalidArchive(format!("invalid CBOR map at {key_str:?}: {e}"))
        })?;

        match key_section {
            MetaSection::Policy => {
                policy_cbor = Some(pair.value);
            }
            MetaSection::PolicyState => {
                policy_state.push(PolicyStateEntry {
                    key: key_str.to_owned(),
                    cbor: pair.value,
                });
            }
            MetaSection::Writers => {
                let did_str = &key_str[WRITER_KEY_PREFIX.len()..];
                let did = Did::try_from(did_str).map_err(|e| {
                    SpaceError::InvalidArchive(format!(
                        "invalid DID in writer key {key_str:?}: {e}"
                    ))
                })?;
                let writer = parse_writer_cbor(did, &pair.value)?;
                writers.push(writer);
            }
        }
    }

    let policy_cbor = policy_cbor
        .ok_or_else(|| SpaceError::InvalidArchive("missing required \"policy\" entry".into()))?;

    Ok(SpaceMetaArchive {
        space,
        policy_cbor,
        policy_state,
        writers,
    })
}

/// Write an `atproto-space-meta` STAR archive, ordering sections as
/// `policy` -> sorted `policy_state` -> sorted `writer/{did}`.
pub fn write_space_meta_star<W: Write>(
    writer: W,
    archive: &SpaceMetaArchive,
) -> Result<W, SpaceError> {
    validate_atproto_record(&archive.policy_cbor)?;
    let meta = Value::Map(vec![
        ("$type", Value::Text(SPACE_META_STAR_TYPE)),
        ("space", Value::Text(archive.space.as_str())),
        ("ver", Value::Unsigned(COMMIT_VERSION as u64)),
    ]);
    let meta_bytes = encode_value(&meta)?;
    let mut w = Writer::new(writer, &meta_bytes)?;

    // Section 1: policy
    w.write_pair(POLICY_KEY.as_bytes(), &archive.policy_cbor)?;

    // Section 2: policyState (sorted strictly bytewise)
    let mut ps: Vec<(&[u8], &[u8])> = archive
        .policy_state
        .iter()
        .map(|e| (e.key.as_bytes(), e.cbor.as_slice()))
        .collect();
    ps.sort_by(|a, b| a.0.cmp(b.0));
    let mut prev: Option<&[u8]> = None;
    for (k, v) in ps {
        if prev == Some(k) {
            return Err(SpaceError::InvalidArchive(
                "duplicate policyState key".into(),
            ));
        }
        validate_atproto_record(v)?;
        w.write_pair(k, v)?;
        prev = Some(k);
    }

    // Section 3: writer/{did} (sorted strictly bytewise)
    let mut ws: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(archive.writers.len());
    for wr in &archive.writers {
        let key = format!("{WRITER_KEY_PREFIX}{}", wr.did).into_bytes();
        let repo_rev_str = wr.repo_rev.to_string();
        let space_rev_str = wr.space_rev.to_string();
        let val = encode_value(&Value::Map(vec![
            ("data", Value::Bytes(&wr.data)),
            ("repoRev", Value::Text(&repo_rev_str)),
            ("spaceRev", Value::Text(&space_rev_str)),
        ]))?;
        ws.push((key, val));
    }
    ws.sort_by(|a, b| a.0.cmp(&b.0));
    let mut prev_w: Option<&[u8]> = None;
    for (k, v) in &ws {
        if prev_w == Some(k.as_slice()) {
            return Err(SpaceError::InvalidArchive("duplicate writer key".into()));
        }
        w.write_pair(k, v)?;
        prev_w = Some(k.as_slice());
    }

    Ok(w.finish()?)
}

fn parse_space_meta_header<R: Read>(star: &Reader<R>) -> Result<SpaceRef, SpaceError> {
    let Value::Map(entries) = star.meta_value()? else {
        return Err(SpaceError::InvalidArchive("meta must be map".into()));
    };
    let mut ver: Option<i64> = None;
    let mut space: Option<&str> = None;
    for (k, v) in entries {
        match (k, v) {
            ("ver", Value::Unsigned(n)) => ver = i64::try_from(n).ok(),
            ("ver", Value::Signed(n)) => ver = Some(n),
            ("space", Value::Text(s)) => space = Some(s),
            _ => {}
        }
    }
    if ver != Some(COMMIT_VERSION) {
        return Err(SpaceError::InvalidArchive(format!(
            "unsupported space-meta STAR version: {ver:?}"
        )));
    }
    let space = SpaceRef::parse(
        space.ok_or_else(|| SpaceError::InvalidArchive("missing meta.space".into()))?,
    )?;
    Ok(space)
}

fn parse_writer_cbor(did: Did, cbor: &[u8]) -> Result<SpaceMetaWriter, SpaceError> {
    let Value::Map(entries) = crate::cbor::decode(cbor)? else {
        return Err(SpaceError::InvalidArchive(
            "writer entry must be map".into(),
        ));
    };
    let mut repo_rev: Option<&str> = None;
    let mut data: Option<&[u8]> = None;
    let mut space_rev: Option<&str> = None;
    for (k, v) in entries {
        match (k, v) {
            ("repoRev", Value::Text(s)) => repo_rev = Some(s),
            ("data", Value::Bytes(b)) => data = Some(b),
            ("spaceRev", Value::Text(s)) => space_rev = Some(s),
            _ => {}
        }
    }
    let repo_rev = Tid::try_from(
        repo_rev.ok_or_else(|| SpaceError::InvalidArchive("missing writer.repoRev".into()))?,
    )?;
    let space_rev = Tid::try_from(
        space_rev.ok_or_else(|| SpaceError::InvalidArchive("missing writer.spaceRev".into()))?,
    )?;
    let data_slice =
        data.ok_or_else(|| SpaceError::InvalidArchive("missing writer.data".into()))?;
    if data_slice.len() != 32 {
        return Err(SpaceError::InvalidArchive(format!(
            "writer.data must be 32 bytes, got {}",
            data_slice.len()
        )));
    }
    let mut data_arr = [0u8; 32];
    data_arr.copy_from_slice(data_slice);
    Ok(SpaceMetaWriter {
        did,
        repo_rev,
        data: data_arr,
        space_rev,
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn repo_star_roundtrip_and_tamper_detection() {
        let coll: Nsid = "org.example.post".parse().unwrap();
        let r1: RecordKey = "3jui7kd54zh2a".parse().unwrap();
        let r2: RecordKey = "3jui7kd54zh2b".parse().unwrap();
        let v1 = encode_value(&Value::Map(vec![("text", Value::Text("first"))])).unwrap();
        let v2 = encode_value(&Value::Map(vec![("text", Value::Text("second"))])).unwrap();

        let mut lh = LtHash::new();
        lh.add(&coll, &r1, &Cid::compute(Codec::Drisl, &v1));
        lh.add(&coll, &r2, &Cid::compute(Codec::Drisl, &v2));

        let commit = SpaceCommit {
            ver: 1,
            repo: "did:plc:bob0000000000000000000000".parse().unwrap(),
            space: SpaceRef::parse(
                "at:space/did:plc:alice00000000000000000000/org.example.forum/self",
            )
            .unwrap(),
            rev: "3jui7kd54zh2z".parse().unwrap(),
            data: lh.digest(),
        };

        // Pass unsorted to writer; writer must sort into strict bytewise order.
        let raw = write_repo_star(
            Vec::new(),
            &commit,
            &[
                (coll.clone(), r2.clone(), v2.clone()),
                (coll.clone(), r1.clone(), v1.clone()),
            ],
        )
        .unwrap();

        let decoded = read_repo_star(Cursor::new(&raw)).unwrap();
        assert_eq!(decoded.commit, commit);
        assert_eq!(decoded.records.len(), 2);
        assert_eq!(decoded.records[0].rkey, r1);
        assert_eq!(decoded.records[1].rkey, r2);
        assert_eq!(decoded.lthash, lh);

        // Tamper with commit.data -> ContentIntegrity error.
        let mut bad_commit = commit.clone();
        bad_commit.data[0] ^= 0xff;
        let bad_raw = write_repo_star(Vec::new(), &bad_commit, &[(coll, r1, v1)]).unwrap();
        assert!(matches!(
            read_repo_star(Cursor::new(&bad_raw)),
            Err(SpaceError::ContentIntegrity(_))
        ));
    }

    #[test]
    fn space_meta_star_three_section_ordering_and_roundtrip() {
        let space =
            SpaceRef::parse("at:space/did:plc:alice00000000000000000000/org.example.forum/self")
                .unwrap();
        let policy_cbor = encode_value(&Value::Map(vec![(
            "$type",
            Value::Text("com.atproto.memberspace.policy"),
        )]))
        .unwrap();
        let member_cbor = encode_value(&Value::Map(vec![
            ("read", Value::Bool(true)),
            ("write", Value::Bool(true)),
        ]))
        .unwrap();

        // Notice policy_state key "com.atproto.memberspace.member/..." is lexicographically
        // BEFORE "policy", proving sections are NOT globally sorted!
        let archive = SpaceMetaArchive {
            space: space.clone(),
            policy_cbor,
            policy_state: vec![
                PolicyStateEntry {
                    key: "com.atproto.memberspace.member/did:plc:bob0000000000000000000000".into(),
                    cbor: member_cbor.clone(),
                },
                PolicyStateEntry {
                    key: "com.atproto.memberspace.member/did:plc:alice00000000000000000000".into(),
                    cbor: member_cbor,
                },
            ],
            writers: vec![SpaceMetaWriter {
                did: "did:plc:bob0000000000000000000000".parse().unwrap(),
                repo_rev: "3jui7kd54zh2a".parse().unwrap(),
                data: [0x11u8; 32],
                space_rev: "3jui7kd54zh2b".parse().unwrap(),
            }],
        };

        let raw = write_space_meta_star(Vec::new(), &archive).unwrap();
        let decoded = read_space_meta_star(Cursor::new(&raw)).unwrap();
        assert_eq!(decoded.space, space);
        assert_eq!(decoded.policy_cbor, archive.policy_cbor);
        assert_eq!(decoded.policy_state.len(), 2);
        // Sorted within policy_state section
        assert!(decoded.policy_state[0].key < decoded.policy_state[1].key);
        assert_eq!(decoded.writers, archive.writers);
    }
}
