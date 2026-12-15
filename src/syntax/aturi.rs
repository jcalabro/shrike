use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::syntax::spaceref::{MAX_AT_URI_LEN, SPACE_URI_PREFIX};
use crate::syntax::{
    AtIdentifier, CC_FRAG, CHAR_LUT, Did, Handle, Nsid, RecordKey, SpaceRef, SyntaxError,
};

/// A validated AT Protocol URI:
/// - Public: `"at://<authority>[/<collection>[/<rkey>]][#<fragment>]"`
/// - Space ref: `"at:space/<spaceDid>/<spaceType>/<skey>[#<fragment>]"`
/// - Space record: `"at:space/<spaceDid>/<spaceType>/<skey>/<authorDid>/<collection>/<rkey>[#<fragment>]"`
///
/// Guaranteed to be valid on construction. Use `TryFrom<&str>` or `.parse()`.
/// Fragments, when present, are percent-encoded JSON pointers (`#/text`).
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AtUri(String);

impl AtUri {
    /// Construct from a string already known to be a valid AT-URI.
    pub(crate) fn from_validated(s: String) -> Self {
        Self(s)
    }

    /// Returns `true` if this URI addresses permissioned space data (`at:space/...`).
    pub fn is_space(&self) -> bool {
        self.0.starts_with(SPACE_URI_PREFIX)
    }

    /// Returns `true` if this URI is a 3-segment space reference with no fragment.
    ///
    /// Matches strict `SpaceRef::parse` semantics (fragments are rejected;
    /// note that TS `isSpaceRefString` allows fragments while `SpaceRef.parse` does not).
    pub fn is_space_ref(&self) -> bool {
        self.is_space() && self.fragment().is_none() && self.author_did().is_none()
    }

    /// Returns the authority portion (DID or handle) for public `at://` URIs.
    ///
    /// For `"at://did:plc:abc123/app.bsky.feed.post/tid"` returns `"did:plc:abc123"`.
    /// For `at:space/...` URIs, returns `""` so callers never confuse
    /// `space_did` with `author_did`. Use [`AtUri::space_did`] or
    /// [`AtUri::author_did`] instead.
    pub fn authority(&self) -> &str {
        if self.is_space() {
            return "";
        }
        // Safety: validated on construction — always has "at://<authority>" form.
        let rest = self.after_scheme();
        match rest.find('/') {
            Some(idx) => &rest[..idx],
            None => rest,
        }
    }

    /// Returns the space authority DID for `at:space/...` URIs, or `None` for public URIs.
    pub fn space_did(&self) -> Option<&str> {
        self.space_segment(0)
    }

    /// Returns the space type NSID for `at:space/...` URIs, or `None` for public URIs.
    pub fn space_type(&self) -> Option<&str> {
        self.space_segment(1)
    }

    /// Returns the space key (`skey`) for `at:space/...` URIs, or `None` for public URIs.
    pub fn space_key(&self) -> Option<&str> {
        self.space_segment(2)
    }

    /// Returns the [`SpaceRef`] this space URI belongs to (works for both
    /// 3-segment space refs and 6-segment space record URIs, stripping any
    /// record path or `#fragment`), or `None` for public `at://` URIs.
    pub fn space_ref(&self) -> Option<SpaceRef> {
        let (space_did, space_type, skey, _) = self.space_parts()?;
        let mut s = String::with_capacity(
            SPACE_URI_PREFIX.len() + space_did.len() + 1 + space_type.len() + 1 + skey.len(),
        );
        s.push_str(SPACE_URI_PREFIX);
        s.push_str(space_did);
        s.push('/');
        s.push_str(space_type);
        s.push('/');
        s.push_str(skey);
        Some(SpaceRef::from_validated(s))
    }

    /// Returns the author DID of the record.
    ///
    /// - For 6-segment `at:space/...` record URIs: returns `Some(authorDid)`.
    /// - For 3-segment `at:space/...` space refs: returns `None`.
    /// - For public `at://` URIs: returns `Some(did)` when the authority is a DID,
    ///   or `None` when it is a handle.
    pub fn author_did(&self) -> Option<&str> {
        if self.is_space() {
            return self.space_segment(3);
        }
        let auth = self.authority();
        if auth.starts_with("did:") {
            Some(auth)
        } else {
            None
        }
    }

    /// Returns the collection NSID path segment, or `None` if not present.
    ///
    /// Works uniformly for both public `at://` URIs and 6-segment `at:space/...`
    /// record URIs (returns `None` for 3-segment space refs).
    pub fn collection(&self) -> Option<&str> {
        if self.is_space() {
            return self.space_segment(4);
        }
        let rest = self.after_scheme();
        let after_auth = match rest.find('/') {
            Some(idx) => &rest[idx + 1..],
            None => return None,
        };
        if after_auth.is_empty() {
            return None;
        }
        match after_auth.find('/') {
            Some(idx) => Some(&after_auth[..idx]),
            None => Some(after_auth),
        }
    }

    /// Returns the record key path segment, or `None` if not present.
    ///
    /// Works uniformly for both public `at://` URIs and 6-segment `at:space/...`
    /// record URIs (returns `None` for 3-segment space refs).
    pub fn rkey(&self) -> Option<&str> {
        if self.is_space() {
            return self.space_segment(5);
        }
        let rest = self.after_scheme();
        let after_auth = match rest.find('/') {
            Some(idx) => &rest[idx + 1..],
            None => return None,
        };
        let after_coll = match after_auth.find('/') {
            Some(idx) => &after_auth[idx + 1..],
            None => return None,
        };
        if after_coll.is_empty() {
            None
        } else {
            Some(after_coll)
        }
    }

    /// Returns the fragment without its `#`, still percent-encoded, or
    /// `None` if not present.
    ///
    /// For `"at://did:plc:abc123/app.bsky.feed.post/tid#/text"` returns
    /// `"/text"`.
    pub fn fragment(&self) -> Option<&str> {
        self.0.split_once('#').map(|(_, f)| f)
    }

    /// Returns a normalized copy of this URI:
    /// - Preserves `"at:space/"` vs `"at://"`.
    /// - Lowercases handle authorities (public URIs) and NSID authority
    ///   segments (`space_type` and `collection`), while preserving DIDs,
    ///   NSID name segments, record keys, and fragments.
    pub fn normalize(&self) -> AtUri {
        let mut s = String::with_capacity(self.0.len());
        if let Some((space_did, space_type, skey, record)) = self.space_parts() {
            s.push_str(SPACE_URI_PREFIX);
            s.push_str(space_did);
            s.push('/');
            match Nsid::try_from(space_type) {
                Ok(n) => s.push_str(n.as_str()),
                Err(_) => s.push_str(space_type),
            }
            s.push('/');
            s.push_str(skey);
            if let Some((author, coll, rk)) = record {
                s.push('/');
                s.push_str(author);
                s.push('/');
                match Nsid::try_from(coll) {
                    Ok(n) => s.push_str(n.as_str()),
                    Err(_) => s.push_str(coll),
                }
                s.push('/');
                s.push_str(rk);
            }
        } else {
            s.push_str("at://");
            let auth = self.authority();
            if auth.starts_with("did:") {
                s.push_str(auth);
            } else {
                match Handle::try_from(auth) {
                    Ok(h) => s.push_str(h.as_str()),
                    Err(_) => s.push_str(auth),
                }
            }
            if let Some(coll) = self.collection() {
                s.push('/');
                match Nsid::try_from(coll) {
                    Ok(n) => s.push_str(n.as_str()),
                    Err(_) => s.push_str(coll),
                }
            }
            if let Some(rk) = self.rkey() {
                s.push('/');
                s.push_str(rk);
            }
        }
        if let Some(frag) = self.fragment() {
            s.push('#');
            s.push_str(frag);
        }
        AtUri(s)
    }

    /// Returns the inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The URI after `at://` and before any fragment.
    fn after_scheme(&self) -> &str {
        let end = self.0.find('#').unwrap_or(self.0.len());
        self.0.get(5..end).unwrap_or("")
    }

    /// Split a space URI once into `(space_did, space_type, skey, Option<(author_did, collection, rkey)>)`.
    #[allow(clippy::type_complexity)]
    fn space_parts(&self) -> Option<(&str, &str, &str, Option<(&str, &str, &str)>)> {
        let body = self.0.strip_prefix(SPACE_URI_PREFIX)?;
        let end = body.find('#').unwrap_or(body.len());
        let mut parts = body[..end].split('/');
        let space_did = parts.next()?;
        let space_type = parts.next()?;
        let skey = parts.next()?;
        let record = match (parts.next(), parts.next(), parts.next()) {
            (Some(author), Some(coll), Some(rk)) => Some((author, coll, rk)),
            _ => None,
        };
        Some((space_did, space_type, skey, record))
    }

    /// Return the `n`-th `/`-delimited segment after `"at:space/"` (before any `#fragment`).
    fn space_segment(&self, n: usize) -> Option<&str> {
        let body = self.0.strip_prefix(SPACE_URI_PREFIX)?;
        let end = body.find('#').unwrap_or(body.len());
        body[..end].split('/').nth(n)
    }
}

impl fmt::Display for AtUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for AtUri {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for AtUri {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl AtUri {
    #[inline]
    pub(crate) fn check_bytes(raw: &[u8]) -> bool {
        if raw.is_empty() || raw.len() > MAX_AT_URI_LEN {
            return false;
        }
        let uri = match raw.iter().position(|&b| b == b'#') {
            Some(hash) => {
                if !check_fragment_bytes(&raw[hash + 1..]) {
                    return false;
                }
                &raw[..hash]
            }
            None => raw,
        };

        if let Some(rest) = uri.strip_prefix(b"at://") {
            if rest.is_empty() {
                return false;
            }
            let Some(s1) = rest.iter().position(|&b| b == b'/') else {
                return AtIdentifier::check_bytes(rest);
            };
            if !AtIdentifier::check_bytes(&rest[..s1]) {
                return false;
            }
            let after_auth = &rest[s1 + 1..];
            if after_auth.is_empty() {
                return false;
            }
            let Some(s2) = after_auth.iter().position(|&b| b == b'/') else {
                return Nsid::check_bytes(after_auth).is_some();
            };
            Nsid::check_bytes(&after_auth[..s2]).is_some()
                && RecordKey::check_bytes(&after_auth[s2 + 1..])
        } else if let Some(rest) = uri.strip_prefix(b"at:space/") {
            check_space_uri_body_bytes(rest)
        } else {
            false
        }
    }

    #[inline]
    pub(crate) fn validate(raw: &str) -> Result<(), SyntaxError> {
        if Self::check_bytes(raw.as_bytes()) {
            return Ok(());
        }
        Self::validate_slow(raw)
    }

    #[cold]
    #[inline(never)]
    fn validate_slow(raw: &str) -> Result<(), SyntaxError> {
        let err = |msg: &str| SyntaxError::InvalidAtUri(format!("{raw:?}: {msg}"));

        if raw.is_empty() {
            return Err(err("empty"));
        }
        if raw.len() > MAX_AT_URI_LEN {
            return Err(err("too long"));
        }

        let uri = match raw.find('#') {
            Some(hash) => {
                validate_fragment(&raw[hash + 1..])
                    .map_err(|m| err(&format!("invalid fragment: {m}")))?;
                &raw[..hash]
            }
            None => raw,
        };

        if let Some(rest) = uri.strip_prefix(SPACE_URI_PREFIX) {
            return validate_space_uri_body(rest, raw);
        }

        if !uri.starts_with("at://") {
            return Err(err("must start with \"at://\" or \"at:space/\""));
        }

        let rest = &uri[5..];
        if rest.is_empty() {
            return Err(err("empty authority"));
        }

        let find = |s: &str, c| s.bytes().position(|b| b == c);

        let (authority, has_path) = match find(rest, b'/') {
            Some(idx) => (&rest[..idx], true),
            None => (rest, false),
        };

        if authority.is_empty() {
            return Err(err("empty authority"));
        }

        AtIdentifier::validate(authority).map_err(|e| err(&format!("invalid authority: {e}")))?;

        if !has_path {
            return Ok(());
        }

        let after_auth = &rest[authority.len() + 1..];
        if after_auth.is_empty() {
            return Err(err("trailing slash without collection"));
        }

        let (collection, has_rkey) = match find(after_auth, b'/') {
            Some(idx) => (&after_auth[..idx], true),
            None => (after_auth, false),
        };

        if collection.is_empty() {
            return Err(err("empty collection segment"));
        }

        Nsid::validate(collection).map_err(|e| err(&format!("invalid collection: {e}")))?;

        if !has_rkey {
            return Ok(());
        }

        let rkey = &after_auth[collection.len() + 1..];
        if rkey.is_empty() {
            return Err(err("trailing slash without record key"));
        }

        RecordKey::validate(rkey).map_err(|e| err(&format!("invalid record key: {e}")))?;

        Ok(())
    }
}

fn check_space_uri_body_bytes(rest: &[u8]) -> bool {
    let mut parts = rest.split(|&b| b == b'/');
    let (Some(space_did), Some(space_type), Some(skey)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if !Did::check_bytes(space_did)
        || Nsid::check_bytes(space_type).is_none()
        || !RecordKey::check_bytes(skey)
    {
        return false;
    }
    match parts.next() {
        None => true,
        Some(author_did) => {
            let (Some(collection), Some(rkey), None) = (parts.next(), parts.next(), parts.next())
            else {
                return false;
            };
            Did::check_bytes(author_did)
                && Nsid::check_bytes(collection).is_some()
                && RecordKey::check_bytes(rkey)
        }
    }
}

fn check_fragment_bytes(b: &[u8]) -> bool {
    if b.first() != Some(&b'/') {
        return false;
    }
    let mut has_pct = false;
    for &c in b {
        if (CHAR_LUT[c as usize] & CC_FRAG) == 0 {
            return false;
        }
        has_pct |= c == b'%';
    }
    if !has_pct {
        return true;
    }
    let mut stack = [0u8; 256];
    let mut heap = Vec::new();
    let use_stack = b.len() <= stack.len();
    if !use_stack {
        heap.reserve(b.len());
    }
    let mut out_len = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        let decoded_byte = if b[i] == b'%' {
            let (Some(hi), Some(lo)) = (
                b.get(i + 1).and_then(hex_value),
                b.get(i + 2).and_then(hex_value),
            ) else {
                return false;
            };
            i += 3;
            (hi << 4) | lo
        } else {
            let c = b[i];
            i += 1;
            c
        };
        if use_stack {
            stack[out_len] = decoded_byte;
            out_len += 1;
        } else {
            heap.push(decoded_byte);
        }
    }
    let slice = if use_stack {
        &stack[..out_len]
    } else {
        &heap[..]
    };
    std::str::from_utf8(slice).is_ok()
}

/// Validate the body after `"at:space/"` (and before any `#fragment`) of a
/// space AT-URI: either 3 segments (`spaceDid/spaceType/skey`) or 6 segments
/// (`spaceDid/spaceType/skey/authorDid/collection/rkey`).
fn validate_space_uri_body(rest: &str, raw: &str) -> Result<(), SyntaxError> {
    let err = |msg: &str| SyntaxError::InvalidAtUri(format!("{raw:?}: {msg}"));

    if rest.is_empty() {
        return Err(err("empty space URI body"));
    }
    if rest.contains('?') {
        return Err(err("query strings are not allowed in space URIs"));
    }
    if rest.ends_with('/') {
        return Err(err("trailing slash is not allowed"));
    }

    let mut parts = rest.split('/');
    let Some(space_did) = parts.next() else {
        return Err(err("missing spaceDid"));
    };
    let Some(space_type) = parts.next() else {
        return Err(err("missing spaceType"));
    };
    let Some(skey) = parts.next() else {
        return Err(err("missing skey"));
    };

    Did::validate(space_did).map_err(|e| err(&format!("invalid spaceDid: {e}")))?;
    Nsid::validate(space_type).map_err(|e| err(&format!("invalid spaceType: {e}")))?;
    RecordKey::validate(skey).map_err(|e| err(&format!("invalid skey: {e}")))?;

    match parts.next() {
        None => Ok(()),
        Some(author_did) => {
            let Some(collection) = parts.next() else {
                return Err(err("space record URI missing collection"));
            };
            let Some(rkey) = parts.next() else {
                return Err(err("space record URI missing rkey"));
            };
            if parts.next().is_some() {
                return Err(err("space URI has too many segments"));
            }
            Did::validate(author_did).map_err(|e| err(&format!("invalid authorDid: {e}")))?;
            Nsid::validate(collection).map_err(|e| err(&format!("invalid collection: {e}")))?;
            RecordKey::validate(rkey).map_err(|e| err(&format!("invalid rkey: {e}")))?;
            Ok(())
        }
    }
}

/// Check a fragment the way the reference does: a JSON pointer (RFC 6901)
/// made of the URI path characters, whose percent-encoding decodes to UTF-8.
fn validate_fragment(fragment: &str) -> Result<(), &'static str> {
    if !fragment.starts_with('/') {
        return Err("must be a JSON pointer, starting with '/'");
    }
    if !fragment.bytes().all(is_fragment_char) {
        return Err("invalid character");
    }
    if !fragment.contains('%') {
        return Ok(());
    }
    let b = fragment.as_bytes();
    let mut decoded = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let byte = match (
                b.get(i + 1).and_then(hex_value),
                b.get(i + 2).and_then(hex_value),
            ) {
                (Some(hi), Some(lo)) => hi << 4 | lo,
                _ => return Err("'%' must be followed by two hex digits"),
            };
            decoded.push(byte);
            i += 3;
        } else {
            decoded.push(b[i]);
            i += 1;
        }
    }
    match std::str::from_utf8(&decoded) {
        Ok(_) => Ok(()),
        Err(_) => Err("percent-encoding is not UTF-8"),
    }
}

fn is_fragment_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"._~:@!$&'()*+,;=%[]/-".contains(&b)
}

fn hex_value(b: &u8) -> Option<u8> {
    char::from(*b)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

impl TryFrom<&str> for AtUri {
    type Error = SyntaxError;
    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        Self::validate(raw)?;
        Ok(Self(raw.to_owned()))
    }
}

/// A validated AtUri borrowing its original text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtUriRef<'a>(&'a str);

impl<'a> AtUriRef<'a> {
    pub fn as_str(&self) -> &'a str {
        self.0
    }
    pub fn to_owned(self) -> AtUri {
        AtUri(self.0.to_owned())
    }
    pub fn is_space(&self) -> bool {
        self.0.starts_with(SPACE_URI_PREFIX)
    }
    pub fn is_space_ref(&self) -> bool {
        self.is_space() && self.fragment().is_none() && self.author_did().is_none()
    }
    pub fn space_did(&self) -> Option<&'a str> {
        self.space_segment(0)
    }
    pub fn space_type(&self) -> Option<&'a str> {
        self.space_segment(1)
    }
    pub fn space_key(&self) -> Option<&'a str> {
        self.space_segment(2)
    }
    pub fn author_did(&self) -> Option<&'a str> {
        if self.is_space() {
            return self.space_segment(3);
        }
        let end = self.0.find('#').unwrap_or(self.0.len());
        let rest = self.0.get(5..end).unwrap_or("");
        let auth = match rest.find('/') {
            Some(i) => &rest[..i],
            None => rest,
        };
        if auth.starts_with("did:") {
            Some(auth)
        } else {
            None
        }
    }
    pub fn fragment(&self) -> Option<&'a str> {
        self.0.split_once('#').map(|(_, f)| f)
    }
    fn space_segment(&self, n: usize) -> Option<&'a str> {
        let body = self.0.strip_prefix(SPACE_URI_PREFIX)?;
        let end = body.find('#').unwrap_or(body.len());
        body[..end].split('/').nth(n)
    }
}

impl<'a> TryFrom<&'a str> for AtUriRef<'a> {
    type Error = SyntaxError;
    fn try_from(raw: &'a str) -> Result<Self, Self::Error> {
        AtUri::validate(raw)?;
        Ok(Self(raw))
    }
}

impl FromStr for AtUri {
    type Err = SyntaxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        AtUri::try_from(s)
    }
}

impl Serialize for AtUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for AtUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AtUriVisitor;

        impl serde::de::Visitor<'_> for AtUriVisitor {
            type Value = AtUri;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an AT Protocol URI")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                AtUri::try_from(v).map_err(E::custom)
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                AtUri::validate(&v).map_err(E::custom)?;
                Ok(AtUri(v))
            }
        }

        deserializer.deserialize_str(AtUriVisitor)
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

    /// Load test vectors, keeping each raw line (untrimmed) so that vectors
    /// whose (in)validity depends on leading/trailing whitespace are preserved.
    /// Comment (`#`) and blank lines are filtered on the trimmed form.
    fn load_vectors(path: &str) -> Vec<String> {
        let content = std::fs::read_to_string(path).unwrap();
        content
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .map(String::from)
            .collect()
    }

    #[test]
    fn component_validation_rejects_queries_bad_fragments_and_extra_segments() {
        for valid in [
            "at://alice.test",
            "at://did:plc:abc/app.bsky.feed.post",
            "at://alice.test/app.bsky.feed.post/3l3qo2vuowo2b",
        ] {
            assert!(AtUri::try_from(valid).is_ok());
            for index in 5..=valid.len() {
                let mut query = valid.to_owned();
                query.insert(index, '?');
                assert!(AtUri::try_from(query.as_str()).is_err(), "{query}");

                // A '#' starts a fragment, which is a valid JSON pointer only
                // when a '/' follows it (and something precedes it).
                let mut fragment = valid.to_owned();
                fragment.insert(index, '#');
                let pointer = index > 5 && valid[index..].starts_with('/');
                assert_eq!(
                    AtUri::try_from(fragment.as_str()).is_ok(),
                    pointer,
                    "{fragment}"
                );
            }
        }
        for bad in [
            "at://alice.test/app.bsky.feed.post/a/b",
            "at://alice.test/app.bsky.feed.post/a/",
            "at://alice.test/app.bsky.feed.post//b",
        ] {
            assert!(AtUri::try_from(bad).is_err());
        }
    }

    #[test]
    fn aturi_interop_valid() {
        let vectors = load_vectors("testdata/aturi_syntax_valid.txt");
        assert!(!vectors.is_empty(), "no vectors loaded");
        for v in &vectors {
            AtUri::try_from(v.as_str())
                .unwrap_or_else(|e| panic!("should be valid AT-URI: {v:?}, got error: {e}"));
        }
    }

    #[test]
    fn aturi_interop_invalid() {
        let vectors = load_vectors("testdata/aturi_syntax_invalid.txt");
        assert!(!vectors.is_empty(), "no vectors loaded");
        for v in &vectors {
            assert!(
                AtUri::try_from(v.as_str()).is_err(),
                "should be invalid AT-URI: {v:?}"
            );
        }
    }

    #[test]
    fn aturi_full_path() {
        let u = AtUri::try_from(
            "at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/3jui7kd2z3b2a",
        )
        .unwrap();
        assert_eq!(u.authority(), "did:plc:z72i7hdynmk6r22z27h6tvur");
        assert_eq!(u.collection(), Some("app.bsky.feed.post"));
        assert_eq!(u.rkey(), Some("3jui7kd2z3b2a"));
    }

    #[test]
    fn aturi_authority_only() {
        let u = AtUri::try_from("at://did:plc:z72i7hdynmk6r22z27h6tvur").unwrap();
        assert_eq!(u.collection(), None);
        assert_eq!(u.rkey(), None);
        assert_eq!(u.fragment(), None);
    }

    #[test]
    fn aturi_with_handle() {
        let u = AtUri::try_from("at://alice.bsky.social/app.bsky.feed.post/abc").unwrap();
        assert_eq!(u.authority(), "alice.bsky.social");
    }

    #[test]
    fn aturi_collection_only() {
        let u =
            AtUri::try_from("at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post").unwrap();
        assert_eq!(u.collection(), Some("app.bsky.feed.post"));
        assert_eq!(u.rkey(), None);
    }

    #[test]
    fn aturi_reject_trailing_slash() {
        assert!(AtUri::try_from("at://did:plc:abc/").is_err());
    }

    /// Regression test: fragments holding a JSON pointer were rejected.
    #[test]
    fn aturi_accepts_json_pointer_fragments() {
        for (uri, fragment) in [
            (
                "at://did:plc:abc/app.bsky.feed.post/3jzfcijpj2z2a#/text",
                "/text",
            ),
            ("at://did:plc:asdf123#/frag", "/frag"),
            ("at://user.bsky.social#/frag", "/frag"),
            ("at://did:plc:asdf123/com.atproto.feed.post#/frag", "/frag"),
            ("at://did:plc:asdf123#/", "/"),
            ("at://did:plc:asdf123#//", "//"),
            (
                "at://did:plc:asdf123#/com.atproto.feed.post/",
                "/com.atproto.feed.post/",
            ),
            ("at://did:plc:asdf123#/[asfd]", "/[asfd]"),
            (
                "at://did:plc:asdf123#/$@!*():,;~.sdf123-_'&+=",
                "/$@!*():,;~.sdf123-_'&+=",
            ),
            ("at://did:plc:asdf123#/a~1b/c~0d/0", "/a~1b/c~0d/0"),
            ("at://did:plc:asdf123#/%20%41%c3%a9", "/%20%41%c3%a9"),
            ("at://did:plc:asdf123#/%F0%9F%98%80", "/%F0%9F%98%80"),
            ("at://did:plc:asdf123#/%00", "/%00"),
        ] {
            let u = AtUri::try_from(uri).unwrap_or_else(|e| panic!("{uri}: {e}"));
            assert_eq!(u.fragment(), Some(fragment), "{uri}");
        }
    }

    #[test]
    fn aturi_rejects_bad_fragments() {
        for uri in [
            "at://did:plc:abc#frag",
            "at://did:plc:abc#",
            "at://did:plc:abc##",
            "at://did:plc:abc#/a#/b",
            "at://did:plc:abc#/a?b",
            "at://did:plc:abc#/a b",
            "at://did:plc:abc#/a\\b",
            "at://did:plc:abc#/a\"b",
            "at://did:plc:abc#/a<b>",
            "at://did:plc:abc#/a^b",
            "at://did:plc:abc#/a`b",
            "at://did:plc:abc#/a{b}",
            "at://did:plc:abc#/a|b",
            "at://did:plc:abc#/é",
            "at://did:plc:abc#/frag ",
            "at://did:plc:abc#/frag\n",
            // Percent-encoding must be complete and decode to UTF-8.
            "at://did:plc:abc#/%",
            "at://did:plc:abc#/%4",
            "at://did:plc:abc#/%zz",
            "at://did:plc:abc#/%+1",
            "at://did:plc:abc#/%FF",
            "at://did:plc:abc#/%c3",
            "at://did:plc:abc#/%c3a9",
            "at://did:plc:abc#/%C0%80",
            "at://did:plc:abc#/%ED%A0%80",
            "at://did:plc:abc#/%F4%90%80%80",
            // A fragment does not excuse the rest of the URI.
            "at://did:plc:abc?q#/frag",
            "at://did:plc:abc/#/frag",
            "at://did:plc:abc/app.bsky.feed.post/#/frag",
            "at://did:plc:abc/app.bsky.feed.post/a/b#/frag",
            "at://#/frag",
            "#/frag",
            "at:/did:plc:abc#/frag",
        ] {
            assert!(AtUri::try_from(uri).is_err(), "{uri:?} should be invalid");
        }
    }

    #[test]
    fn aturi_fragment_counts_toward_length_limit() {
        let base = "at://did:plc:abc#/";
        let fits = format!("{base}{}", "a".repeat(8192 - base.len()));
        assert!(AtUri::try_from(fits.as_str()).is_ok());
        assert!(AtUri::try_from(format!("{fits}a").as_str()).is_err());
    }

    #[test]
    fn aturi_accessors_ignore_fragment() {
        let u = AtUri::try_from("at://did:plc:abc/app.bsky.feed.post/3jzfcijpj2z2a#/a/b").unwrap();
        assert_eq!(u.authority(), "did:plc:abc");
        assert_eq!(u.collection(), Some("app.bsky.feed.post"));
        assert_eq!(u.rkey(), Some("3jzfcijpj2z2a"));
        assert_eq!(u.fragment(), Some("/a/b"));

        let u = AtUri::try_from("at://did:plc:abc#/app.bsky.feed.post/x").unwrap();
        assert_eq!(u.authority(), "did:plc:abc");
        assert_eq!(u.collection(), None);
        assert_eq!(u.rkey(), None);

        let u = AtUri::try_from("at://did:plc:abc/app.bsky.feed.post#/x").unwrap();
        assert_eq!(u.collection(), Some("app.bsky.feed.post"));
        assert_eq!(u.rkey(), None);

        let u = AtUri::try_from("at://did:plc:abc/app.bsky.feed.post/x").unwrap();
        assert_eq!(u.fragment(), None);
    }

    #[test]
    fn aturi_reject_query() {
        assert!(AtUri::try_from("at://did:plc:abc?q=1").is_err());
    }

    #[test]
    fn aturi_reject_wrong_scheme() {
        assert!(AtUri::try_from("http://example.com").is_err());
    }

    #[test]
    fn aturi_reject_percent_encoding_in_authority() {
        // Percent-encoding is never valid in AT URI authorities.
        assert!(AtUri::try_from("at://did:web:localhost%3A1234/app.bsky.feed.post/abc").is_err());
        assert!(AtUri::try_from("at://did:method:val%BB").is_err());
        assert!(AtUri::try_from("at://did%3Aplc%3Amy_did").is_err());
        assert!(AtUri::try_from("at://did%3Aplc%3Amy_did/com.atproto.feed.post/record").is_err());
        assert!(AtUri::try_from("at://user%2Ebsky%2Esocial").is_err());
    }

    #[test]
    fn aturi_serde_roundtrip() {
        let u = AtUri::try_from("at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/abc")
            .unwrap();
        let json = serde_json::to_string(&u).unwrap();
        let parsed: AtUri = serde_json::from_str(&json).unwrap();
        assert_eq!(u, parsed);
    }

    #[test]
    fn space_uri_ref_and_record_accessors() {
        let space = "at:space/did:plc:asdf123/com.example.group/default";
        let record = "at:space/did:plc:asdf123/com.example.group/default/did:plc:user1/com.atproto.feed.post/abc123";

        let u_space = AtUri::try_from(space).unwrap();
        assert!(u_space.is_space());
        assert!(u_space.is_space_ref());
        assert_eq!(u_space.authority(), "");
        assert_eq!(u_space.space_did(), Some("did:plc:asdf123"));
        assert_eq!(u_space.space_type(), Some("com.example.group"));
        assert_eq!(u_space.space_key(), Some("default"));
        assert_eq!(u_space.author_did(), None);
        assert_eq!(u_space.collection(), None);
        assert_eq!(u_space.rkey(), None);
        assert_eq!(u_space.fragment(), None);
        assert_eq!(u_space.space_ref().unwrap().as_str(), space);

        let u_rec = AtUri::try_from(record).unwrap();
        assert!(u_rec.is_space());
        assert!(!u_rec.is_space_ref());
        assert_eq!(u_rec.authority(), "");
        assert_eq!(u_rec.space_did(), Some("did:plc:asdf123"));
        assert_eq!(u_rec.space_type(), Some("com.example.group"));
        assert_eq!(u_rec.space_key(), Some("default"));
        assert_eq!(u_rec.author_did(), Some("did:plc:user1"));
        assert_eq!(u_rec.collection(), Some("com.atproto.feed.post"));
        assert_eq!(u_rec.rkey(), Some("abc123"));
        assert_eq!(u_rec.space_ref().unwrap().as_str(), space);

        let u_frag = AtUri::try_from(&format!("{space}#/frag")[..]).unwrap();
        assert!(u_frag.is_space());
        assert!(!u_frag.is_space_ref());
        assert_eq!(u_frag.fragment(), Some("/frag"));
        assert_eq!(u_frag.space_ref().unwrap().as_str(), space);

        let u_pub_did = AtUri::try_from("at://did:plc:asdf123/com.atproto.feed.post/abc").unwrap();
        assert!(!u_pub_did.is_space());
        assert!(!u_pub_did.is_space_ref());
        assert_eq!(u_pub_did.author_did(), Some("did:plc:asdf123"));
        assert_eq!(u_pub_did.space_did(), None);
        assert_eq!(u_pub_did.space_type(), None);
        assert_eq!(u_pub_did.space_key(), None);
        assert_eq!(u_pub_did.space_ref(), None);

        let u_pub_handle =
            AtUri::try_from("at://user.bsky.social/com.atproto.feed.post/abc").unwrap();
        assert_eq!(u_pub_handle.author_did(), None);
    }

    #[test]
    fn space_uri_rejects_invalid_cases() {
        let space = "at:space/did:plc:asdf123/com.example.group/default";
        for bad in [
            "at:space",
            "at:space/",
            "at:space/did:plc:asdf123",
            "at:space/did:plc:asdf123/com.example.group",
            "at:space/did:plc:asdf123/short/default",
            "at:space/did:plc:asdf123/com.example.group/..",
            "at:space/did:plc:asdf123/com.example.group/.",
            "at:space/user.bsky.social/com.example.group/default",
            "at:space/did:plc/com.example.group/default",
            "at:space//did:plc:asdf123/com.example.group/default",
            "at:space/did:plc:asdf123/com.example.group/default/",
            "at:space/did:plc:asdf123/com.example.group/default?foo=bar",
            "at:space/did:plc:asdf123/com.example.group/default#",
            "at:space/did:plc:asdf123/com.example.group/default#frag",
            "ats://did:plc:asdf123/com.example.group/default",
            "at://did:plc:asdf123/space/com.example.group/default",
            &format!("{space}/user.bsky.social/com.atproto.feed.post/abc123"),
            &format!("{space}/did:plc:user1"),
            &format!("{space}/did:plc:user1/com.atproto.feed.post"),
            &format!("{space}/did:plc:user1/com.atproto.feed.post/abc123/extra"),
            &format!("{space}/did:plc:user1/short/abc123"),
            &format!("{space}/did:plc:user1/com.atproto.feed.post/.."),
            &format!("{space}/did:plc:user1/com.atproto.feed.post/%%%"),
            &format!("{space}/did:plc:user1/com.atproto.feed.post/abc123/"),
        ] {
            assert!(AtUri::try_from(bad).is_err(), "should be invalid: {bad:?}");
        }
    }

    #[test]
    fn aturi_normalize_preserves_scheme_and_lowercases_authorities() {
        let pub_u = AtUri::try_from("at://Alice.Bsky.Social/COM.Example.myPost/AbC#/Ptr").unwrap();
        assert_eq!(
            pub_u.normalize().as_str(),
            "at://alice.bsky.social/com.example.myPost/AbC#/Ptr"
        );

        let sp_ref =
            AtUri::try_from("at:space/did:plc:asdf123/COM.Example.myGroup/MyKey#/Ptr").unwrap();
        assert_eq!(
            sp_ref.normalize().as_str(),
            "at:space/did:plc:asdf123/com.example.myGroup/MyKey#/Ptr"
        );

        let sp_rec = AtUri::try_from(
            "at:space/did:plc:asdf123/COM.Example.myGroup/MyKey/did:plc:user1/COM.Atproto.Feed.myPost/RkEy",
        )
        .unwrap();
        assert_eq!(
            sp_rec.normalize().as_str(),
            "at:space/did:plc:asdf123/com.example.myGroup/MyKey/did:plc:user1/com.atproto.feed.myPost/RkEy"
        );
    }

    #[test]
    fn space_uri_length_cap_percent_did_and_roundtrip() {
        // 8192-byte cap on space URI path (including fragment).
        let base = "at:space/did:plc:asdf123/com.example.group/default#/";
        let fits = format!("{base}{}", "a".repeat(8192 - base.len()));
        assert!(AtUri::try_from(fits.as_str()).is_ok());
        assert!(AtUri::try_from(format!("{fits}a").as_str()).is_err());

        // Deliberate divergence: shrike rejects '%' in DIDs.
        assert!(
            AtUri::try_from("at:space/did:web:localhost%3A1234/com.example.group/default").is_err()
        );
        assert!(
            SpaceRef::parse("at:space/did:web:localhost%3A1234/com.example.group/default").is_err()
        );

        // SpaceRef -> record_uri -> space_ref() round-trip and From<SpaceRef> for AtUri.
        let sr = SpaceRef::parse("at:space/did:plc:asdf123/com.example.group/default").unwrap();
        let author: Did = "did:plc:user1".parse().unwrap();
        let coll: Nsid = "com.atproto.feed.post".parse().unwrap();
        let rk: RecordKey = "abc123".parse().unwrap();
        let rec_uri = sr.record_uri(&author, &coll, &rk).unwrap();
        assert_eq!(rec_uri.space_ref().unwrap(), sr);

        let as_uri: AtUri = sr.clone().into();
        assert!(as_uri.is_space_ref());
        assert_eq!(as_uri.as_str(), sr.as_str());

        // AtUri::default() must not panic on accessors.
        let empty = AtUri::default();
        assert_eq!(empty.authority(), "");
        assert_eq!(empty.collection(), None);
        assert_eq!(empty.rkey(), None);
        assert!(!empty.is_space());
    }
}
