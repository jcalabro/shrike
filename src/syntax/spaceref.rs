use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::syntax::{AtUri, Did, Nsid, RecordKey, SyntaxError};

/// Prefix for all ATProto space URIs and space references.
pub(crate) const SPACE_URI_PREFIX: &str = "at:space/";

/// Maximum byte length of an AT-URI or SpaceRef.
pub(crate) const MAX_AT_URI_LEN: usize = 8192;

/// A validated ATProto space reference: `"at:space/{spaceDid}/{spaceType}/{skey}"`.
///
/// Guaranteed to be valid on construction. Use [`SpaceRef::parse`],
/// [`SpaceRef::new`], `TryFrom<&str>`, or `.parse()`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpaceRef(String);

impl SpaceRef {
    /// Construct a `SpaceRef` from validated components.
    pub fn new(space_did: &Did, space_type: &Nsid, skey: &RecordKey) -> Result<Self, SyntaxError> {
        let len = SPACE_URI_PREFIX.len()
            + space_did.as_str().len()
            + 1
            + space_type.as_str().len()
            + 1
            + skey.as_str().len();
        if len > MAX_AT_URI_LEN {
            return Err(SyntaxError::InvalidSpaceRef(format!(
                "space ref exceeds maximum length of {MAX_AT_URI_LEN} bytes"
            )));
        }
        let mut s = String::with_capacity(len);
        s.push_str(SPACE_URI_PREFIX);
        s.push_str(space_did.as_str());
        s.push('/');
        s.push_str(space_type.as_str());
        s.push('/');
        s.push_str(skey.as_str());
        Ok(Self(s))
    }

    /// Parse and validate a space reference string.
    pub fn parse(raw: &str) -> Result<Self, SyntaxError> {
        Self::validate(raw)?;
        Ok(Self(raw.to_owned()))
    }

    /// Construct from a string already known to be a valid 3-segment space ref.
    pub(crate) fn from_validated(s: String) -> Self {
        Self(s)
    }

    /// Validate a space reference without allocating.
    #[inline]
    pub(crate) fn check_bytes(raw: &[u8]) -> bool {
        if raw.is_empty() || raw.len() > MAX_AT_URI_LEN || !raw.starts_with(b"at:space/") {
            return false;
        }
        let rest = &raw[SPACE_URI_PREFIX.len()..];
        let Some(s1) = rest.iter().position(|&c| c == b'/') else {
            return false;
        };
        let after1 = &rest[s1 + 1..];
        let Some(s2) = after1.iter().position(|&c| c == b'/') else {
            return false;
        };
        let skey = &after1[s2 + 1..];
        // Did, Nsid, and RecordKey all reject '#', '?', and '/'.
        Did::check_bytes(&rest[..s1])
            && Nsid::check_bytes(&after1[..s2]).is_some()
            && RecordKey::check_bytes(skey)
    }

    /// Validate a space reference without allocating.
    #[inline]
    pub(crate) fn validate(raw: &str) -> Result<(), SyntaxError> {
        if Self::check_bytes(raw.as_bytes()) {
            return Ok(());
        }
        Err(Self::validate_slow(raw))
    }

    #[cold]
    #[inline(never)]
    fn validate_slow(raw: &str) -> SyntaxError {
        let err = |msg: &str| SyntaxError::InvalidSpaceRef(format!("{raw:?}: {msg}"));

        if raw.is_empty() {
            return err("empty");
        }
        if raw.len() > MAX_AT_URI_LEN {
            return err("too long");
        }
        let Some(rest) = raw.strip_prefix(SPACE_URI_PREFIX) else {
            return err("must start with \"at:space/\"");
        };
        if rest.contains('#') {
            return err("fragments are not allowed in space ref");
        }
        if rest.contains('?') {
            return err("query strings are not allowed in space ref");
        }
        if rest.ends_with('/') {
            return err("trailing slash is not allowed");
        }

        let mut parts = rest.split('/');
        let (Some(space_did), Some(space_type), Some(skey), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return err(
                "must have exactly 3 segments after \"at:space/\" (spaceDid/spaceType/skey)",
            );
        };

        if let Err(e) = Did::validate(space_did) {
            return err(&format!("invalid spaceDid: {e}"));
        }
        if let Err(e) = Nsid::validate(space_type) {
            return err(&format!("invalid spaceType: {e}"));
        }
        if let Err(e) = RecordKey::validate(skey) {
            return err(&format!("invalid skey: {e}"));
        }
        err("invalid space ref")
    }

    /// Returns the inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the space authority DID segment.
    pub fn space_did(&self) -> &str {
        let rest = &self.0[SPACE_URI_PREFIX.len()..];
        match rest.find('/') {
            Some(i) => &rest[..i],
            None => rest,
        }
    }

    /// Returns the space type NSID segment.
    pub fn space_type(&self) -> &str {
        let rest = &self.0[SPACE_URI_PREFIX.len()..];
        let Some(first) = rest.find('/') else {
            return "";
        };
        let after_did = &rest[first + 1..];
        match after_did.find('/') {
            Some(i) => &after_did[..i],
            None => after_did,
        }
    }

    /// Returns the space key (record key) segment.
    pub fn space_key(&self) -> &str {
        let rest = &self.0[SPACE_URI_PREFIX.len()..];
        match rest.rfind('/') {
            Some(i) => &rest[i + 1..],
            None => "",
        }
    }

    /// Return a normalized copy with the `spaceType` NSID authority lowercased
    /// (preserving the name segment's case and the `"at:space/"` prefix).
    pub fn normalize(&self) -> Self {
        let space_did = self.space_did();
        let space_type = self.space_type();
        let skey = self.space_key();
        let normalized_type = Nsid::try_from(space_type);
        let st = match &normalized_type {
            Ok(n) => n.as_str(),
            Err(_) => space_type,
        };
        let mut s = String::with_capacity(self.0.len());
        s.push_str(SPACE_URI_PREFIX);
        s.push_str(space_did);
        s.push('/');
        s.push_str(st);
        s.push('/');
        s.push_str(skey);
        Self(s)
    }

    /// Build a 6-segment space record [`AtUri`] for a record in this space.
    pub fn record_uri(
        &self,
        author: &Did,
        collection: &Nsid,
        rkey: &RecordKey,
    ) -> Result<AtUri, SyntaxError> {
        let len = self.0.len()
            + 1
            + author.as_str().len()
            + 1
            + collection.as_str().len()
            + 1
            + rkey.as_str().len();
        if len > MAX_AT_URI_LEN {
            return Err(SyntaxError::InvalidAtUri(format!(
                "space record URI exceeds maximum length of {MAX_AT_URI_LEN} bytes"
            )));
        }
        let mut s = String::with_capacity(len);
        s.push_str(&self.0);
        s.push('/');
        s.push_str(author.as_str());
        s.push('/');
        s.push_str(collection.as_str());
        s.push('/');
        s.push_str(rkey.as_str());
        Ok(AtUri::from_validated(s))
    }
}

impl From<SpaceRef> for AtUri {
    fn from(sr: SpaceRef) -> Self {
        AtUri::from_validated(sr.0)
    }
}

impl fmt::Display for SpaceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SpaceRef {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for SpaceRef {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for SpaceRef {
    type Error = SyntaxError;

    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        Self::parse(raw)
    }
}

impl FromStr for SpaceRef {
    type Err = SyntaxError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for SpaceRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SpaceRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SpaceRefVisitor;

        impl serde::de::Visitor<'_> for SpaceRefVisitor {
            type Value = SpaceRef;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an AT Protocol space ref")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                SpaceRef::parse(v).map_err(E::custom)
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                SpaceRef::validate(&v).map_err(E::custom)?;
                Ok(SpaceRef(v))
            }
        }

        deserializer.deserialize_str(SpaceRefVisitor)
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

    #[test]
    fn space_ref_parse_and_accessors() {
        let raw = "at:space/did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.space.bookmarks/self";
        let sr = SpaceRef::parse(raw).unwrap();
        assert_eq!(sr.as_str(), raw);
        assert_eq!(sr.space_did(), "did:plc:z72i7hdynmk6r22z27h6tvur");
        assert_eq!(sr.space_type(), "app.bsky.space.bookmarks");
        assert_eq!(sr.space_key(), "self");
        assert_eq!(sr.to_string(), raw);
    }

    #[test]
    fn space_ref_new_and_record_uri() {
        let space_did: Did = "did:plc:asdf123".parse().unwrap();
        let space_type: Nsid = "com.example.group".parse().unwrap();
        let skey: RecordKey = "default".parse().unwrap();
        let sr = SpaceRef::new(&space_did, &space_type, &skey).unwrap();
        assert_eq!(
            sr.as_str(),
            "at:space/did:plc:asdf123/com.example.group/default"
        );

        let author: Did = "did:plc:user1".parse().unwrap();
        let collection: Nsid = "com.atproto.feed.post".parse().unwrap();
        let rkey: RecordKey = "abc123".parse().unwrap();
        let uri = sr.record_uri(&author, &collection, &rkey).unwrap();
        assert_eq!(
            uri.as_str(),
            "at:space/did:plc:asdf123/com.example.group/default/did:plc:user1/com.atproto.feed.post/abc123"
        );
    }

    #[test]
    fn space_ref_normalize() {
        let sr = SpaceRef::parse("at:space/did:plc:asdf123/COM.Example.myGroup/default").unwrap();
        let norm = sr.normalize();
        assert_eq!(
            norm.as_str(),
            "at:space/did:plc:asdf123/com.example.myGroup/default"
        );
    }

    #[test]
    fn space_ref_rejects_invalid() {
        for bad in [
            "",
            "at:space",
            "at:space/",
            "at:space/did:plc:asdf123",
            "at:space/did:plc:asdf123/com.example.group",
            "at:space/did:plc:asdf123/com.example.group/default/",
            "at:space/did:plc:asdf123/com.example.group/default#/frag",
            "at:space/did:plc:asdf123/com.example.group/default?foo=bar",
            "at:space/did:plc:asdf123/com.example.group/default/did:plc:user1/com.atproto.feed.post/abc123",
            "at:space/user.bsky.social/com.example.group/default",
            "at:space/did:plc:asdf123/short/default",
            "at:space/did:plc:asdf123/com.example.group/..",
            "at:space/did:plc:asdf123/com.example.group/.",
            "ats://did:plc:asdf123/com.example.group/default",
            "at://did:plc:asdf123/com.example.group/default",
            " at:space/did:plc:asdf123/com.example.group/default",
            "at:space/did:plc:asdf123/com.example.group/default ",
        ] {
            assert!(SpaceRef::parse(bad).is_err(), "should be invalid: {bad:?}");
        }
    }

    #[test]
    fn space_ref_serde_roundtrip() {
        let sr = SpaceRef::parse("at:space/did:plc:asdf123/com.example.group/default").unwrap();
        let json = serde_json::to_string(&sr).unwrap();
        let parsed: SpaceRef = serde_json::from_str(&json).unwrap();
        assert_eq!(sr, parsed);
    }
}
