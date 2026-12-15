use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use serde::{Serialize, Serializer};

use super::small_string::SmallString;
use crate::syntax::{CC_RECORD_KEY, CHAR_LUT, SyntaxError};

/// A validated AT Protocol record key.
///
/// Rules:
/// - 1–512 characters
/// - Allowed characters: alphanumeric, `.`, `-`, `_`, `~`, `:`
/// - `"."` and `".."` are rejected (reserved path components)
/// - No `/` or whitespace
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RecordKey(SmallString);

impl RecordKey {
    /// Returns the inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RecordKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for RecordKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for RecordKey {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl RecordKey {
    #[inline]
    pub(crate) fn check_bytes(b: &[u8]) -> bool {
        if b.is_empty() || b.len() > 512 || b == b"." || b == b".." {
            return false;
        }
        b.iter().fold(true, |valid, &c| {
            valid & ((CHAR_LUT[c as usize] & CC_RECORD_KEY) != 0)
        })
    }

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
        let err = |msg: &str| SyntaxError::InvalidRecordKey(format!("{raw:?}: {msg}"));
        if raw.is_empty() {
            return err("empty");
        }
        if raw.len() > 512 {
            return err("too long");
        }
        if raw == "." || raw == ".." {
            return err("disallowed value");
        }
        err("invalid character")
    }
}

impl TryFrom<&str> for RecordKey {
    type Error = SyntaxError;

    #[inline]
    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        Self::validate(raw)?;
        Ok(RecordKey(SmallString::from(raw)))
    }
}

impl FromStr for RecordKey {
    type Err = SyntaxError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        RecordKey::try_from(s)
    }
}

impl Serialize for RecordKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

super::impl_str_deserialize!(RecordKey, "an AT Protocol record key");

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use super::*;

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
    fn recordkey_interop_valid() {
        let vectors = load_vectors("testdata/recordkey_syntax_valid.txt");
        assert!(!vectors.is_empty(), "no vectors loaded");
        for v in &vectors {
            RecordKey::try_from(v.as_str())
                .unwrap_or_else(|e| panic!("should be valid record key: {v:?}, got error: {e}"));
        }
    }

    #[test]
    fn recordkey_interop_invalid() {
        let vectors = load_vectors("testdata/recordkey_syntax_invalid.txt");
        assert!(!vectors.is_empty(), "no vectors loaded");
        for v in &vectors {
            assert!(
                RecordKey::try_from(v.as_str()).is_err(),
                "should be invalid record key: {v:?}"
            );
        }
    }

    #[test]
    fn recordkey_valid_tid() {
        RecordKey::try_from("3jui7kd2z3b2a").unwrap();
    }

    #[test]
    fn recordkey_valid_self() {
        RecordKey::try_from("self").unwrap();
    }

    #[test]
    fn recordkey_reject_dot() {
        assert!(RecordKey::try_from(".").is_err());
    }

    #[test]
    fn recordkey_reject_dotdot() {
        assert!(RecordKey::try_from("..").is_err());
    }

    #[test]
    fn recordkey_reject_slash() {
        assert!(RecordKey::try_from("a/b").is_err());
    }

    #[test]
    fn recordkey_reject_empty() {
        assert!(RecordKey::try_from("").is_err());
    }

    #[test]
    fn recordkey_serde_roundtrip() {
        let rk = RecordKey::try_from("abc123").unwrap();
        let json = serde_json::to_string(&rk).unwrap();
        let parsed: RecordKey = serde_json::from_str(&json).unwrap();
        assert_eq!(rk, parsed);
    }

    #[test]
    fn recordkey_valid_colon() {
        RecordKey::try_from("a:b").unwrap();
    }

    #[test]
    fn recordkey_valid_tilde() {
        RecordKey::try_from("a~b").unwrap();
    }

    #[test]
    fn recordkey_reject_too_long() {
        let s = "a".repeat(513);
        assert!(RecordKey::try_from(s.as_str()).is_err());
    }
}
