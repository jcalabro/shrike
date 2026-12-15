use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use serde::{Serialize, Serializer};

use super::small_string::SmallString;
use crate::syntax::{CC_ALNUM, CC_ALPHA, CC_DOMAIN_INNER, CHAR_LUT, SyntaxError};

/// A validated AT Protocol Handle (domain-name-based user identifier).
///
/// Guaranteed to be valid on construction and stored in normalized (lowercase) form.
/// Use `TryFrom<&str>` or `.parse()`.
///
/// The sentinel value `"handle.invalid"` is accepted as a valid handle.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Handle(SmallString);

impl Handle {
    /// Returns the inner string slice (normalized to lowercase).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Handle {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for Handle {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl Handle {
    #[inline]
    pub(crate) fn check_bytes(b: &[u8]) -> bool {
        if b.is_empty() || b.len() > 253 {
            return false;
        }
        let mut dot_count = 0usize;
        let mut start = 0usize;
        let mut i = 0usize;
        while i < b.len() {
            let c = b[i];
            if c == b'.' {
                let seg_len = i - start;
                if seg_len == 0
                    || seg_len > 63
                    || (CHAR_LUT[b[start] as usize] & CC_ALNUM) == 0
                    || (CHAR_LUT[b[i - 1] as usize] & CC_ALNUM) == 0
                {
                    return false;
                }
                dot_count += 1;
                start = i + 1;
            } else if (CHAR_LUT[c as usize] & CC_DOMAIN_INNER) == 0 {
                return false;
            }
            i += 1;
        }
        let tld_len = b.len() - start;
        dot_count >= 1
            && (1..=63).contains(&tld_len)
            && (CHAR_LUT[b[start] as usize] & CC_ALPHA) != 0
            && (CHAR_LUT[b[b.len() - 1] as usize] & CC_ALNUM) != 0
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
        let err = |msg: &str| SyntaxError::InvalidHandle(format!("{raw:?}: {msg}"));

        if raw.is_empty() {
            return err("empty");
        }
        if raw.len() > 253 {
            return err("too long");
        }
        let mut label_count = 0usize;
        let bytes = raw.as_bytes();
        let mut start = 0usize;
        let mut i = 0usize;
        loop {
            let at_end = i == bytes.len();
            if at_end || bytes[i] == b'.' {
                let lb = &bytes[start..i];
                if lb.is_empty() {
                    return err("empty label");
                }
                if lb.len() > 63 {
                    return err("label too long");
                }
                if !lb[0].is_ascii_alphanumeric() {
                    return err("label must start with alphanumeric");
                }
                if !lb[lb.len() - 1].is_ascii_alphanumeric() {
                    return err("label must end with alphanumeric");
                }
                if lb.len() >= 3 {
                    for &b in &lb[1..lb.len() - 1] {
                        if !b.is_ascii_alphanumeric() && b != b'-' {
                            return err("invalid character in label");
                        }
                    }
                }
                label_count += 1;
                start = i + 1;
            } else if !bytes[i].is_ascii() {
                return err("non-ASCII character");
            }
            if at_end {
                break;
            }
            i += 1;
        }
        if label_count < 2 {
            return err("must have at least two labels");
        }
        err("TLD must start with a letter")
    }
}

impl TryFrom<&str> for Handle {
    type Error = SyntaxError;

    #[inline]
    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        Self::validate(raw)?;
        Ok(Handle(SmallString::from_ascii_lowercase(raw)))
    }
}

impl FromStr for Handle {
    type Err = SyntaxError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Handle::try_from(s)
    }
}

impl Serialize for Handle {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

super::impl_str_deserialize!(Handle, "an AT Protocol handle");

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
    fn parse_valid_handles() {
        let vectors = load_vectors("testdata/handle_syntax_valid.txt");
        assert!(!vectors.is_empty(), "no test vectors loaded");
        for v in &vectors {
            Handle::try_from(v.as_str())
                .unwrap_or_else(|e| panic!("should be valid handle: {v:?}, got error: {e}"));
        }
    }

    #[test]
    fn parse_invalid_handles() {
        let vectors = load_vectors("testdata/handle_syntax_invalid.txt");
        assert!(!vectors.is_empty(), "no test vectors loaded");
        for v in &vectors {
            assert!(
                Handle::try_from(v.as_str()).is_err(),
                "should be invalid handle: {v:?}"
            );
        }
    }

    #[test]
    fn handle_normalize_lowercase() {
        let h = Handle::try_from("Alice.Bsky.Social").unwrap();
        assert_eq!(h.as_str(), "alice.bsky.social");
        assert_eq!(h.to_string(), "alice.bsky.social");
    }

    #[test]
    fn handle_serde_roundtrip() {
        let h = Handle::try_from("alice.bsky.social").unwrap();
        let json = serde_json::to_string(&h).unwrap();
        let parsed: Handle = serde_json::from_str(&json).unwrap();
        assert_eq!(h, parsed);
    }

    #[test]
    fn handle_reject_single_label() {
        assert!(Handle::try_from("localhost").is_err());
    }

    #[test]
    fn handle_reject_hyphen_boundaries() {
        assert!(Handle::try_from("-alice.example.com").is_err());
        assert!(Handle::try_from("alice-.example.com").is_err());
    }
}
