use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use serde::{Serialize, Serializer};

use super::small_string::SmallString;
use crate::syntax::{CC_ALNUM, CC_ALPHA, CC_DOMAIN_INNER, CHAR_LUT, SyntaxError};

/// A validated AT Protocol NSID (Namespaced Identifier, e.g. `"app.bsky.feed.post"`).
///
/// Guaranteed to be valid on construction. Authority segments are lowercased;
/// the name segment (last component) preserves its original case.
/// Use `TryFrom<&str>` or `.parse()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Nsid(SmallString);

impl Nsid {
    /// Returns the authority in normal DNS order (reversed domain portion), lowercased.
    ///
    /// For `"app.bsky.feed.post"` returns `"feed.bsky.app"`.
    pub fn authority(&self) -> String {
        let s = &self.0;
        // Validated on construction — always has at least 3 dot-separated segments.
        let last_dot = s.rfind('.').unwrap_or(0);
        // Domain portion is everything before the last dot.
        let domain = &s[..last_dot];
        // Reverse the dot-separated segments.
        let segments: Vec<&str> = domain.split('.').collect();
        segments.into_iter().rev().collect::<Vec<_>>().join(".")
    }

    /// Returns the name segment (the final dot-separated component).
    ///
    /// For `"app.bsky.feed.post"` returns `"post"`.
    pub fn name(&self) -> &str {
        let s = &self.0;
        // Validated on construction — always has at least 3 dot-separated segments.
        let last_dot = s.rfind('.').unwrap_or(0);
        &s[last_dot + 1..]
    }

    /// Returns the inner string slice (authority lowercased, name case-preserved).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Nsid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Nsid {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for Nsid {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl Nsid {
    /// Single-pass byte validation returning `Some(last_dot)` on valid NSID.
    #[inline]
    pub(crate) fn check_bytes(b: &[u8]) -> Option<usize> {
        if b.is_empty() || b.len() > 317 || (CHAR_LUT[b[0] as usize] & CC_ALPHA) == 0 {
            return None;
        }
        let mut dot_count = 0usize;
        let mut start = 0usize;
        let mut last_dot = 0usize;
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
                    return None;
                }
                dot_count += 1;
                last_dot = i;
                start = i + 1;
            } else if (CHAR_LUT[c as usize] & CC_DOMAIN_INNER) == 0 {
                return None;
            }
            i += 1;
        }
        if dot_count < 2 {
            return None;
        }
        let name = &b[start..];
        if name.is_empty()
            || name.len() > 63
            || (CHAR_LUT[name[0] as usize] & CC_ALPHA) == 0
            || !name[1..]
                .iter()
                .all(|&c| (CHAR_LUT[c as usize] & CC_ALNUM) != 0)
        {
            return None;
        }
        Some(last_dot)
    }

    /// Validate without allocating, returning the authority/name separator.
    #[inline]
    pub(crate) fn validate(raw: &str) -> Result<usize, SyntaxError> {
        if let Some(last_dot) = Self::check_bytes(raw.as_bytes()) {
            return Ok(last_dot);
        }
        Err(Self::validate_slow(raw))
    }

    #[cold]
    #[inline(never)]
    fn validate_slow(raw: &str) -> SyntaxError {
        let err = |msg: &str| SyntaxError::InvalidNsid(format!("{raw:?}: {msg}"));

        if raw.is_empty() {
            return err("empty");
        }
        if raw.len() > 317 {
            return err("too long");
        }

        let bytes = raw.as_bytes();
        let mut seg_count = 0usize;
        let mut start = 0usize;
        let mut last_dot: Option<usize> = None;

        let mut i = 0usize;
        loop {
            let at_end = i == bytes.len();
            if at_end || bytes[i] == b'.' {
                let seg = &bytes[start..i];
                seg_count += 1;

                if !at_end {
                    if let Err(e) = validate_domain_label_bytes(seg, raw) {
                        return e;
                    }
                    if seg_count == 1 && (seg.is_empty() || !seg[0].is_ascii_alphabetic()) {
                        return err("first segment must start with a letter");
                    }
                    last_dot = Some(i);
                }

                start = i + 1;
            }

            if at_end {
                break;
            }
            i += 1;
        }

        if seg_count < 3 {
            return err("must have at least 3 segments");
        }

        let name_start = last_dot.map(|d| d + 1).unwrap_or(0);
        let name = &bytes[name_start..];
        if name.is_empty() || name.len() > 63 {
            return err("name segment must be 1-63 characters");
        }
        if !name[0].is_ascii_alphabetic() {
            return err("name segment must start with a letter");
        }
        err("name segment must be alphanumeric only")
    }
}

impl TryFrom<&str> for Nsid {
    type Error = SyntaxError;

    #[inline]
    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        let last_dot = Self::validate(raw)?;
        // Normalize only the authority, preserving the name's original case.
        Ok(Nsid(SmallString::from_prefix_lowercased(raw, last_dot)))
    }
}

impl FromStr for Nsid {
    type Err = SyntaxError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Nsid::try_from(s)
    }
}

impl Serialize for Nsid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

super::impl_str_deserialize!(Nsid, "an AT Protocol NSID");

/// Validates a single domain label on the cold error path.
fn validate_domain_label_bytes(lb: &[u8], raw: &str) -> Result<(), SyntaxError> {
    let err = |msg: &str| SyntaxError::InvalidNsid(format!("{raw:?}: {msg}"));

    if lb.is_empty() {
        return Err(err("empty label"));
    }
    if lb.len() > 63 {
        return Err(err("label too long"));
    }
    if !lb[0].is_ascii_alphanumeric() {
        return Err(err("label must start with alphanumeric"));
    }
    if !lb[lb.len() - 1].is_ascii_alphanumeric() {
        return Err(err("label must end with alphanumeric"));
    }
    if lb.len() >= 3 {
        for &b in &lb[1..lb.len() - 1] {
            if !b.is_ascii_alphanumeric() && b != b'-' {
                return Err(err("invalid character in label"));
            }
        }
    }

    Ok(())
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
    fn parse_valid_nsids() {
        let vectors = load_vectors("testdata/nsid_syntax_valid.txt");
        assert!(!vectors.is_empty(), "no test vectors loaded");
        for v in &vectors {
            Nsid::try_from(v.as_str())
                .unwrap_or_else(|e| panic!("should be valid NSID: {v:?}, got error: {e}"));
        }
    }

    #[test]
    fn parse_invalid_nsids() {
        let vectors = load_vectors("testdata/nsid_syntax_invalid.txt");
        assert!(!vectors.is_empty(), "no test vectors loaded");
        for v in &vectors {
            assert!(
                Nsid::try_from(v.as_str()).is_err(),
                "should be invalid NSID: {v:?}"
            );
        }
    }

    #[test]
    fn nsid_authority() {
        // "app.bsky.feed.post": domain = "app.bsky.feed", reversed = "feed.bsky.app"
        let nsid = Nsid::try_from("app.bsky.feed.post").unwrap();
        assert_eq!(nsid.authority(), "feed.bsky.app");
        assert_eq!(nsid.name(), "post");

        // "com.example.fooBar": domain = "com.example", reversed = "example.com"
        let nsid2 = Nsid::try_from("com.example.fooBar").unwrap();
        assert_eq!(nsid2.authority(), "example.com");
        assert_eq!(nsid2.name(), "fooBar"); // name segment preserves case
    }

    #[test]
    fn nsid_serde_roundtrip() {
        let nsid = Nsid::try_from("app.bsky.feed.post").unwrap();
        let json = serde_json::to_string(&nsid).unwrap();
        let parsed: Nsid = serde_json::from_str(&json).unwrap();
        assert_eq!(nsid, parsed);
    }

    #[test]
    fn nsid_reject_two_segments() {
        assert!(Nsid::try_from("example.com").is_err());
    }

    #[test]
    fn nsid_normalize_lowercase() {
        // Authority segments are lowercased, but the name segment preserves case.
        let nsid = Nsid::try_from("COM.Example.fooBar").unwrap();
        assert_eq!(nsid.as_str(), "com.example.fooBar");
    }

    #[test]
    fn nsid_display_roundtrip() {
        let input = "app.bsky.feed.post";
        let nsid = Nsid::try_from(input).unwrap();
        assert_eq!(nsid.to_string(), input);
    }
}
