use std::borrow::Borrow;
use std::fmt;
use std::str::FromStr;

use serde::{Serialize, Serializer};

use super::small_string::SmallString;
use crate::syntax::SyntaxError;

/// A validated AT Protocol datetime (RFC 3339 subset).
///
/// Rules:
/// - Date separator must be `T` (not space)
/// - Timezone required: `Z` (uppercase only) or `+HH:MM` / `-HH:MM`
/// - `-00:00` is rejected; use `+00:00` or `Z` instead
/// - Fractional seconds are optional
///
/// Use `TryFrom<&str>` / `.parse()` for strict parsing, or
/// [`Datetime::parse_lenient`] for compatibility with non-conforming inputs.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Datetime(SmallString<30>);

impl Datetime {
    /// Strict parse: validates the full AT Protocol datetime rules.
    pub fn parse(raw: &str) -> Result<Self, SyntaxError> {
        Datetime::try_from(raw)
    }

    /// Lenient parse: tries strict parsing first, then applies common fixes.
    ///
    /// Fixes applied (in order):
    /// 1. `-00:00` → `+00:00`
    /// 2. `-0000` / `+0000` → `+00:00`
    /// 3. Missing timezone → append `Z`
    pub fn parse_lenient(raw: &str) -> Result<Self, SyntaxError> {
        if let Ok(dt) = Datetime::try_from(raw) {
            return Ok(dt);
        }

        let mut fixed = raw.to_owned();

        // Convert -00:00 to +00:00.
        if fixed.ends_with("-00:00") {
            let end = fixed.len() - 6;
            fixed.truncate(end);
            fixed.push_str("+00:00");
        }

        // Convert -0000 or +0000 to +00:00.
        if fixed.ends_with("-0000") || fixed.ends_with("+0000") {
            let end = fixed.len() - 5;
            fixed.truncate(end);
            fixed.push_str("+00:00");
        }

        // Append Z if no timezone detected.
        if !has_timezone(&fixed) {
            fixed.push('Z');
        }

        Datetime::try_from(fixed.as_str())
    }

    /// Returns the inner string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Datetime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for Datetime {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for Datetime {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl Datetime {
    #[inline]
    pub(crate) fn check_bytes(b: &[u8]) -> bool {
        !b.is_empty() && b.len() <= 64 && validate_datetime_bytes(b)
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
        let err = |msg: &str| SyntaxError::InvalidDatetime(format!("{raw:?}: {msg}"));
        if raw.is_empty() {
            return err("empty");
        }
        if raw.len() > 64 {
            return err("too long");
        }
        err("invalid datetime syntax")
    }
}

impl TryFrom<&str> for Datetime {
    type Error = SyntaxError;
    #[inline]
    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        Self::validate(raw)?;
        Ok(Self(SmallString::from(raw)))
    }
}

/// A validated Datetime borrowing its original text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatetimeRef<'a>(&'a str);

impl<'a> DatetimeRef<'a> {
    pub fn as_str(&self) -> &'a str {
        self.0
    }
    pub fn to_owned(self) -> Datetime {
        Datetime(SmallString::from(self.0))
    }
}

impl<'a> TryFrom<&'a str> for DatetimeRef<'a> {
    type Error = SyntaxError;
    #[inline]
    fn try_from(raw: &'a str) -> Result<Self, Self::Error> {
        Datetime::validate(raw)?;
        Ok(Self(raw))
    }
}

impl FromStr for Datetime {
    type Err = SyntaxError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Datetime::try_from(s)
    }
}

impl Serialize for Datetime {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

super::impl_str_deserialize!(Datetime, "an RFC 3339 AT Protocol datetime");

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

/// Validate the structural format: YYYY-MM-DDThh:mm:ss[.frac](Z|[+-]hh:mm)
#[inline]
fn validate_datetime_bytes(b: &[u8]) -> bool {
    let n = b.len();
    if n < 20 {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let y0 = b[0].wrapping_sub(b'0');
    let y1 = b[1].wrapping_sub(b'0');
    let y2 = b[2].wrapping_sub(b'0');
    let y3 = b[3].wrapping_sub(b'0');
    let m0 = b[5].wrapping_sub(b'0');
    let m1 = b[6].wrapping_sub(b'0');
    let d0 = b[8].wrapping_sub(b'0');
    let d1 = b[9].wrapping_sub(b'0');
    let h0 = b[11].wrapping_sub(b'0');
    let h1 = b[12].wrapping_sub(b'0');
    let min0 = b[14].wrapping_sub(b'0');
    let min1 = b[15].wrapping_sub(b'0');
    let s0 = b[17].wrapping_sub(b'0');
    let s1 = b[18].wrapping_sub(b'0');
    if y0 > 9
        || y1 > 9
        || y2 > 9
        || y3 > 9
        || m0 > 9
        || m1 > 9
        || d0 > 9
        || d1 > 9
        || h0 > 9
        || h1 > 9
        || min0 > 9
        || min1 > 9
        || s0 > 9
        || s1 > 9
    {
        return false;
    }

    let month = m0 * 10 + m1;
    let day = d0 * 10 + d1;
    let hour = h0 * 10 + h1;
    let minute = min0 * 10 + min1;
    let second = s0 * 10 + s1;
    if month == 0 || month > 12 || day == 0 || day > 31 || hour > 23 || minute > 59 || second > 60 {
        return false;
    }

    let mut i = 19usize;
    if i < n && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < n && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }

    if i >= n {
        return false;
    }
    match b[i] {
        b'Z' => i + 1 == n,
        b'+' | b'-' => {
            if i + 6 != n || &b[i..] == b"-00:00" {
                return false;
            }
            let tz = &b[i + 1..];
            if tz[2] != b':'
                || !tz[0].is_ascii_digit()
                || !tz[1].is_ascii_digit()
                || !tz[3].is_ascii_digit()
                || !tz[4].is_ascii_digit()
            {
                return false;
            }
            let off_hour = (tz[0] - b'0') * 10 + (tz[1] - b'0');
            let off_min = (tz[3] - b'0') * 10 + (tz[4] - b'0');
            off_hour <= 23 && off_min <= 59
        }
        _ => false,
    }
}

fn has_timezone(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let b = s.as_bytes();
    if b.last().copied() == Some(b'Z') {
        return true;
    }
    if s.len() >= 6 {
        let c = b[s.len() - 6];
        if c == b'+' || c == b'-' {
            return true;
        }
    }
    false
}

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
    fn datetime_interop_valid() {
        let vectors = load_vectors("testdata/datetime_syntax_valid.txt");
        assert!(!vectors.is_empty(), "no vectors loaded");
        for v in &vectors {
            Datetime::try_from(v.as_str())
                .unwrap_or_else(|e| panic!("should be valid datetime: {v:?}, got error: {e}"));
        }
    }

    #[test]
    fn datetime_interop_invalid() {
        let vectors = load_vectors("testdata/datetime_syntax_invalid.txt");
        assert!(!vectors.is_empty(), "no vectors loaded");
        for v in &vectors {
            assert!(
                Datetime::try_from(v.as_str()).is_err(),
                "should be invalid datetime: {v:?}"
            );
        }
    }

    #[test]
    fn datetime_rejects_out_of_range_offset() {
        // M11: offset hour 00-23, minute 00-59.
        assert!(Datetime::try_from("2024-01-01T00:00:00+24:00").is_err());
        assert!(Datetime::try_from("2024-01-01T00:00:00+99:00").is_err());
        assert!(Datetime::try_from("2024-01-01T00:00:00+00:60").is_err());
        assert!(Datetime::try_from("2024-01-01T00:00:00+00:99").is_err());
        // Valid boundary offsets still accepted.
        Datetime::try_from("2024-01-01T00:00:00+23:59").unwrap();
        Datetime::try_from("2024-01-01T00:00:00-12:00").unwrap();
        Datetime::try_from("2024-01-01T00:00:00+05:30").unwrap();
    }

    #[test]
    fn datetime_accepts_long_fractional_seconds() {
        // L9: no separate fractional-digit cap (only the 64-char total bound).
        Datetime::try_from("1985-04-12T23:20:50.1235678912345Z").unwrap();
    }

    #[test]
    fn datetime_valid_z() {
        Datetime::try_from("2024-01-01T00:00:00Z").unwrap();
    }

    #[test]
    fn datetime_valid_offset() {
        Datetime::try_from("2024-01-01T00:00:00+00:00").unwrap();
    }

    #[test]
    fn datetime_reject_negative_zero() {
        assert!(Datetime::try_from("2024-01-01T00:00:00-00:00").is_err());
    }

    #[test]
    fn datetime_reject_lowercase_z() {
        assert!(Datetime::try_from("2024-01-01T00:00:00z").is_err());
    }

    #[test]
    fn datetime_reject_no_timezone() {
        assert!(Datetime::try_from("2024-01-01T00:00:00").is_err());
    }

    #[test]
    fn datetime_with_fractional() {
        Datetime::try_from("2024-01-01T00:00:00.123Z").unwrap();
    }

    #[test]
    fn datetime_serde_roundtrip() {
        let dt = Datetime::try_from("2024-01-01T12:30:00Z").unwrap();
        let json = serde_json::to_string(&dt).unwrap();
        let parsed: Datetime = serde_json::from_str(&json).unwrap();
        assert_eq!(dt, parsed);
    }

    #[test]
    fn datetime_lenient_negative_zero() {
        // -00:00 is invalid in strict mode but lenient converts it to +00:00
        assert!(Datetime::try_from("2024-01-01T00:00:00-00:00").is_err());
        Datetime::parse_lenient("2024-01-01T00:00:00-00:00").unwrap();
    }

    #[test]
    fn datetime_lenient_no_timezone() {
        // No timezone: lenient appends Z
        assert!(Datetime::try_from("2024-01-01T00:00:00").is_err());
        Datetime::parse_lenient("2024-01-01T00:00:00").unwrap();
    }

    #[test]
    fn datetime_reject_space_separator() {
        assert!(Datetime::try_from("2024-01-01 00:00:00Z").is_err());
    }

    #[test]
    fn datetime_reject_empty() {
        assert!(Datetime::try_from("").is_err());
    }
}
