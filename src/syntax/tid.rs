use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Serialize, Serializer};

use crate::syntax::SyntaxError;

/// Base32-sort alphabet used for TID encoding.
const ALPHABET: &[u8; 32] = b"234567abcdefghijklmnopqrstuvwxyz";

/// A Timestamp Identifier (TID) — a 64-bit value encoded as 13 base32-sort characters.
///
/// Layout (big-endian u64, top bit always 0):
/// - Bit 63:     always 0 (reserved; keeps TIDs sortable as unsigned)
/// - Bits 62–10: microsecond timestamp (53 bits)
/// - Bits 9–0:   clock ID (10 bits)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tid(u64);

/// Largest timestamp (microseconds since the Unix epoch) representable in a TID.
/// A TID stores the timestamp in 53 bits — the high bit of the 64-bit value is
/// always clear and the low 10 bits hold the clock ID.
const MAX_TID_MICROS: u64 = (1u64 << 53) - 1;

/// Largest representable clock ID (10 bits).
const MAX_TID_CLOCK_ID: u16 = (1u16 << 10) - 1;

impl Tid {
    /// Construct a TID from a microsecond timestamp and a 10-bit clock ID.
    ///
    /// Returns [`SyntaxError::InvalidTid`] if `timestamp_micros` exceeds the
    /// 53-bit range `[0, 2^53)` or `clock_id` exceeds the 10-bit range
    /// `[0, 2^10)`. Silently masking out-of-range inputs (the previous
    /// behavior) would produce a syntactically valid but semantically corrupt
    /// TID — e.g. `(1 << 53, 0)` wrapping to timestamp 0 — which is worse than
    /// a loud failure. Untrusted input arrives as strings via [`Tid::try_from`],
    /// which validates independently.
    pub fn new(timestamp_micros: u64, clock_id: u16) -> Result<Self, SyntaxError> {
        if timestamp_micros > MAX_TID_MICROS {
            return Err(SyntaxError::InvalidTid(format!(
                "timestamp_micros {timestamp_micros} out of range [0, 2^53)"
            )));
        }
        if clock_id > MAX_TID_CLOCK_ID {
            return Err(SyntaxError::InvalidTid(format!(
                "clock_id {clock_id} out of range [0, 2^10)"
            )));
        }
        // With both fields in range the high bit is necessarily clear:
        // (2^53 - 1) << 10 occupies bits 10..=62.
        Ok(Tid((timestamp_micros << 10) | u64::from(clock_id)))
    }

    /// Construct a TID from a raw 64-bit value, clearing the reserved high bit.
    ///
    /// Infallible by construction: any `u64` maps to a valid 13-character TID
    /// once bit 63 is cleared. Used by [`TidClock`], which has already bounded
    /// its inputs.
    fn from_integer(v: u64) -> Self {
        Tid(v & !(1u64 << 63))
    }

    /// Extract the microsecond timestamp component.
    pub fn timestamp_micros(self) -> u64 {
        self.0 >> 10
    }

    /// Extract the 10-bit clock ID component.
    pub fn clock_id(self) -> u16 {
        (self.0 & 0x3FF) as u16
    }

    /// Return the raw 64-bit representation.
    #[inline]
    pub fn as_u64(self) -> u64 {
        self.0
    }

    /// Encode this TID as 13 base32-sort ASCII bytes on the stack.
    #[inline]
    pub(crate) fn to_ascii(self) -> [u8; 13] {
        let v = self.0;
        [
            ALPHABET[((v >> 60) & 0x1F) as usize],
            ALPHABET[((v >> 55) & 0x1F) as usize],
            ALPHABET[((v >> 50) & 0x1F) as usize],
            ALPHABET[((v >> 45) & 0x1F) as usize],
            ALPHABET[((v >> 40) & 0x1F) as usize],
            ALPHABET[((v >> 35) & 0x1F) as usize],
            ALPHABET[((v >> 30) & 0x1F) as usize],
            ALPHABET[((v >> 25) & 0x1F) as usize],
            ALPHABET[((v >> 20) & 0x1F) as usize],
            ALPHABET[((v >> 15) & 0x1F) as usize],
            ALPHABET[((v >> 10) & 0x1F) as usize],
            ALPHABET[((v >> 5) & 0x1F) as usize],
            ALPHABET[(v & 0x1F) as usize],
        ]
    }
}

/// Base32-sort decode LUT: maps ASCII byte -> 0..=31, or 0xFF if invalid.
const TID_DEC: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 32 {
        t[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    t
};

impl fmt::Display for Tid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let buf = self.to_ascii();
        // ALPHABET contains only ASCII bytes [2-7a-z], so buf is always valid UTF-8.
        let s = std::str::from_utf8(&buf).map_err(|_| fmt::Error)?;
        f.write_str(s)
    }
}

impl TryFrom<&str> for Tid {
    type Error = SyntaxError;

    #[inline]
    fn try_from(raw: &str) -> Result<Self, Self::Error> {
        if let Ok(arr) = <&[u8; 13]>::try_from(raw.as_bytes()) {
            let d0 = TID_DEC[arr[0] as usize];
            let d1 = TID_DEC[arr[1] as usize];
            let d2 = TID_DEC[arr[2] as usize];
            let d3 = TID_DEC[arr[3] as usize];
            let d4 = TID_DEC[arr[4] as usize];
            let d5 = TID_DEC[arr[5] as usize];
            let d6 = TID_DEC[arr[6] as usize];
            let d7 = TID_DEC[arr[7] as usize];
            let d8 = TID_DEC[arr[8] as usize];
            let d9 = TID_DEC[arr[9] as usize];
            let d10 = TID_DEC[arr[10] as usize];
            let d11 = TID_DEC[arr[11] as usize];
            let d12 = TID_DEC[arr[12] as usize];
            // d0 must be < 16 (keeps bit 63 clear); d1..=d12 must be < 32.
            let invalid = (d0 << 1) | d1 | d2 | d3 | d4 | d5 | d6 | d7 | d8 | d9 | d10 | d11 | d12;
            if invalid < 32 {
                let v = (u64::from(d0) << 60)
                    | (u64::from(d1) << 55)
                    | (u64::from(d2) << 50)
                    | (u64::from(d3) << 45)
                    | (u64::from(d4) << 40)
                    | (u64::from(d5) << 35)
                    | (u64::from(d6) << 30)
                    | (u64::from(d7) << 25)
                    | (u64::from(d8) << 20)
                    | (u64::from(d9) << 15)
                    | (u64::from(d10) << 10)
                    | (u64::from(d11) << 5)
                    | u64::from(d12);
                return Ok(Tid(v));
            }
        }
        Err(tid_invalid(raw))
    }
}

#[cold]
#[inline(never)]
fn tid_invalid(raw: &str) -> SyntaxError {
    let err = |msg: &str| SyntaxError::InvalidTid(format!("{raw:?}: {msg}"));
    if raw.len() != 13 {
        return err("must be exactly 13 characters");
    }
    let bytes = raw.as_bytes();
    if TID_DEC[bytes[0] as usize] >= 16 {
        return err("invalid first character (high bit would be set)");
    }
    err("invalid character")
}

impl FromStr for Tid {
    type Err = SyntaxError;

    #[inline]
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Tid::try_from(s)
    }
}

impl Serialize for Tid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let buf = self.to_ascii();
        let s = std::str::from_utf8(&buf).map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(s)
    }
}

super::impl_str_deserialize!(Tid, "a 13-character base32-sort TID");

// ---------------------------------------------------------------------------
// TidClock
// ---------------------------------------------------------------------------

/// Generates monotonically increasing [`Tid`] values.
///
/// Thread-safe: uses an `AtomicU64` for the last-seen timestamp so `next()`
/// can be called from multiple threads without a mutex.
pub struct TidClock {
    last: AtomicU64,
    clock_id: u16,
}

impl TidClock {
    /// Create a new clock with the given 10-bit clock ID.
    ///
    /// Returns an error if `clock_id >= 1024`.
    pub fn new(clock_id: u16) -> Result<Self, SyntaxError> {
        if clock_id >= 1024 {
            return Err(SyntaxError::InvalidTid(
                "clock_id must fit in 10 bits".into(),
            ));
        }
        Ok(TidClock {
            last: AtomicU64::new(0),
            clock_id,
        })
    }

    /// Advance the clock so that every TID it returns from now on sorts after
    /// `tid`.
    pub fn observe(&self, tid: Tid) {
        self.last
            .fetch_max(tid.timestamp_micros(), Ordering::SeqCst);
    }

    /// Return the next TID, guaranteed to be strictly greater than the previous
    /// until the 53-bit timestamp ceiling (around the year 2255) is reached, at
    /// which point it saturates at [`MAX_TID_MICROS`] rather than overflowing.
    ///
    /// Saturation, rather than propagating an error from [`Tid::new`], keeps a
    /// long-running clock from failing on a boundary that real callers will
    /// never hit, while still never producing a corrupt (wrapped) timestamp.
    pub fn next(&self) -> Tid {
        loop {
            let prev = self.last.load(Ordering::SeqCst);
            let now = crate::platform::unix_time_micros();
            let ts = if now > prev { now } else { prev + 1 };
            let ts = ts.min(MAX_TID_MICROS);
            if self
                .last
                .compare_exchange_weak(prev, ts, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                // clock_id is bounded to 10 bits at construction and ts is
                // clamped above, so this construction cannot fail.
                return Tid::from_integer((ts << 10) | u64::from(self.clock_id));
            }
        }
    }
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
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(String::from)
            .collect()
    }

    #[test]
    fn parse_valid_tids() {
        let vectors = load_vectors("testdata/tid_syntax_valid.txt");
        assert!(!vectors.is_empty(), "no test vectors loaded");
        for v in &vectors {
            let tid = Tid::try_from(v.as_str())
                .unwrap_or_else(|e| panic!("should be valid TID: {v:?}, got error: {e}"));
            assert_eq!(tid.to_string(), *v);
        }
    }

    #[test]
    fn parse_invalid_tids() {
        let vectors = load_vectors("testdata/tid_syntax_invalid.txt");
        assert!(!vectors.is_empty(), "no test vectors loaded");
        for v in &vectors {
            assert!(
                Tid::try_from(v.as_str()).is_err(),
                "should be invalid TID: {v:?}"
            );
        }
    }

    #[test]
    fn tid_roundtrip() {
        let tid = Tid::new(1_700_000_000_000_000, 0).unwrap();
        let s = tid.to_string();
        assert_eq!(s.len(), 13);
        let parsed: Tid = s.parse().unwrap();
        assert_eq!(tid, parsed);
    }

    #[test]
    fn tid_timestamp_and_clock_id() {
        let tid = Tid::new(1_700_000_000_000_000, 42).unwrap();
        assert_eq!(tid.timestamp_micros(), 1_700_000_000_000_000);
        assert_eq!(tid.clock_id(), 42);
    }

    #[test]
    fn tid_clock_monotonic() {
        let clock = TidClock::new(0).unwrap();
        let mut prev = clock.next();
        for _ in 0..100 {
            let next = clock.next();
            assert!(next > prev, "TIDs must be monotonically increasing");
            prev = next;
        }
    }

    #[test]
    fn tid_serde_roundtrip() {
        let tid = Tid::new(1_700_000_000_000_000, 0).unwrap();
        let json = serde_json::to_string(&tid).unwrap();
        let parsed: Tid = serde_json::from_str(&json).unwrap();
        assert_eq!(tid, parsed);
    }

    #[test]
    fn tid_display_13_chars() {
        let tid = Tid::new(0, 0).unwrap();
        assert_eq!(tid.to_string().len(), 13);
    }

    #[test]
    fn tid_integer_roundtrip() {
        let tid = Tid::new(0, 0).unwrap();
        // Decode back from the string representation of a raw value.
        let v: u64 = 123_456_789;
        // Construct via raw integer (clear high bit as spec requires).
        let raw = v & !(1u64 << 63);
        // Encode manually.
        let mut buf = [0u8; 13];
        let mut tmp = raw;
        for i in (0..13).rev() {
            buf[i] = ALPHABET[(tmp & 0x1F) as usize];
            tmp >>= 5;
        }
        let s = std::str::from_utf8(&buf).unwrap();
        let parsed: Tid = s.parse().unwrap();
        assert_eq!(parsed.as_u64(), raw);

        // Zero TID encodes to all '2's.
        assert_eq!(tid.to_string(), "2222222222222");
    }

    #[test]
    fn tid_clock_concurrent_monotonic() {
        use std::collections::BTreeSet;
        use std::sync::Arc;

        let clock = Arc::new(TidClock::new(0).unwrap());
        let mut handles = vec![];

        for _ in 0..4 {
            let clock = Arc::clone(&clock);
            handles.push(std::thread::spawn(move || {
                let mut tids = Vec::with_capacity(250);
                for _ in 0..250 {
                    tids.push(clock.next());
                }
                tids
            }));
        }

        let mut all_tids = BTreeSet::new();
        for h in handles {
            for tid in h.join().unwrap() {
                assert!(all_tids.insert(tid), "duplicate TID detected: {tid}");
            }
        }
        assert_eq!(all_tids.len(), 1000);
    }

    #[test]
    fn new_clears_high_bit_at_max_valid_inputs() {
        // The largest in-range inputs must still leave bit 63 clear, because
        // (2^53 - 1) occupies the timestamp field bits 10..=62.
        let tid = Tid::new(MAX_TID_MICROS, MAX_TID_CLOCK_ID).unwrap();
        assert_eq!(tid.as_u64() >> 63, 0, "high bit must stay clear");
        assert_eq!(tid.timestamp_micros(), MAX_TID_MICROS);
        assert_eq!(tid.clock_id(), MAX_TID_CLOCK_ID);
    }

    #[test]
    fn new_rejects_timestamp_above_53_bits() {
        // M10: silently masking would yield a corrupt TID (e.g. timestamp 0).
        // 2^53 is the first out-of-range value.
        let err = Tid::new(1u64 << 53, 0).unwrap_err();
        assert!(
            matches!(err, SyntaxError::InvalidTid(ref m) if m.contains("timestamp_micros")),
            "expected timestamp range error, got {err:?}"
        );
        // And it must not have silently wrapped to a valid TID.
        assert!(Tid::new(u64::MAX, 0).is_err());
    }

    #[test]
    fn new_rejects_clock_id_above_10_bits() {
        // 1024 (2^10) is the first out-of-range clock ID.
        let err = Tid::new(0, 1024).unwrap_err();
        assert!(
            matches!(err, SyntaxError::InvalidTid(ref m) if m.contains("clock_id")),
            "expected clock_id range error, got {err:?}"
        );
        assert!(Tid::new(0, u16::MAX).is_err());
    }

    #[test]
    fn new_accepts_boundary_values() {
        // The exact maxima are valid; one past each is not.
        assert!(Tid::new(MAX_TID_MICROS, 0).is_ok());
        assert!(Tid::new(MAX_TID_MICROS + 1, 0).is_err());
        assert!(Tid::new(0, MAX_TID_CLOCK_ID).is_ok());
        assert!(Tid::new(0, MAX_TID_CLOCK_ID + 1).is_err());
    }

    #[test]
    fn new_does_not_corrupt_previously_masked_value() {
        // The historical bug: (1 << 53, 0) used to wrap to timestamp 0. It must
        // now be a clean error, never a silently-valid zero TID.
        assert!(Tid::new(1u64 << 53, 0).is_err());
    }

    #[test]
    fn clock_saturates_at_ceiling_without_corruption() {
        // A clock seeded near the 53-bit ceiling must saturate (and stay
        // monotonic up to the cap) rather than wrap or error.
        let clock = TidClock::new(3).unwrap();
        clock
            .last
            .store(MAX_TID_MICROS - 1, std::sync::atomic::Ordering::SeqCst);
        let a = clock.next();
        let b = clock.next();
        assert!(a.timestamp_micros() <= MAX_TID_MICROS);
        assert!(b.timestamp_micros() <= MAX_TID_MICROS);
        // At the ceiling it saturates: the second call cannot exceed the cap.
        assert_eq!(b.timestamp_micros(), MAX_TID_MICROS);
        assert_eq!(b.clock_id(), 3);
        assert_eq!(b.as_u64() >> 63, 0);
    }
}
