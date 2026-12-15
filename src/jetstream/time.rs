//! Exact conversion between the two time representations Jetstream v2 uses.
//!
//! The live wire carries an event's display time as an RFC-3339 UTC string with
//! microsecond precision (`network.bsky.jetstream.subscribeEvents#commit.time`),
//! while the archive stores witnessed/indexed time as Unix microseconds. The
//! engine needs to move between them without drift: a timestamp cursor is
//! expressed in Unix microseconds, and a live event's `time` must map to the
//! same instant an archive row would.
//!
//! [Jiff] performs the calendar arithmetic. We keep the surface tiny — parse an
//! instant and read its microseconds, or build an instant from microseconds and
//! format it with a fixed six-digit fraction — so there is no timezone database
//! or wall-clock dependency and the module compiles unchanged on wasm.
//!
//! [Jiff]: https://docs.rs/jiff

use super::error::{Error, Result};
use jiff::Timestamp;
use jiff::fmt::temporal::DateTimePrinter;

/// Prints an instant as RFC-3339 in Zulu time with exactly six fractional
/// digits, matching the microsecond precision Jetstream promises on the wire.
const MICROS_PRINTER: DateTimePrinter = DateTimePrinter::new().precision(Some(6));

/// Parse an RFC-3339 timestamp and return its Unix-microsecond instant.
///
/// The accepted grammar matches Go's `time.RFC3339Nano` parsing (which the
/// reference client uses), not Jiff's broader Temporal grammar: an uppercase
/// `T` separator, an uppercase `Z` or a `±hh:mm` numeric offset, and an
/// optional fraction. A space separator, lowercase `t`/`z`, or a colonless
/// offset — all of which Jiff would accept — are rejected so both clients
/// classify the same frames as malformed. An offset is folded into UTC. The
/// Jetstream wire only ever sends six fractional digits, so this is exact
/// there; a hypothetical sub-microsecond input would be truncated toward the
/// epoch by Jiff's microsecond accessor.
pub fn rfc3339_to_micros(s: &str) -> Result<i64> {
    if let Some(us) = try_rfc3339_to_micros_fast(s.as_bytes()) {
        return Ok(us);
    }
    rfc3339_to_micros_slow(s)
}

#[cold]
fn rfc3339_to_micros_slow(s: &str) -> Result<i64> {
    if !has_go_rfc3339_shape(s) {
        return Err(Error::InvalidTimestamp("not an RFC-3339 instant"));
    }
    let ts: Timestamp = s
        .parse()
        .map_err(|_| Error::InvalidTimestamp("not an RFC-3339 instant"))?;
    Ok(ts.as_microsecond())
}

/// Fast Howard-Hinnant civil-date parser for standard RFC-3339 timestamps
/// (`0001..=9998`, `<= 6` fractional digits, `Z` or `±hh:mm` excluding `-00:00`?
/// Note: Go's `time.RFC3339Nano` and Jiff's `Timestamp` rules on `-00:00` are
/// preserved by delegating `-00:00` and sub-microsecond fractions to Jiff).
#[inline]
fn try_rfc3339_to_micros_fast(b: &[u8]) -> Option<i64> {
    if b.len() < 20 || b.len() > 35 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let d2 = |i: usize| -> Option<u32> {
        let hi = b[i].wrapping_sub(b'0');
        let lo = b[i + 1].wrapping_sub(b'0');
        (hi < 10 && lo < 10).then(|| u32::from(hi) * 10 + u32::from(lo))
    };
    let year = d2(0)? * 100 + d2(2)?;
    if !(1..=9998).contains(&year) {
        return None;
    }
    let month = d2(5)?;
    let day = d2(8)?;
    let hour = d2(11)?;
    let min = d2(14)?;
    let sec = d2(17)?;
    if !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
    };
    if day == 0 || day > max_day {
        return None;
    }

    let mut i = 19usize;
    let mut frac_us: i64 = 0;
    if b[i] == b'.' {
        i += 1;
        let start = i;
        let mut scale = 100_000i64;
        while i < b.len() && b[i].is_ascii_digit() {
            let d = i64::from(b[i] - b'0');
            if scale == 0 {
                // > 6 fractional digits: delegate sub-microsecond truncation to Jiff.
                return None;
            }
            frac_us += d * scale;
            scale /= 10;
            i += 1;
        }
        if i == start {
            return None;
        }
    }

    let offset_sec: i64 = match b.get(i) {
        Some(b'Z') if i + 1 == b.len() => 0,
        Some(&sign @ (b'+' | b'-')) if i + 6 == b.len() && b[i + 3] == b':' => {
            if &b[i..] == b"-00:00" {
                // Delegate -00:00 policy to Jiff (`-00:00` is rejected by Temporal/Jiff!).
                return None;
            }
            let oh = d2(i + 1)?;
            let om = d2(i + 4)?;
            if oh > 23 || om > 59 {
                return None;
            }
            let secs = i64::from(oh) * 3600 + i64::from(om) * 60;
            if sign == b'+' { secs } else { -secs }
        }
        _ => return None,
    };

    // Howard Hinnant `days_from_civil` (exact proleptic Gregorian days since 1970-01-01).
    let y = i64::from(year) - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;

    let tod_sec = i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec);
    let total_sec = days * 86_400 + tod_sec - offset_sec;
    Some(total_sec * 1_000_000 + frac_us)
}

/// Whether `s` has the exact shape Go's `time.RFC3339Nano` accepts:
/// `YYYY-MM-DDThh:mm:ss[.fraction](Z|±hh:mm)`. Field *values* are validated by
/// the Jiff parse that follows; this only pins the byte-level grammar.
fn has_go_rfc3339_shape(s: &str) -> bool {
    let b = s.as_bytes();
    // Fixed prefix: date, 'T', time — 19 bytes before fraction/offset.
    if b.len() < 20 {
        return false;
    }
    let digits = |range: core::ops::Range<usize>| b[range].iter().all(u8::is_ascii_digit);
    if !(digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && b[10] == b'T'
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19))
    {
        return false;
    }
    // Optional fraction: '.' followed by at least one digit.
    let mut i = 19;
    if b[i] == b'.' {
        let start = i + 1;
        i = start;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    // Offset: 'Z' or ±hh:mm, ending the string.
    match b.get(i) {
        Some(b'Z') => i + 1 == b.len(),
        Some(b'+' | b'-') => {
            b.len() == i + 6 && digits(i + 1..i + 3) && b[i + 3] == b':' && digits(i + 4..i + 6)
        }
        _ => false,
    }
}

/// Format a Unix-microsecond instant as an RFC-3339 UTC string with exactly six
/// fractional digits (e.g. `2024-01-01T00:00:00.000000Z`).
pub fn micros_to_rfc3339(micros: i64) -> Result<String> {
    // Fast Howard-Hinnant civil formatter for `1970-01-01T00:00:00.000000Z` .. `9999-12-29T...Z`
    // (delegating the final hours near `Timestamp::MAX` to Jiff for exact range checks).
    if (0..=253_402_120_000_000_000).contains(&micros) {
        let total_secs = (micros / 1_000_000) as u64;
        let frac = (micros % 1_000_000) as u32;
        let days = total_secs / 86_400;
        let sod = (total_secs % 86_400) as u32;

        // civil_from_days (days >= 0 -> z >= 719468, era >= 1)
        let z = days + 719_468;
        let era = z / 146_097;
        let doe = z - era * 146_097; // [0, 146096]
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
        let mut y = (yoe + era * 400) as u32;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
        if m <= 2 {
            y += 1;
        }

        let hour = sod / 3600;
        let rem = sod % 3600;
        let min = rem / 60;
        let sec = rem % 60;

        let mut buf = [0u8; 27];
        put_4(&mut buf[0..4], y);
        buf[4] = b'-';
        put_2(&mut buf[5..7], m);
        buf[7] = b'-';
        put_2(&mut buf[8..10], d);
        buf[10] = b'T';
        put_2(&mut buf[11..13], hour);
        buf[13] = b':';
        put_2(&mut buf[14..16], min);
        buf[16] = b':';
        put_2(&mut buf[17..19], sec);
        buf[19] = b'.';
        put_6(&mut buf[20..26], frac);
        buf[26] = b'Z';

        // All 27 bytes are ASCII digits and punctuation; String::from_utf8 moves Vec without copying.
        return Ok(String::from_utf8(buf.to_vec()).unwrap_or_default());
    }

    let ts = Timestamp::from_microsecond(micros)
        .map_err(|_| Error::InvalidTimestamp("microseconds out of representable range"))?;
    Ok(MICROS_PRINTER.timestamp_to_string(&ts))
}

#[inline(always)]
fn put_2(dst: &mut [u8], v: u32) {
    dst[0] = b'0' + ((v / 10) as u8);
    dst[1] = b'0' + ((v % 10) as u8);
}

#[inline(always)]
fn put_4(dst: &mut [u8], v: u32) {
    put_2(&mut dst[0..2], v / 100);
    put_2(&mut dst[2..4], v % 100);
}

#[inline(always)]
fn put_6(dst: &mut [u8], v: u32) {
    put_2(&mut dst[0..2], v / 10_000);
    let r = v % 10_000;
    put_2(&mut dst[2..4], r / 100);
    put_2(&mut dst[4..6], r % 100);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_zulu_microseconds() {
        assert_eq!(rfc3339_to_micros("1970-01-01T00:00:00.000000Z").unwrap(), 0);
        assert_eq!(rfc3339_to_micros("1970-01-01T00:00:00.000001Z").unwrap(), 1);
        assert_eq!(
            rfc3339_to_micros("2024-01-01T00:00:00.000000Z").unwrap(),
            1_704_067_200_000_000
        );
    }

    #[test]
    fn parses_negative_offset_to_utc_instant() {
        // 19:00 at -05:00 is the same instant as 00:00Z the next day.
        let a = rfc3339_to_micros("1970-01-01T00:00:00.000000Z").unwrap();
        let b = rfc3339_to_micros("1969-12-31T19:00:00.000000-05:00").unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn formats_with_six_fractional_digits() {
        assert_eq!(micros_to_rfc3339(0).unwrap(), "1970-01-01T00:00:00.000000Z");
        assert_eq!(micros_to_rfc3339(1).unwrap(), "1970-01-01T00:00:00.000001Z");
        assert_eq!(
            micros_to_rfc3339(1_704_067_200_000_000).unwrap(),
            "2024-01-01T00:00:00.000000Z"
        );
    }

    #[test]
    fn round_trips_micros_through_string_and_back() {
        for micros in [
            0i64,
            1,
            -1,
            1_000_000,
            -1_000_000,
            1_704_067_200_123_456,
            -62_135_596_800_000_000,
        ] {
            let s = micros_to_rfc3339(micros).unwrap();
            assert_eq!(rfc3339_to_micros(&s).unwrap(), micros, "micros={micros}");
        }
    }

    #[test]
    fn rejects_non_rfc3339() {
        assert!(rfc3339_to_micros("").is_err());
        assert!(rfc3339_to_micros("not a date").is_err());
        // No timezone is not an instant.
        assert!(rfc3339_to_micros("2024-01-01T00:00:00.000000").is_err());
    }

    #[test]
    fn rejects_jiff_extensions_go_would_reject() {
        // Regression: Jiff's Temporal grammar accepts these; Go's
        // time.RFC3339Nano (the reference client) does not. Both clients must
        // classify the same frames as malformed.
        assert!(rfc3339_to_micros("2024-01-01 00:00:00.000000Z").is_err()); // space
        assert!(rfc3339_to_micros("2024-01-01t00:00:00.000000Z").is_err()); // lowercase t
        assert!(rfc3339_to_micros("2024-01-01T00:00:00.000000z").is_err()); // lowercase z
        assert!(rfc3339_to_micros("2024-01-01T00:00:00+00").is_err()); // colonless offset
        assert!(rfc3339_to_micros("2024-01-01T00:00:00.Z").is_err()); // empty fraction
        // The plain and offset forms still parse.
        assert!(rfc3339_to_micros("2024-01-01T00:00:00Z").is_ok());
        assert!(rfc3339_to_micros("2024-01-01T00:00:00+05:30").is_ok());
    }
}
