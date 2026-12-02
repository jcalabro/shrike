//! Proactive rate-limit tracking from AT Protocol `RateLimit-*` response
//! headers.
//!
//! AT Protocol servers advertise their rate-limit state on every response (not
//! just 429s) via the IETF draft headers `ratelimit-limit`,
//! `ratelimit-remaining`, `ratelimit-reset`, and the proprietary
//! `ratelimit-policy`. Capturing the most recent snapshot lets a caller pace
//! itself *before* hitting a 429, matching the reference clients
//! (indigo `errorFromHTTPResponse`, the TS `xrpc` package).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use crate::platform::{Deadline, deadline_after, time_until, unix_time_millis};

/// Hard ceiling for `Retry-After` and `RateLimit-Reset` delays supplied by an
/// untrusted server, unless a [`Client`](super::Client) raises it with
/// `with_max_rate_limit_wait`.
pub const MAX_SERVER_DIRECTED_DELAY: Duration = Duration::from_secs(30);

/// A snapshot of the rate-limit state advertised by the server on a response.
///
/// Mirrors the `RateLimit-*` headers. All fields are best-effort: a server may
/// omit any of them, in which case the corresponding field is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RateLimit {
    /// `ratelimit-limit`: the request ceiling for the current window.
    pub limit: Option<i64>,
    /// `ratelimit-remaining`: requests left in the current window.
    pub remaining: Option<i64>,
    /// `ratelimit-reset`: Unix timestamp (seconds) when the window resets.
    pub reset: Option<i64>,
    /// `ratelimit-policy`: the server's opaque policy descriptor.
    pub policy: Option<String>,
}

impl RateLimit {
    /// Parse a [`RateLimit`] from response headers, or `None` if the server
    /// advertised no `ratelimit-limit` header (the presence sentinel the
    /// reference uses to decide whether rate-limit info is available).
    pub fn from_headers(headers: &reqwest::header::HeaderMap) -> Option<Self> {
        // Gate on `ratelimit-limit` like the reference: without it there is no
        // meaningful rate-limit snapshot to report.
        if !headers.contains_key("ratelimit-limit") {
            return None;
        }
        Some(RateLimit {
            limit: parse_int(headers, "ratelimit-limit"),
            remaining: parse_int(headers, "ratelimit-remaining"),
            reset: parse_int(headers, "ratelimit-reset"),
            policy: headers
                .get("ratelimit-policy")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
        })
    }

    /// Whether the server has reported zero remaining requests in the current
    /// window (so the next request is likely to be throttled).
    pub fn is_exhausted(&self) -> bool {
        self.remaining == Some(0)
    }
}

/// Parsed rate-limit headers for proactive per-`(host, nsid)` parking.
///
/// Recognizes both `RateLimit-*` headers and the standard HTTP `Retry-After`
/// header (delta-seconds or IMF-fixdate). When both `RateLimit-Reset` and
/// `Retry-After` are present, `RateLimit-Reset` wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedRateLimit {
    pub(crate) limit: Option<i64>,
    pub(crate) remaining: Option<i64>,
    /// Earliest Unix timestamp in milliseconds at which the quota is known to
    /// have reset (`RateLimit-Reset` + 1s because atproto servers round down,
    /// or `now + Retry-After`).
    pub(crate) reset_unix_ms: Option<u64>,
}

impl ParsedRateLimit {
    pub(crate) fn from_headers(headers: &reqwest::header::HeaderMap) -> Option<Self> {
        Self::from_headers_at(headers, unix_time_millis())
    }

    pub(crate) fn from_headers_at(
        headers: &reqwest::header::HeaderMap,
        now_ms: u64,
    ) -> Option<Self> {
        let has_any = headers.contains_key("ratelimit-limit")
            || headers.contains_key("ratelimit-remaining")
            || headers.contains_key("ratelimit-reset")
            || headers.contains_key("retry-after");
        if !has_any {
            return None;
        }

        let limit = parse_int(headers, "ratelimit-limit").filter(|&v| v >= 0);
        let remaining = parse_int(headers, "ratelimit-remaining").filter(|&v| v >= 0);

        // RateLimit-Reset names a whole Unix second that atproto servers round
        // down, so the quota may still be spent for up to a second after it;
        // add 1 second to get the earliest guaranteed reset instant.
        let mut reset_unix_ms = parse_int(headers, "ratelimit-reset")
            .filter(|v| (0..i64::MAX).contains(v))
            .and_then(|secs| (secs as u64).checked_add(1)?.checked_mul(1_000));

        if reset_unix_ms.is_none()
            && let Some(raw) = headers.get("retry-after").and_then(|v| v.to_str().ok())
        {
            let trimmed = raw.trim();
            if let Ok(secs) = trimmed.parse::<u64>() {
                reset_unix_ms = secs
                    .checked_mul(1_000)
                    .and_then(|ms| now_ms.checked_add(ms));
            } else if let Some(unix_secs) = parse_http_date_unix_secs(trimmed) {
                reset_unix_ms = unix_secs.checked_mul(1_000);
            }
        }

        Some(ParsedRateLimit {
            limit,
            remaining,
            reset_unix_ms,
        })
    }

    /// Remaining wait duration from `now_ms` until `reset_unix_ms`, if in the future.
    pub(crate) fn wait_duration_at(&self, now_ms: u64) -> Option<Duration> {
        let reset = self.reset_unix_ms?;
        let diff = reset.saturating_sub(now_ms);
        if diff > 0 {
            Some(Duration::from_millis(diff))
        } else {
            None
        }
    }
}

/// Identifies one server-side quota: a host and the XRPC method called on it.
///
/// AT Protocol servers keep separate buckets per endpoint (e.g. a PDS limits
/// `com.atproto.sync.getRepo` apart from its global read limit), so a
/// `listRepos` response with quota to spare must not release a parked `getRepo`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RateLimitKey {
    pub(crate) host: String,
    pub(crate) nsid: String,
}

#[derive(Debug, Clone, Copy)]
struct RateLimitPark {
    until: Deadline,
    reset_unix_ms: u64,
}

/// Tracks server-directed backpressure by `(host, nsid)`.
///
/// Only exhausted keys are retained; expired entries are swept on every update.
#[derive(Default)]
pub(crate) struct RateLimitState {
    exhausted: Mutex<HashMap<RateLimitKey, RateLimitPark>>,
}

impl RateLimitState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Record backpressure reported for `key`.
    ///
    /// `reserve` is the fraction of `RateLimit-Limit` left unused: a response
    /// reporting `remaining <= floor(limit * min(reserve, 1.0))` parks `key`,
    /// leaving headroom for other clients sharing the same IP/quota.
    pub(crate) fn update(
        &self,
        key: RateLimitKey,
        rl: &ParsedRateLimit,
        max_wait: Duration,
        reserve: f64,
    ) {
        self.update_at(key, rl, max_wait, reserve, unix_time_millis());
    }

    fn update_at(
        &self,
        key: RateLimitKey,
        rl: &ParsedRateLimit,
        max_wait: Duration,
        reserve: f64,
        now_ms: u64,
    ) {
        if key.host.is_empty() {
            return;
        }
        let mut map = self
            .exhausted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Sweep expired parks so the map stays bounded by active parks.
        map.retain(|_, p| !time_until(p.until).is_zero());

        if let Some(remaining) = rl.remaining
            && remaining > reserve_floor(rl.limit.unwrap_or(0), reserve)
        {
            // Quota left. Remaining only falls within a window, so a late
            // response from the parked window (or an older one) is stale and
            // must not release the park: only a later reset proves a new
            // window opened.
            let should_clear = match map.get(&key) {
                None => false,
                Some(p) => match rl.reset_unix_ms {
                    None => true,
                    Some(reset_ms) => reset_ms > p.reset_unix_ms,
                },
            };
            if should_clear {
                map.remove(&key);
            }
            return;
        }

        let Some(wait_dur) = rl.wait_duration_at(now_ms) else {
            if rl.remaining.is_some() {
                map.remove(&key);
            }
            return;
        };
        if max_wait.is_zero() {
            if rl.remaining.is_some() {
                map.remove(&key);
            }
            return;
        }

        let clamped = wait_dur.min(max_wait);
        let mut until = deadline_after(clamped);
        let reset_unix_ms = rl.reset_unix_ms.unwrap_or(0);
        if let Some(existing) = map.get(&key)
            && time_until(existing.until) > time_until(until)
        {
            until = existing.until;
        }
        map.insert(
            key,
            RateLimitPark {
                until,
                reset_unix_ms,
            },
        );
    }

    /// Remaining park duration for `key`, or `None` if not currently parked.
    pub(crate) fn parked_remaining(&self, key: &RateLimitKey) -> Option<Duration> {
        if key.host.is_empty() {
            return None;
        }
        let map = self
            .exhausted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let park = map.get(key)?;
        let rem = time_until(park.until);
        if rem.is_zero() { None } else { Some(rem) }
    }

    /// Sleep while `key` is parked and return how long was waited.
    ///
    /// A park extended by another response while sleeping is waited out too.
    pub(crate) async fn wait(&self, key: &RateLimitKey) -> Duration {
        let mut waited = Duration::ZERO;
        while let Some(rem) = self.parked_remaining(key) {
            let before = unix_time_millis();
            crate::platform::sleep(rem).await;
            let elapsed_ms = unix_time_millis().saturating_sub(before);
            // Under paused tokio clocks `unix_time_millis` may not advance, so
            // count at least `rem` when the sleep completed.
            waited += Duration::from_millis(elapsed_ms).max(rem);
        }
        waited
    }
}

/// Remaining quota at or below which a client keeping `reserve` of `limit`
/// stops sending: 0 without a reserve or a known positive limit.
pub(crate) fn reserve_floor(limit: i64, reserve: f64) -> i64 {
    if limit <= 0 || reserve <= 0.0 || !reserve.is_finite() {
        return 0;
    }
    (limit as f64 * reserve.min(1.0)) as i64
}

/// Parse an IMF-fixdate HTTP-date (`Sun, 06 Nov 1994 08:49:37 GMT`) into Unix
/// seconds. Returns `None` for invalid inputs.
fn parse_http_date_unix_secs(s: &str) -> Option<u64> {
    // Format: "Day, DD Mon YYYY HH:MM:SS GMT"
    let (_, rest) = s.split_once(',')?;
    let mut parts = rest.split_whitespace();
    let day: u32 = parts.next()?.parse().ok()?;
    let month: u32 = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let time_str = parts.next()?;
    let tz = parts.next()?;
    if tz != "GMT" || parts.next().is_some() {
        return None;
    }
    let mut tparts = time_str.split(':');
    let hour: u64 = tparts.next()?.parse().ok()?;
    let min: u64 = tparts.next()?.parse().ok()?;
    let sec: u64 = tparts.next()?.parse().ok()?;
    if tparts.next().is_some()
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
        || year < 1970
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    if days < 0 {
        return None;
    }
    (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + min * 60 + sec)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

fn parse_int(headers: &reqwest::header::HeaderMap, name: &str) -> Option<i64> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn parses_full_header_set() {
        let h = headers(&[
            ("ratelimit-limit", "3000"),
            ("ratelimit-remaining", "2999"),
            ("ratelimit-reset", "1700000000"),
            ("ratelimit-policy", "3000;w=300"),
        ]);
        let rl = RateLimit::from_headers(&h).unwrap();
        assert_eq!(rl.limit, Some(3000));
        assert_eq!(rl.remaining, Some(2999));
        assert_eq!(rl.reset, Some(1_700_000_000));
        assert_eq!(rl.policy.as_deref(), Some("3000;w=300"));
        assert!(!rl.is_exhausted());
    }

    #[test]
    fn none_without_limit_header() {
        // Without ratelimit-limit there is no snapshot, even if other headers
        // are present.
        let h = headers(&[("ratelimit-remaining", "5")]);
        assert_eq!(RateLimit::from_headers(&h), None);
    }

    #[test]
    fn partial_headers_leave_missing_fields_none() {
        let h = headers(&[("ratelimit-limit", "100")]);
        let rl = RateLimit::from_headers(&h).unwrap();
        assert_eq!(rl.limit, Some(100));
        assert_eq!(rl.remaining, None);
        assert_eq!(rl.reset, None);
        assert_eq!(rl.policy, None);
    }

    #[test]
    fn exhausted_when_remaining_zero() {
        let h = headers(&[("ratelimit-limit", "100"), ("ratelimit-remaining", "0")]);
        let rl = RateLimit::from_headers(&h).unwrap();
        assert!(rl.is_exhausted());
    }

    #[test]
    fn ignores_unparseable_values() {
        let h = headers(&[
            ("ratelimit-limit", "100"),
            ("ratelimit-remaining", "not-a-number"),
        ]);
        let rl = RateLimit::from_headers(&h).unwrap();
        assert_eq!(rl.limit, Some(100));
        assert_eq!(rl.remaining, None);
    }

    #[test]
    fn parsed_rate_limit_adds_one_second_to_reset_and_supports_retry_after() {
        let now_ms = 1_700_000_000_000u64;
        // RateLimit-Reset rounds down -> +1s
        let h = headers(&[
            ("ratelimit-limit", "3000"),
            ("ratelimit-remaining", "0"),
            ("ratelimit-reset", "1700000010"),
        ]);
        let parsed = ParsedRateLimit::from_headers_at(&h, now_ms).unwrap();
        assert_eq!(parsed.reset_unix_ms, Some(1_700_000_011_000));
        assert_eq!(
            parsed.wait_duration_at(now_ms),
            Some(Duration::from_secs(11))
        );

        // Retry-After delta seconds
        let h = headers(&[("retry-after", "42")]);
        let parsed = ParsedRateLimit::from_headers_at(&h, now_ms).unwrap();
        assert_eq!(
            parsed.wait_duration_at(now_ms),
            Some(Duration::from_secs(42))
        );

        // Retry-After IMF-fixdate
        let h = headers(&[("retry-after", "Tue, 14 Nov 2023 22:13:40 GMT")]);
        let parsed = ParsedRateLimit::from_headers_at(&h, now_ms).unwrap();
        assert_eq!(parsed.reset_unix_ms, Some(1_700_000_020_000));
    }

    #[test]
    fn rate_limit_state_reserve_and_stale_response_and_per_key_isolation() {
        let state = RateLimitState::new();
        let now_ms = unix_time_millis();
        let reset_s = (now_ms / 1_000) as i64 + 60;
        let k_get = RateLimitKey {
            host: "pds1.example.com".into(),
            nsid: "com.atproto.sync.getRepo".into(),
        };
        let k_list = RateLimitKey {
            host: "pds1.example.com".into(),
            nsid: "com.atproto.sync.listRepos".into(),
        };

        // 5% reserve of 100 = 5; remaining == 5 parks getRepo!
        let h_park = headers(&[
            ("ratelimit-limit", "100"),
            ("ratelimit-remaining", "5"),
            ("ratelimit-reset", &reset_s.to_string()),
        ]);
        let parsed = ParsedRateLimit::from_headers(&h_park).unwrap();
        state.update(k_get.clone(), &parsed, Duration::from_secs(300), 0.05);
        assert!(state.parked_remaining(&k_get).is_some());
        assert!(state.parked_remaining(&k_list).is_none());

        // Stale response from the same window with remaining > 5 must NOT unpark.
        let h_stale = headers(&[
            ("ratelimit-limit", "100"),
            ("ratelimit-remaining", "20"),
            ("ratelimit-reset", &reset_s.to_string()),
        ]);
        let parsed_stale = ParsedRateLimit::from_headers(&h_stale).unwrap();
        state.update(k_get.clone(), &parsed_stale, Duration::from_secs(300), 0.05);
        assert!(state.parked_remaining(&k_get).is_some());

        // Newer window (later reset) with remaining > 5 DOES unpark.
        let newer_reset_s = reset_s + 300;
        let h_new = headers(&[
            ("ratelimit-limit", "100"),
            ("ratelimit-remaining", "99"),
            ("ratelimit-reset", &newer_reset_s.to_string()),
        ]);
        let parsed_new = ParsedRateLimit::from_headers(&h_new).unwrap();
        state.update(k_get.clone(), &parsed_new, Duration::from_secs(300), 0.05);
        assert!(state.parked_remaining(&k_get).is_none());
    }
}
