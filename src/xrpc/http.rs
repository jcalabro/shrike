//! HTTP client tuning constants and builders for AT Protocol production workloads.
//!
//! Mirrors the production tuning in `atmos/xrpc/http.go` for fanning out to
//! thousands of independently operated, potentially slow or adversarial PDSes.

use std::time::Duration;

/// Maximum response header size we're willing to read from a single server.
/// AT Protocol responses are small and header-light; anything approaching this
/// limit is a misconfigured or hostile server trying to exhaust client memory.
pub const MAX_RESPONSE_HEADER_BYTES: usize = 64 << 10; // 64 KiB

/// Dial / connection-establishment timeout for bulk downloads.
pub const BULK_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// TCP keep-alive probe interval for bulk downloads.
pub const BULK_TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// Time-to-first-byte (TTFB) cap for bulk downloads.
///
/// The PDS has this long to begin responding once the request has been
/// dispatched; exceeding it kills the connection.
pub const BULK_RESPONSE_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum no-progress window during a bulk body transfer.
///
/// If the upstream stops producing bytes for this long, the connection is
/// killed. Catches "TCP keep-alive thinks it's alive but the upstream stopped
/// sending" cases.
pub const BULK_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Minimum sustained throughput floor in bytes/second averaged over
/// [`BULK_MIN_TRANSFER_WINDOW`].
///
/// Exists only to evict genuine trickle/stall — hosts dribbling bytes just fast
/// enough to dodge [`BULK_IDLE_TIMEOUT`] — NOT to evict slow-but-healthy
/// distant or loaded PDSes (observed live-network transfers commonly run at
/// 100–500 KiB/s, so 64 KiB/s sits well below any progressing transfer).
pub const BULK_MIN_TRANSFER_BYTES: u64 = 64 * 1024;

/// Rolling window over which [`BULK_MIN_TRANSFER_BYTES`] is averaged.
/// 60s smooths out transient network blips that shorter windows would catch
/// as false failures.
pub const BULK_MIN_TRANSFER_WINDOW: Duration = Duration::from_secs(60);

/// Absolute wall-clock backstop on a single `getRepo` transfer (dial + TLS +
/// headers + body).
///
/// The streaming-aware guards ([`BULK_IDLE_TIMEOUT`] and
/// [`BULK_MIN_TRANSFER_BYTES`] / [`BULK_MIN_TRANSFER_WINDOW`]) catch hung and
/// trickling connections; this bounds the pathological tail so no single
/// download can park a worker indefinitely.
pub const BULK_MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Maximum idle keep-alive connections retained per host in the shared pool.
pub const BULK_MAX_IDLE_CONNS_PER_HOST: usize = 50;

/// How long an idle connection stays in the shared pool before closing.
pub const BULK_IDLE_CONN_TIMEOUT: Duration = Duration::from_secs(90);

/// Maximum redirect hops allowed on bulk download requests.
pub const BULK_MAX_REDIRECTS: usize = 5;

/// Return a [`reqwest::ClientBuilder`] pre-tuned for streaming bulk AT Protocol
/// downloads (`com.atproto.sync.getRepo`, `listRepos`, etc.) across a large
/// fleet of PDSes.
///
/// Callers needing SSRF hardening (such as the backfill engine's default host
/// client builder) layer `.no_proxy()`, a guarded DNS resolver, and an
/// SSRF-checked redirect policy on top of this builder.
pub fn bulk_download_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(BULK_MAX_REQUEST_TIMEOUT)
        .connect_timeout(BULK_DIAL_TIMEOUT)
        .read_timeout(BULK_IDLE_TIMEOUT)
        .tcp_keepalive(BULK_TCP_KEEPALIVE)
        .pool_max_idle_per_host(BULK_MAX_IDLE_CONNS_PER_HOST)
        .pool_idle_timeout(BULK_IDLE_CONN_TIMEOUT)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .redirect(reqwest::redirect::Policy::limited(BULK_MAX_REDIRECTS))
        .user_agent(crate::USER_AGENT)
}
