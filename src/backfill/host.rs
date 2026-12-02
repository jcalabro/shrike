//! Hostname validation, SSRF-hardened DNS resolution, and the default
//! direct-PDS host client builder.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use crate::backfill::options::{DEFAULT_RATE_LIMIT_MAX_WAIT, DEFAULT_RATE_LIMIT_RESERVE};
use crate::backfill::store::BoxError;
use crate::sync::SyncClient;
use crate::xrpc::http::{BULK_DIAL_TIMEOUT, BULK_MAX_REDIRECTS, bulk_download_client_builder};
use crate::xrpc::{Client as XrpcClient, RetryPolicy};

/// Factory that constructs a direct [`SyncClient`] for a validated `listHosts`
/// hostname.
pub type HostClientBuilder = Arc<dyn Fn(&str) -> Result<Arc<SyncClient>, BoxError> + Send + Sync>;

/// Error returned by [`validate_hostname`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct HostnameError(pub String);

/// Validate an untrusted `listHosts` hostname for use by the default direct-PDS
/// client builder.
///
/// Intentionally accepts canonical DNS hostnames only: no URL syntax, ports,
/// IP literals, local names, or private naming suffixes (`.local`, `.internal`,
/// `.lan`).
pub fn validate_hostname(hostname: &str) -> Result<(), HostnameError> {
    if hostname.is_empty() || hostname.len() > 253 {
        return Err(HostnameError("invalid hostname length".into()));
    }
    if hostname != hostname.trim() || hostname.ends_with('.') {
        return Err(HostnameError("hostname must be canonical DNS text".into()));
    }
    let lower = hostname.to_ascii_lowercase();
    if lower.parse::<IpAddr>().is_ok() {
        return Err(HostnameError("IP literals are not allowed".into()));
    }
    if lower == "localhost" || !lower.contains('.') {
        return Err(HostnameError(
            "local or single-label hostname is not allowed".into(),
        ));
    }
    for suffix in [".local", ".internal", ".lan"] {
        if lower.ends_with(suffix) {
            return Err(HostnameError(format!(
                "private hostname suffix {suffix:?} is not allowed"
            )));
        }
    }
    for label in lower.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || bytes[0] == b'-'
            || bytes[bytes.len() - 1] == b'-'
        {
            return Err(HostnameError("invalid DNS label".into()));
        }
        for &b in bytes {
            if !b.is_ascii_lowercase() && !b.is_ascii_digit() && b != b'-' {
                return Err(HostnameError("invalid DNS label character".into()));
            }
        }
    }
    Ok(())
}

/// Dial-path IP policy: rejects loopback, link-local (including cloud metadata
/// `169.254.169.254` and IPv6 `fe80::/10`), private RFC1918 and IPv6 ULA
/// (`fc00::/7`), multicast, unspecified, `0.0.0.0/8`, limited broadcast
/// (`255.255.255.255`), `100.64.0.0/10` (CGNAT shared space), `198.18.0.0/15`
/// (benchmarking), and IPv4-mapped IPv6 forms of any of these.
pub fn is_blocked_dial_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_v4(mapped);
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique-local fc00::/7.
                || (seg[0] & 0xfe00) == 0xfc00
                // Link-local unicast fe80::/10.
                || (seg[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    v4.is_loopback()
        || v4.is_link_local()
        || v4.is_multicast()
        || v4.is_unspecified()
        || v4.is_private()
        || v4.is_broadcast()
        // 0.0.0.0/8 ("this host on this network")
        || a == 0
        // 100.64.0.0/10 (CGNAT shared address space, RFC 6598)
        || (a == 100 && (b & 0xc0) == 0x40)
        // 198.18.0.0/15 (benchmarking, RFC 2544)
        || (a == 198 && (b & 0xfe) == 18)
}

/// Custom [`reqwest::dns::Resolve`] that resolves the hostname once under a
/// single [`BULK_DIAL_TIMEOUT`] deadline using an async, TTL-caching
/// `hickory-resolver` (`TokioResolver`), rejects the host if **any** resolved
/// address is blocked by [`is_blocked_dial_ip`], and returns only the pinned
/// vetted addresses for hyper to dial.
///
/// Using an async resolver avoids spawning hundreds of Tokio blocking threads
/// for `getaddrinfo()` when fanning out across thousands of PDSes (and lets
/// timeouts cancel stalled DNS queries immediately), while closing the
/// DNS-rebinding TOCTOU window between policy-time checks and the TCP dial.
struct GuardedResolver {
    resolver: tokio::sync::OnceCell<Option<hickory_resolver::TokioResolver>>,
}

impl GuardedResolver {
    fn new() -> Self {
        Self {
            resolver: tokio::sync::OnceCell::new(),
        }
    }

    async fn get_resolver(&self) -> Option<&hickory_resolver::TokioResolver> {
        self.resolver
            .get_or_init(|| async {
                let mut builder = hickory_resolver::TokioResolver::builder_tokio().ok()?;
                builder.options_mut().cache_size = 8_192;
                builder.options_mut().timeout = BULK_DIAL_TIMEOUT;
                Some(builder.build())
            })
            .await
            .as_ref()
    }
}

impl std::fmt::Debug for GuardedResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedResolver").finish()
    }
}

/// Shared handle implementing [`reqwest::dns::Resolve`] with a single fleet-wide
/// async caching [`GuardedResolver`].
#[derive(Debug)]
struct SharedGuardedResolver(Arc<GuardedResolver>);

impl reqwest::dns::Resolve for SharedGuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        let inner = Arc::clone(&self.0);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, 0)]
            } else if let Some(resolver) = inner.get_resolver().await {
                let fqdn = format!("{}.", host.trim_end_matches('.'));
                let lookup = tokio::time::timeout(BULK_DIAL_TIMEOUT, resolver.lookup_ip(fqdn))
                    .await
                    .map_err(|_| {
                        Box::new(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("backfill: DNS resolution timed out for {host}"),
                        )) as BoxError
                    })?
                    .map_err(|e| Box::new(e) as BoxError)?;
                lookup.iter().map(|ip| SocketAddr::new(ip, 0)).collect()
            } else {
                return resolve_guarded_fallback(host).await;
            };

            vet_resolved_addrs(&host, addrs)
        })
    }
}

async fn resolve_guarded_fallback(host: String) -> Result<reqwest::dns::Addrs, BoxError> {
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, 0)]
    } else {
        let resolved = tokio::time::timeout(
            BULK_DIAL_TIMEOUT,
            tokio::net::lookup_host((host.as_str(), 0)),
        )
        .await
        .map_err(|_| {
            Box::new(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("backfill: DNS resolution timed out for {host}"),
            )) as BoxError
        })?
        .map_err(|e| Box::new(e) as BoxError)?;
        resolved.collect()
    };
    vet_resolved_addrs(&host, addrs)
}

fn vet_resolved_addrs(host: &str, addrs: Vec<SocketAddr>) -> Result<reqwest::dns::Addrs, BoxError> {
    if addrs.is_empty() {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("backfill: resolve {host}: no addresses"),
        )) as BoxError);
    }

    for addr in &addrs {
        if is_blocked_dial_ip(addr.ip()) {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "backfill: refusing to dial {host}: resolves to blocked address {}",
                    addr.ip()
                ),
            )) as BoxError);
        }
    }

    Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
}

/// Redirect policy for the default direct-PDS fleet client:
/// - Caps redirects at [`BULK_MAX_REDIRECTS`] (5 hops).
/// - Requires `https` scheme.
/// - Rejects IP literals and private/local hostnames before the hop is followed
///   (DNS-resolved targets are additionally checked by [`GuardedResolver`]).
fn ssrf_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= BULK_MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        let url = attempt.url();
        if url.scheme() != "https" {
            return attempt.error("refusing non-HTTPS redirect");
        }
        let Some(host) = url.host_str() else {
            return attempt.error("redirect URL missing host");
        };
        let trimmed = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            if is_blocked_dial_ip(ip) {
                return attempt.error(format!("refusing redirect to blocked IP {ip}"));
            }
            return attempt.error("refusing redirect to IP literal");
        }
        if let Err(err) = validate_hostname(trimmed) {
            let msg = format!("refusing redirect to invalid host {trimmed}: {err}");
            return attempt.error(msg);
        }
        attempt.follow()
    })
}

/// Return the engine's default direct-PDS client builder:
/// - HTTPS-only against validated hostnames
/// - One shared fleet connection pool tuned via [`bulk_download_client_builder`]
/// - Strict SSRF protection: [`GuardedResolver`] + SSRF-checked redirect policy
///   + `no_proxy()` so nothing bypasses the guarded resolver
/// - XRPC retries disabled (`max_retries: 0` — the engine owns all retries)
/// - `getRepo` parks up to [`DEFAULT_RATE_LIMIT_MAX_WAIT`] (10m)
/// - 5% of each host's quota left unused ([`DEFAULT_RATE_LIMIT_RESERVE`]) for
///   other clients sharing the same IP address
///
/// Exported for consumers whose own builders must wrap the default (e.g., to
/// special-case a loopback dev PDS) without losing the hardening.
pub fn new_default_host_client_builder() -> HostClientBuilder {
    default_host_client_builder(DEFAULT_RATE_LIMIT_MAX_WAIT)
}

pub(crate) fn default_host_client_builder(rate_limit_max_wait: Duration) -> HostClientBuilder {
    let http_result = bulk_download_client_builder()
        .no_proxy()
        .dns_resolver(Arc::new(SharedGuardedResolver(Arc::new(
            GuardedResolver::new(),
        ))))
        .redirect(ssrf_redirect_policy())
        .build();

    let shared_http: Result<reqwest::Client, String> =
        http_result.map_err(|e| format!("backfill: build fleet HTTP client: {e}"));

    Arc::new(move |hostname: &str| {
        validate_hostname(hostname).map_err(|e| Box::new(e) as BoxError)?;
        let http = match &shared_http {
            Ok(client) => client.clone(),
            Err(msg) => {
                return Err(Box::new(std::io::Error::other(msg.clone())) as BoxError);
            }
        };
        let host_url = format!("https://{}", hostname.to_ascii_lowercase());
        let xc = XrpcClient::with_http_client(&host_url, http)
            .with_retry_policy(RetryPolicy {
                max_retries: 0,
                ..RetryPolicy::default()
            })
            .with_max_rate_limit_wait(rate_limit_max_wait)
            .with_rate_limit_reserve(DEFAULT_RATE_LIMIT_RESERVE);
        Ok(Arc::new(SyncClient::new(xc)))
    })
}
