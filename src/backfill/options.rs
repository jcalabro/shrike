//! Configuration options, defaults, and progress statistics for the backfill engine.

use std::sync::Arc;
use std::time::Duration;

use crate::backfill::BackfillError;
use crate::backfill::handler::Handler;
use crate::backfill::host::HostClientBuilder;
use crate::backfill::state::{HostInfo, HostState};
use crate::backfill::store::Store;
use crate::identity::Directory;
use crate::sync::SyncClient;
use crate::syntax::Did;

/// Page size requested from `listHosts` and `listRepos`.
pub const LIST_PAGE_LIMIT: u32 = 1_000;
/// Default number of enumerated entries accumulated before a batch barrier and
/// `save_host_cursor` checkpoint.
pub const DEFAULT_BATCH_SIZE: usize = 5_000;
/// Default aggregate in-flight `getRepo` download slots across the entire fleet.
pub const DEFAULT_GLOBAL_DOWNLOADS: usize = 256;
/// Default per-host worker cap (`clamp(relay_accounts / 10_000, 1, host_workers)`).
pub const DEFAULT_HOST_WORKERS: usize = 32;
/// Default maximum simultaneous `listRepos` producer loops.
pub const DEFAULT_MAX_ACTIVE_HOSTS: usize = 512;
/// Default cap on examined entries from an untrusted relay's `listHosts` roster.
pub const DEFAULT_MAX_HOSTS: usize = 50_000;
/// Default cap on `listRepos` pages consumed from one PDS across all retries in a run.
pub const DEFAULT_MAX_PAGES_PER_HOST: usize = 10_000;
/// Default initial backoff between host-level producer retries.
pub const DEFAULT_HOST_BACKOFF_BASE: Duration = Duration::from_secs(60);
/// Default maximum backoff between host-level producer retries.
pub const DEFAULT_HOST_BACKOFF_MAX: Duration = Duration::from_secs(3_600);
/// Default attempt budget for a host's `listRepos` producer loop (and `listHosts`).
pub const DEFAULT_HOST_MAX_ATTEMPTS: usize = 8;
/// Default ordinary transient retry count per repo.
pub const DEFAULT_MAX_RETRIES: usize = 1;
/// Default rate-limit (429) retry count per repo.
pub const DEFAULT_RETRY_RATE_LIMIT_MAX_ATTEMPTS: usize = 3;
/// Default maximum wait for one server-directed rate-limit reset.
pub const DEFAULT_RATE_LIMIT_MAX_WAIT: Duration = Duration::from_secs(10 * 60);
/// Default fraction of each host's `RateLimit-Limit` left unused by the default
/// host clients so other clients behind the same IP keep headroom.
pub const DEFAULT_RATE_LIMIT_RESERVE: f64 = 0.05;
/// Default initial backoff for ordinary transient repo retries.
pub const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_secs(1);
/// Default maximum backoff for ordinary transient repo retries.
pub const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(30);
/// Default wall-clock timeout for a single `getRepo` download + parse + verify.
pub const DEFAULT_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Default maximum decoded `getRepo` CAR stream size (2 GiB).
pub const DEFAULT_MAX_REPO_BYTES: u64 = 2 << 30;

/// Callback invoked on per-DID download or store errors.
pub type OnErrorCb = Arc<dyn Fn(&Did, &BackfillError) + Send + Sync>;
/// Callback invoked after lifecycle progress changes.
pub type OnProgressCb = Arc<dyn Fn(Stats) + Send + Sync>;
/// Callback invoked on host lifecycle transitions.
pub type OnHostStateCb =
    Arc<dyn Fn(&HostInfo, HostState, usize, Option<&BackfillError>) + Send + Sync>;
/// Callback invoked when `listHosts` or `listRepos` skips a malformed entry.
pub type OnEntryErrorCb = Arc<dyn Fn(&crate::sync::SyncError) + Send + Sync>;
/// Callback invoked when the default hostname validator rejects a `listHosts` hostname.
pub type OnHostnameRejectedCb = Arc<dyn Fn(&str, &str) + Send + Sync>;
/// Callback invoked when `listHosts` hits [`Options::max_hosts`].
pub type OnRosterCappedCb = Arc<dyn Fn(usize) + Send + Sync>;
/// Callback invoked with how long a worker waited for a fleet-wide download slot.
pub type OnDownloadSlotWaitCb = Arc<dyn Fn(Duration) + Send + Sync>;
/// Callback invoked when a worker waits on a host's rate limit (pre-download park or 429).
pub type OnRateLimitWaitCb = Arc<dyn Fn(&str, Duration) + Send + Sync>;

/// Configures the multi-host backfill [`Engine`](super::Engine).
pub struct Options {
    /// Relay `listHosts` source. Required.
    pub relay: Arc<SyncClient>,

    /// Constructs a direct [`SyncClient`] for a validated `listHosts` hostname.
    ///
    /// `None` uses HTTPS, one fleet-wide connection pool, strict SSRF
    /// protection, disabled XRPC retries, `getRepo` parks up to
    /// `rate_limit_max_wait`, and 5% quota reserve. An injected builder is an
    /// explicit trust boundary and may support test-only host syntax such as
    /// ports.
    pub new_host_client: Option<HostClientBuilder>,

    /// Persistence layer for per-DID and per-host state. Required.
    pub store: Arc<dyn Store>,

    /// Consumer callback invoked for each downloaded repository. Required.
    pub handler: Arc<dyn Handler>,

    /// Bounds aggregate in-flight `getRepo` attempts. `None` = 256.
    pub global_downloads: Option<usize>,
    /// Caps workers per host (`clamp(relay_accounts / 10_000, 1, host_workers)`). `None` = 32.
    pub host_workers: Option<usize>,
    /// Bounds simultaneous `listRepos` producer loops. `None` = 512.
    pub max_active_hosts: Option<usize>,
    /// Bounds examined entries from the untrusted relay roster. `None` = 50,000.
    pub max_hosts: Option<usize>,
    /// Bounds `listRepos` pages consumed from one PDS across all retries in a run. `None` = 10,000.
    pub max_pages_per_host: Option<usize>,

    /// Initial backoff between host-level producer retries. `None` = 1m.
    pub host_backoff_base: Option<Duration>,
    /// Maximum backoff between host-level producer retries. `None` = 1h.
    pub host_backoff_max: Option<Duration>,
    /// Maximum attempts for a host's `listRepos` loop (and `listHosts`). `None` = 8.
    pub host_max_attempts: Option<usize>,

    /// Enumerate hosts and repos (`on_host`, `on_discover`, `on_update`) without
    /// downloading anything. Host cursors and drained state still advance.
    /// `None` = `false`.
    pub discover_only: Option<bool>,
    /// Whether to include hosts whose relay status is `"banned"`. `None` = `false`.
    pub include_banned_hosts: Option<bool>,

    pub on_error: Option<OnErrorCb>,
    pub on_progress: Option<OnProgressCb>,
    pub on_host_state: Option<OnHostStateCb>,
    pub on_entry_error: Option<OnEntryErrorCb>,
    pub on_hostname_rejected: Option<OnHostnameRejectedCb>,
    pub on_roster_capped: Option<OnRosterCappedCb>,
    pub on_download_slot_wait: Option<OnDownloadSlotWaitCb>,
    pub on_rate_limit_wait: Option<OnRateLimitWaitCb>,

    /// Bounds ordinary transient retries per repo. Together with
    /// `retry_rate_limit_max_attempts`, `max(max_retries, retry_rate_limit_max_attempts)`
    /// also bounds total retries across both failure classes. `None` = 1.
    pub max_retries: Option<usize>,
    /// Initial backoff delay for ordinary transient retries. `None` = 1s.
    pub retry_base_delay: Option<Duration>,
    /// Maximum backoff delay for ordinary transient retries. `None` = 30s.
    pub retry_max_delay: Option<Duration>,
    /// Bounds rate-limit (429) retries per repo. `None` = 3.
    pub retry_rate_limit_max_attempts: Option<usize>,
    /// Bounds one server-directed wait after a 429 (`RateLimit-Reset` or
    /// `Retry-After`). `None` = 10m.
    pub rate_limit_max_wait: Option<Duration>,
    /// Wall-clock timeout for one `getRepo` download + parse + verify.
    /// `Some(Duration::ZERO)` disables the per-download timeout. `None` = 5m.
    pub download_timeout: Option<Duration>,
    /// Bounds the CAR stream size retained for one `getRepo`. `None` = 2 GiB.
    pub max_repo_bytes: Option<u64>,
    /// Optional identity directory for commit signature verification.
    pub directory: Option<Arc<Directory>>,
    /// Verify each downloaded commit's signature using `directory`. `None` = `false`.
    pub verify_commits: Option<bool>,
    /// Number of enumerated repo entries per cursor-checkpoint batch. `None` = 5,000.
    pub batch_size: Option<usize>,
}

impl Options {
    /// Construct [`Options`] with the three required dependencies and all
    /// optional parameters set to `None` (built-in defaults).
    pub fn new(relay: Arc<SyncClient>, store: Arc<dyn Store>, handler: Arc<dyn Handler>) -> Self {
        Self {
            relay,
            new_host_client: None,
            store,
            handler,
            global_downloads: None,
            host_workers: None,
            max_active_hosts: None,
            max_hosts: None,
            max_pages_per_host: None,
            host_backoff_base: None,
            host_backoff_max: None,
            host_max_attempts: None,
            discover_only: None,
            include_banned_hosts: None,
            on_error: None,
            on_progress: None,
            on_host_state: None,
            on_entry_error: None,
            on_hostname_rejected: None,
            on_roster_capped: None,
            on_download_slot_wait: None,
            on_rate_limit_wait: None,
            max_retries: None,
            retry_base_delay: None,
            retry_max_delay: None,
            retry_rate_limit_max_attempts: None,
            rate_limit_max_wait: None,
            download_timeout: None,
            max_repo_bytes: None,
            directory: None,
            verify_commits: None,
            batch_size: None,
        }
    }
}

/// Point-in-time snapshot delivered after lifecycle changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub completed: i64,
    pub failed: i64,
    pub repos_enumerated: i64,
    pub active_hosts: i64,
    pub hosts_drained: i64,
    pub hosts_exhausted: i64,
}
