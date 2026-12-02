//! Fleet-wide AT Protocol repository enumeration and direct-PDS bulk backfill
//! engine.
//!
//! Modeled after `atmos/backfill`, this module drives multi-host repository
//! enumeration from an AT Protocol relay's `listHosts` roster and downloads
//! repositories directly from each PDS with fleet-wide concurrency bounds,
//! per-host worker pools, proactive per-`(host, nsid)` rate-limit parking with
//! quota reserve, SSRF-hardened shared HTTP connection pooling, and streaming
//! stall/throughput guards.
//!
//! # Lifecycle
//!
//! The engine assigns every DID it encounters to one of four [`State`] values,
//! persisted by a caller-supplied [`Store`]:
//!
//! ```text
//! Unknown ──on_discover──> Discovered ──on_complete──> Complete
//!                              │                          ▲
//!                              └──on_fail──> Failed ──────┘ (later Run)
//! ```
//!
//! On [`Engine::run`], the engine paginates `listHosts` on the relay, then runs
//! bounded, independent `listRepos` pipelines against each eligible PDS. It
//! dispatches `Discovered`/`Failed` active DIDs for direct `getRepo` download
//! and skips `Complete` or inactive DIDs. Fleet-wide download slots bound
//! aggregate I/O; per-host workers and backoff prevent one unhealthy PDS from
//! starving the rest of the roster. `run` proves termination with a final
//! `listHosts` pass; producer failures that exhaust their host budget are
//! reported via [`Store::on_host_exhausted`] without blocking healthy hosts.
//!
//! # Single-shot
//!
//! Engines are single-shot: a second [`Engine::run`] call returns
//! [`BackfillError::EngineAlreadyRan`]. Construct a new [`Engine`] for another
//! pass.

pub mod engine;
pub mod handler;
pub mod host;
pub mod options;
pub mod state;
pub mod store;

pub use engine::Engine;
pub use handler::{Handler, HandlerFn};
pub use host::{
    HostClientBuilder, HostnameError, is_blocked_dial_ip, new_default_host_client_builder,
    validate_hostname,
};
pub use options::{
    DEFAULT_BATCH_SIZE, DEFAULT_DOWNLOAD_TIMEOUT, DEFAULT_GLOBAL_DOWNLOADS,
    DEFAULT_HOST_BACKOFF_BASE, DEFAULT_HOST_BACKOFF_MAX, DEFAULT_HOST_MAX_ATTEMPTS,
    DEFAULT_HOST_WORKERS, DEFAULT_MAX_ACTIVE_HOSTS, DEFAULT_MAX_HOSTS, DEFAULT_MAX_PAGES_PER_HOST,
    DEFAULT_MAX_REPO_BYTES, DEFAULT_MAX_RETRIES, DEFAULT_RATE_LIMIT_MAX_WAIT,
    DEFAULT_RATE_LIMIT_RESERVE, DEFAULT_RETRY_BASE_DELAY, DEFAULT_RETRY_MAX_DELAY,
    DEFAULT_RETRY_RATE_LIMIT_MAX_ATTEMPTS, LIST_PAGE_LIMIT, OnDownloadSlotWaitCb, OnEntryErrorCb,
    OnErrorCb, OnHostStateCb, OnHostnameRejectedCb, OnProgressCb, OnRateLimitWaitCb,
    OnRosterCappedCb, Options, Stats,
};
pub use state::{HostCursorState, HostInfo, HostState, State, StoreEntry};
pub use store::{BoxError, Store};

use thiserror::Error;

/// Errors produced by the backfill engine.
#[derive(Debug, Error)]
pub enum BackfillError {
    /// Returned by a second call to [`Engine::run`]; engines are single-shot.
    #[error("backfill: Engine.run already invoked; engines are single-shot")]
    EngineAlreadyRan,

    /// Invalid configuration in [`Options`].
    #[error("backfill: invalid options: {0}")]
    InvalidOptions(String),

    /// A PDS enumeration exceeded [`Options::max_pages_per_host`].
    #[error("backfill: host listRepos page limit exceeded: {0}")]
    HostPageLimit(String),

    /// A `getRepo` CAR stream exceeded [`Options::max_repo_bytes`].
    #[error("backfill: repo exceeds max_repo_bytes")]
    RepoTooLarge,

    /// A single `getRepo` download exceeded [`Options::download_timeout`].
    #[error("backfill: repo download exceeded download_timeout: {0}")]
    DownloadTimeout(String),

    /// A streaming transfer stalled (idle timeout or below minimum throughput floor).
    #[error("backfill: repo transfer stalled: {0}")]
    TransferStalled(String),

    /// The CAR commit's DID did not match the requested DID.
    #[error("backfill: getRepo DID mismatch: requested {requested}, CAR commit is {actual}")]
    DidMismatch { requested: String, actual: String },

    /// Commit signature verification failed.
    #[error("backfill: commit verification failed: {0}")]
    Verification(String),

    /// The run was cancelled via its [`tokio_util::sync::CancellationToken`].
    #[error("backfill: cancelled")]
    Cancelled,

    /// A consumer [`Store`] callback returned an error.
    #[error("backfill: store {context}: {source}")]
    Store {
        context: String,
        #[source]
        source: BoxError,
    },

    /// `Store::on_complete` failed after `Handler::handle_repo` already succeeded.
    #[error("backfill: on_complete recording failed; handler already ran: {0}")]
    OnCompleteRecorded(String),

    /// A consumer [`Handler::handle_repo`] callback returned an error.
    #[error("backfill: handler error: {0}")]
    Handler(#[source] BoxError),

    /// Failed to construct a host client.
    #[error("backfill: build host client {host}: {source}")]
    HostClient {
        host: String,
        #[source]
        source: BoxError,
    },

    /// Cross-host DID claim resolved without a terminal state (internal retryable signal).
    #[error("backfill: cross-host claim resolved without a terminal state")]
    ClaimNotTerminal,

    /// Rate-limit retries exhausted.
    #[error("backfill: still rate limited after {attempts} attempts: {source}")]
    RateLimitExhausted {
        attempts: usize,
        #[source]
        source: Box<BackfillError>,
    },

    /// Repository parsing / completeness error.
    #[error("backfill: repo error: {0}")]
    Repo(#[from] crate::repo::RepoError),

    /// Sync client error.
    #[error("backfill: sync error: {0}")]
    Sync(#[from] crate::sync::SyncError),

    /// XRPC client error.
    #[error("backfill: XRPC error: {0}")]
    Xrpc(#[from] crate::xrpc::Error),
}

impl BackfillError {
    /// Whether this error is a 429 Too Many Requests response.
    pub fn is_rate_limited(&self) -> bool {
        match self {
            BackfillError::Xrpc(e) => e.is_rate_limited(),
            BackfillError::Sync(crate::sync::SyncError::Xrpc(e)) => e.is_rate_limited(),
            _ => false,
        }
    }

    /// Whether this error is transient and eligible for in-loop retry.
    pub fn is_transient(&self) -> bool {
        match self {
            BackfillError::Xrpc(e) => e.is_transient(),
            BackfillError::Sync(crate::sync::SyncError::Xrpc(e)) => e.is_transient(),
            BackfillError::TransferStalled(_) => true,
            // Truncated CAR streams (both mid-block CAR errors and
            // block-boundary truncations caught as missing MST or record blocks)
            // are transient network drops and should be retried.
            BackfillError::Repo(
                crate::repo::RepoError::MissingBlock(_)
                | crate::repo::RepoError::Mst(crate::mst::MstError::BlockNotFound(_))
                | crate::repo::RepoError::Car(_),
            ) => true,
            _ => false,
        }
    }

    /// Extract the server-directed wait duration from a rate-limit error, if any.
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        match self {
            BackfillError::Xrpc(e) => e.retry_after(),
            BackfillError::Sync(crate::sync::SyncError::Xrpc(e)) => e.retry_after(),
            _ => None,
        }
    }
}
