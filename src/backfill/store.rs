//! Persistence trait for per-DID and per-host backfill state.

use async_trait::async_trait;

use crate::backfill::BackfillError;
use crate::backfill::state::{HostCursorState, HostInfo, StoreEntry};
use crate::repo::Commit;
use crate::sync::ListReposEntry;
use crate::syntax::Did;

/// Boxed error returned by consumer-implemented [`Store`] and
/// [`Handler`](super::Handler) traits.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Persists per-DID and per-host backfill state.
///
/// Implementations must be safe for concurrent calls (`Send + Sync`). The
/// engine serializes callbacks for a given DID and runs host callbacks
/// independently.
///
/// Enumeration callbacks take batches: the engine looks up and records a whole
/// `listRepos` or `listHosts` page per call rather than one entry at a time,
/// so a store backed by a remote database pays a constant number of round trips
/// per page. Batches are never empty, and no DID or hostname appears twice in
/// one call.
#[async_trait]
pub trait Store: Send + Sync {
    /// Report, for each DID, the current state and last-recorded `active` flag.
    ///
    /// Must return exactly one [`StoreEntry`] per DID, in order, with
    /// [`State::Unknown`](super::State::Unknown) (not an error) for a DID never
    /// seen.
    async fn lookup(&self, dids: &[Did]) -> Result<Vec<StoreEntry>, BoxError>;

    /// Called the first time the engine sees entries whose DIDs `lookup`
    /// reported as [`State::Unknown`](super::State::Unknown), all listed by
    /// `host`.
    ///
    /// Implementations must durably persist a row at
    /// [`State::Discovered`](super::State::Discovered) (recording
    /// `entry.active`) for every entry before returning. An error aborts the
    /// run.
    async fn on_discover(&self, host: &str, entries: &[ListReposEntry]) -> Result<(), BoxError>;

    /// Called with known DIDs whose `listRepos.active` value differs from the
    /// value the store last recorded.
    ///
    /// Implementations must durably persist each new `active` flag (without
    /// changing the lifecycle state) before returning. When one `listRepos`
    /// page both discovers and updates DIDs, `on_discover` runs first.
    async fn on_update(&self, host: &str, entries: &[ListReposEntry]) -> Result<(), BoxError>;

    /// Called when a DID's repo has been downloaded and
    /// [`Handler::handle_repo`](super::Handler::handle_repo) returned `Ok(())`.
    ///
    /// Implementations must durably persist
    /// [`State::Complete`](super::State::Complete) before returning.
    /// `commit.rev` is the rev to record as the backfill rev. `host` is the
    /// validated roster hostname used to enumerate and route the repo.
    async fn on_complete(&self, did: &Did, host: &str, commit: &Commit) -> Result<(), BoxError>;

    /// Called when the engine exhausts its retry budget for a DID within the
    /// current run.
    ///
    /// `attempts` is the total number of download attempts made (initial +
    /// retries). Implementations must durably persist
    /// [`State::Failed`](super::State::Failed) before returning.
    ///
    /// `State::Failed` is terminal for cursor purposes: the host's cursor
    /// advances past a failed DID.
    async fn on_fail(
        &self,
        did: &Did,
        host: &str,
        err: &BackfillError,
        attempts: usize,
    ) -> Result<(), BoxError>;

    /// Upsert relay metadata each time `listHosts` reports the hosts.
    async fn on_host(&self, hosts: &[HostInfo]) -> Result<(), BoxError>;

    /// Return, for each host, the last terminal batch cursor and whether a
    /// prior run fully enumerated it: exactly one [`HostCursorState`] per
    /// hostname, in order.
    async fn host_cursor(&self, hostnames: &[String]) -> Result<Vec<HostCursorState>, BoxError>;

    /// Persist a cursor only after every covered repo reached a terminal state.
    async fn save_host_cursor(&self, hostname: &str, cursor: &str) -> Result<(), BoxError>;

    /// Mark a host as fully enumerated with its last non-empty cursor.
    async fn on_host_drained(
        &self,
        hostname: &str,
        last_non_empty_cursor: &str,
    ) -> Result<(), BoxError>;

    /// Record that a host exhausted its attempt budget or hit the page limit.
    async fn on_host_exhausted(
        &self,
        hostname: &str,
        err: &BackfillError,
        attempts: usize,
    ) -> Result<(), BoxError>;
}
