//! Lifecycle state types for DIDs and hosts tracked by the backfill engine.

use std::fmt;

/// Per-DID lifecycle state tracked by the engine and persisted by [`Store`](super::Store).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum State {
    /// Implicit value of a DID that has never been recorded by the `Store`.
    /// Never written; returned by [`Store::lookup`](super::Store::lookup) when
    /// no row exists.
    #[default]
    Unknown,
    /// The engine has seen the DID via `listRepos` at least once and has not
    /// yet successfully downloaded its repo. Written via
    /// [`Store::on_discover`](super::Store::on_discover).
    Discovered,
    /// The engine downloaded the DID's repo and
    /// [`Handler::handle_repo`](super::Handler::handle_repo) returned `Ok(())`.
    /// Written via [`Store::on_complete`](super::Store::on_complete).
    Complete,
    /// The engine exhausted its retry budget for the DID within some prior
    /// `Run`. A subsequent `Run` that revisits the DID will re-enqueue it.
    /// Written via [`Store::on_fail`](super::Store::on_fail).
    Failed,
}

impl State {
    /// String representation matching `atmos/backfill`.
    pub fn as_str(self) -> &'static str {
        match self {
            State::Unknown => "",
            State::Discovered => "discovered",
            State::Complete => "complete",
            State::Failed => "failed",
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Per-DID record returned by [`Store::lookup`](super::Store::lookup).
///
/// Captures both the engine-tracked lifecycle state and the last
/// `listRepos.active` value the store recorded, so the engine can detect an
/// active-flip and emit [`Store::on_update`](super::Store::on_update) without
/// an extra round-trip.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StoreEntry {
    /// Lifecycle state. [`State::Unknown`] means no row exists.
    pub state: State,
    /// Last-recorded `entry.active` value. Ignored for [`State::Unknown`].
    pub active: bool,
}

/// Relay-observed metadata for one upstream PDS.
///
/// `relay_accounts` is a floor and must not be treated as the PDS's
/// authoritative repo count.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostInfo {
    pub hostname: String,
    pub relay_status: String,
    pub relay_accounts: i64,
    pub seq: i64,
}

/// Fleet-level lifecycle state for a host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostState {
    Pending,
    Running,
    Backoff,
    Drained,
    Exhausted,
}

impl HostState {
    /// String representation matching `atmos/backfill`.
    pub fn as_str(self) -> &'static str {
        match self {
            HostState::Pending => "pending",
            HostState::Running => "running",
            HostState::Backoff => "backoff",
            HostState::Drained => "drained",
            HostState::Exhausted => "exhausted",
        }
    }
}

impl fmt::Display for HostState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// [`Store::host_cursor`](super::Store::host_cursor)'s answer for one host.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostCursorState {
    /// Last terminal batch cursor.
    pub cursor: String,
    /// Whether a prior run fully enumerated the host.
    pub drained: bool,
}
