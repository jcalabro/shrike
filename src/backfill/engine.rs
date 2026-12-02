//! Multi-host backfill engine implementation.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use rand::Rng;
use tokio::sync::{Notify, Semaphore, mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::backfill::BackfillError;
use crate::backfill::host::{HostClientBuilder, default_host_client_builder, validate_hostname};
use crate::backfill::options::{
    DEFAULT_BATCH_SIZE, DEFAULT_DOWNLOAD_TIMEOUT, DEFAULT_GLOBAL_DOWNLOADS,
    DEFAULT_HOST_BACKOFF_BASE, DEFAULT_HOST_BACKOFF_MAX, DEFAULT_HOST_MAX_ATTEMPTS,
    DEFAULT_HOST_WORKERS, DEFAULT_MAX_ACTIVE_HOSTS, DEFAULT_MAX_HOSTS, DEFAULT_MAX_PAGES_PER_HOST,
    DEFAULT_MAX_REPO_BYTES, DEFAULT_MAX_RETRIES, DEFAULT_RATE_LIMIT_MAX_WAIT,
    DEFAULT_RETRY_BASE_DELAY, DEFAULT_RETRY_MAX_DELAY, DEFAULT_RETRY_RATE_LIMIT_MAX_ATTEMPTS,
    LIST_PAGE_LIMIT, Options, Stats,
};
use crate::backfill::state::{HostInfo, HostState, State, StoreEntry};
use crate::repo::{Commit, Repo};
use crate::sync::{ListReposEntry, SyncClient, SyncError, verify_commit_with_directory};
use crate::syntax::Did;
use crate::xrpc::MAX_SERVER_DIRECTED_DELAY;
use crate::xrpc::http::{BULK_IDLE_TIMEOUT, BULK_MIN_TRANSFER_BYTES, BULK_MIN_TRANSFER_WINDOW};

/// Enumerates a relay's host roster and runs independent direct-PDS
/// `listRepos` / `getRepo` pipelines behind fleet-wide concurrency controls.
pub struct Engine {
    inner: Arc<EngineInner>,
}

const LOCK_SHARDS: usize = 64;
/// CARs at or above this size are parsed via `tokio::task::spawn_blocking` so
/// large repositories do not stall async I/O worker threads.
const SPAWN_BLOCKING_CAR_THRESHOLD: usize = 256 * 1024;

#[inline]
fn did_shard(did: &Did) -> usize {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in did.as_str().as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    (h as usize) & (LOCK_SHARDS - 1)
}

struct EngineInner {
    opts: Options,
    started: AtomicBool,

    completed: AtomicI64,
    failed: AtomicI64,
    enumerated: AtomicI64,
    active_hosts: AtomicI64,
    hosts_drained: AtomicI64,
    hosts_exhausted: AtomicI64,
    progress_mu: Mutex<()>,

    claim_shards: [Mutex<HashMap<Did, Arc<DidClaim>>>; LOCK_SHARDS],
    did_locks: DidLocks,
}

/// In-run ownership record for a DID that appears on more than one host
/// (migration windows). The claiming host's worker resolves it after the DID's
/// terminal `Store` transition; other hosts listing the same DID must not
/// checkpoint a cursor past it until then.
struct DidClaim {
    tx: watch::Sender<Option<bool>>,
    rx: watch::Receiver<Option<bool>>,
}

impl DidClaim {
    fn new() -> Self {
        let (tx, rx) = watch::channel(None);
        Self { tx, rx }
    }
}

/// Sharded per-DID async lock table. Callers acquire locks in strict global
/// `(shard, did)` order so deadlock cycles are impossible, and only callers
/// naming the same DID contend. Uncontended locks allocate no `Notify` object.
struct DidLocks {
    shards: [Mutex<HashMap<Did, Option<Arc<Notify>>>>; LOCK_SHARDS],
}

impl Default for DidLocks {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }
    }
}

struct DidLockGuard<'a> {
    locks: &'a DidLocks,
    /// Held DIDs grouped in ascending shard order.
    held: Vec<(usize, Did)>,
}

impl Drop for DidLockGuard<'_> {
    fn drop(&mut self) {
        let mut idx = 0;
        while idx < self.held.len() {
            let shard = self.held[idx].0;
            let start = idx;
            while idx < self.held.len() && self.held[idx].0 == shard {
                idx += 1;
            }
            let mut to_notify = Vec::new();
            {
                let mut map = self.locks.shards[shard]
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                for (_, did) in &self.held[start..idx] {
                    if let Some(Some(notify)) = map.remove(did) {
                        to_notify.push(notify);
                    }
                }
            }
            for notify in to_notify {
                notify.notify_waiters();
            }
        }
    }
}

impl DidLocks {
    async fn lock_sorted<'a>(&'a self, dids: &[Did]) -> DidLockGuard<'a> {
        if dids.is_empty() {
            return DidLockGuard {
                locks: self,
                held: Vec::new(),
            };
        }
        if dids.len() == 1 {
            let did = &dids[0];
            let shard = did_shard(did);
            loop {
                let maybe_wait = {
                    let mut map = self.shards[shard]
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    match map.get_mut(did) {
                        None => {
                            map.insert(did.clone(), None);
                            None
                        }
                        Some(slot) => {
                            let notify =
                                Arc::clone(slot.get_or_insert_with(|| Arc::new(Notify::new())));
                            Some(notify.notified_owned())
                        }
                    }
                };
                match maybe_wait {
                    None => {
                        return DidLockGuard {
                            locks: self,
                            held: vec![(shard, did.clone())],
                        };
                    }
                    Some(notified) => notified.await,
                }
            }
        }

        // Order all DIDs by `(shard, did)` so every caller acquires shards and
        // keys in the exact same global order (deadlock-free) while locking
        // each shard mutex at most once per uncontended batch.
        let mut ordered: Vec<(usize, &Did)> = dids.iter().map(|d| (did_shard(d), d)).collect();
        ordered.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

        let mut held = Vec::with_capacity(ordered.len());
        let mut idx = 0;
        while idx < ordered.len() {
            let shard = ordered[idx].0;
            let mut end = idx + 1;
            while end < ordered.len() && ordered[end].0 == shard {
                end += 1;
            }
            let mut cur = idx;
            while cur < end {
                let maybe_wait = {
                    let mut map = self.shards[shard]
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let mut wait = None;
                    while cur < end {
                        let did = ordered[cur].1;
                        match map.get_mut(did) {
                            None => {
                                map.insert(did.clone(), None);
                                held.push((shard, did.clone()));
                                cur += 1;
                            }
                            Some(slot) => {
                                let notify =
                                    Arc::clone(slot.get_or_insert_with(|| Arc::new(Notify::new())));
                                wait = Some(notify.notified_owned());
                                break;
                            }
                        }
                    }
                    wait
                };
                if let Some(notified) = maybe_wait {
                    notified.await;
                }
            }
            idx = end;
        }
        DidLockGuard { locks: self, held }
    }
}

struct HostCandidate {
    info: HostInfo,
}

struct RepoJob {
    host: String,
    client: Option<Arc<SyncClient>>,
    entry: ListReposEntry,
    done: Option<oneshot::Sender<Result<(), BackfillError>>>,
    /// Set on the job that owns the DID for this run.
    claim: Option<Arc<DidClaim>>,
    /// Set instead of `claim` when another host's pipeline already owns the DID.
    wait: Option<Arc<DidClaim>>,
}

/// Error wrapper distinguishing fatal `Store` errors from retryable host/attempt errors.
enum AttemptErr {
    Fatal(BackfillError),
    Retryable(BackfillError),
    PageLimit(BackfillError),
    Cancelled,
}

impl Engine {
    /// Construct a new single-shot backfill engine.
    pub fn new(opts: Options) -> Self {
        Self {
            inner: Arc::new(EngineInner {
                opts,
                started: AtomicBool::new(false),
                completed: AtomicI64::new(0),
                failed: AtomicI64::new(0),
                enumerated: AtomicI64::new(0),
                active_hosts: AtomicI64::new(0),
                hosts_drained: AtomicI64::new(0),
                hosts_exhausted: AtomicI64::new(0),
                progress_mu: Mutex::new(()),
                claim_shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
                did_locks: DidLocks::default(),
            }),
        }
    }

    /// Return a point-in-time snapshot of engine statistics.
    pub fn stats(&self) -> Stats {
        self.inner.stats()
    }

    /// Execute the backfill run. Single-shot: a second call returns
    /// [`BackfillError::EngineAlreadyRan`].
    ///
    /// An `Ok(())` return means every eligible host observed by a final
    /// `listHosts` pass is either drained or explicitly exhausted, and every
    /// repo dispatched by a drained host reached a terminal `Store` transition.
    pub async fn run(&self, cancel: CancellationToken) -> Result<(), BackfillError> {
        if self
            .inner
            .started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(BackfillError::EngineAlreadyRan);
        }
        self.inner.validate()?;

        let global_slots = Arc::new(Semaphore::new(self.inner.global_download_count()));
        let builder: HostClientBuilder = match &self.inner.opts.new_host_client {
            Some(b) => Arc::clone(b),
            None => default_host_client_builder(self.inner.rate_limit_max_wait()),
        };

        let mut terminal: HashMap<String, HostState> = HashMap::new();
        loop {
            let hosts = self
                .inner
                .enumerate_hosts_with_retry(&cancel, &mut terminal)
                .await?;
            if hosts.is_empty() {
                return Ok(());
            }
            self.inner
                .run_fleet(&cancel, hosts, &mut terminal, &global_slots, &builder)
                .await?;
            // Re-list unconditionally. This closes the new-host race and proves
            // termination for the fleet observed above.
        }
    }
}

impl EngineInner {
    fn validate(&self) -> Result<(), BackfillError> {
        if self.opts.verify_commits.unwrap_or(false) && self.opts.directory.is_none() {
            return Err(BackfillError::InvalidOptions(
                "directory is required when verify_commits is set".into(),
            ));
        }
        for (name, value) in [
            ("global_downloads", self.global_download_count()),
            ("host_workers", self.host_worker_limit()),
            ("max_active_hosts", self.max_active_hosts()),
            ("max_hosts", self.max_hosts()),
            ("host_max_attempts", self.host_max_attempts()),
            ("max_pages_per_host", self.max_pages_per_host()),
            ("batch_size", self.batch_size()),
        ] {
            if value == 0 {
                return Err(BackfillError::InvalidOptions(format!(
                    "{name} must be positive"
                )));
            }
        }
        if self.max_repo_bytes() == 0 {
            return Err(BackfillError::InvalidOptions(
                "max_repo_bytes must be positive".into(),
            ));
        }
        Ok(())
    }

    async fn enumerate_hosts_with_retry(
        &self,
        cancel: &CancellationToken,
        terminal: &mut HashMap<String, HostState>,
    ) -> Result<Vec<HostCandidate>, BackfillError> {
        let max_attempts = self.host_max_attempts();
        let mut last_err: Option<BackfillError> = None;
        for attempt in 1..=max_attempts {
            match self.enumerate_hosts(cancel, terminal).await {
                Ok(hosts) => return Ok(hosts),
                Err(err) => {
                    if cancel.is_cancelled() || matches!(err, BackfillError::Cancelled) {
                        return Err(BackfillError::Cancelled);
                    }
                    if !err.is_transient() || attempt == max_attempts {
                        return Err(err);
                    }
                    let delay = if err.is_rate_limited() {
                        rate_limit_delay(
                            &err,
                            self.host_backoff_base(),
                            attempt,
                            self.rate_limit_max_wait(),
                        )
                    } else {
                        backoff_delay(
                            self.host_backoff_base(),
                            self.host_backoff_max(),
                            attempt - 1,
                        )
                    };
                    last_err = Some(err);
                    sleep_cancellable(cancel, delay).await?;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| BackfillError::InvalidOptions("no attempts run".into())))
    }

    async fn enumerate_hosts(
        &self,
        cancel: &CancellationToken,
        terminal: &mut HashMap<String, HostState>,
    ) -> Result<Vec<HostCandidate>, BackfillError> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut hosts: Vec<HostCandidate> = Vec::new();
        let mut examined: usize = 0;

        let mut pager = self.opts.relay.list_hosts_pages(LIST_PAGE_LIMIT, "");
        loop {
            if cancel.is_cancelled() {
                return Err(BackfillError::Cancelled);
            }
            let next_item = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(BackfillError::Cancelled),
                item = pager.next() => item,
            };
            let Some(item) = next_item else {
                break;
            };
            let page = match item {
                Ok(page) => page,
                Err(err @ SyncError::ListEntry(_)) => {
                    self.notify_entry_error(&err);
                    continue;
                }
                Err(err) => return Err(BackfillError::Sync(err)),
            };

            let mut infos = Vec::with_capacity(page.entries.len());
            let mut capped = false;
            for entry in page.entries {
                // Count every examined entry before dedup/validation so a
                // hostile relay cannot bypass max_hosts with duplicates or junk.
                if examined >= self.max_hosts() {
                    capped = true;
                    break;
                }
                examined += 1;
                let hostname = entry.hostname.to_ascii_lowercase();
                if seen.contains(&hostname) {
                    continue;
                }
                if self.opts.new_host_client.is_none()
                    && let Err(err) = validate_hostname(&hostname)
                {
                    if let Some(cb) = &self.opts.on_hostname_rejected {
                        cb(&entry.hostname, &err.0);
                    }
                    continue;
                }
                seen.insert(hostname.clone());
                infos.push(HostInfo {
                    hostname,
                    relay_status: entry.status,
                    relay_accounts: entry.account_count,
                    seq: entry.seq,
                });
            }

            self.record_hosts(infos, terminal, &mut hosts).await?;
            if capped {
                if let Some(cb) = &self.opts.on_roster_capped {
                    cb(self.max_hosts());
                }
                break;
            }
        }

        if cancel.is_cancelled() {
            return Err(BackfillError::Cancelled);
        }

        hosts.sort_by(|a, b| {
            b.info
                .relay_accounts
                .cmp(&a.info.relay_accounts)
                .then_with(|| a.info.hostname.cmp(&b.info.hostname))
        });
        Ok(hosts)
    }

    async fn record_hosts(
        &self,
        infos: Vec<HostInfo>,
        terminal: &mut HashMap<String, HostState>,
        hosts: &mut Vec<HostCandidate>,
    ) -> Result<(), BackfillError> {
        if infos.is_empty() {
            return Ok(());
        }
        self.opts
            .store
            .on_host(&infos)
            .await
            .map_err(|source| BackfillError::Store {
                context: format!("on_host ({} hosts)", infos.len()),
                source,
            })?;

        let open: Vec<HostInfo> = infos
            .into_iter()
            .filter(|info| !terminal.contains_key(&info.hostname))
            .collect();
        if open.is_empty() {
            return Ok(());
        }
        let names: Vec<String> = open.iter().map(|i| i.hostname.clone()).collect();
        let states = self
            .opts
            .store
            .host_cursor(&names)
            .await
            .map_err(|source| BackfillError::Store {
                context: format!("host_cursor ({} hosts)", names.len()),
                source,
            })?;
        if states.len() != names.len() {
            return Err(BackfillError::Store {
                context: format!(
                    "host_cursor returned {} states for {} hosts",
                    states.len(),
                    names.len()
                ),
                source: Box::new(std::io::Error::other("short host_cursor response")),
            });
        }
        let include_banned = self.opts.include_banned_hosts.unwrap_or(false);
        for (info, state) in open.into_iter().zip(states) {
            if state.drained {
                terminal.insert(info.hostname, HostState::Drained);
                continue;
            }
            if info.relay_status == "banned" && !include_banned {
                continue;
            }
            hosts.push(HostCandidate { info });
        }
        Ok(())
    }

    async fn run_fleet(
        self: &Arc<Self>,
        cancel: &CancellationToken,
        hosts: Vec<HostCandidate>,
        terminal: &mut HashMap<String, HostState>,
        global_slots: &Arc<Semaphore>,
        builder: &HostClientBuilder,
    ) -> Result<(), BackfillError> {
        let run_cancel = cancel.child_token();
        let active = Arc::new(Semaphore::new(self.max_active_hosts()));
        let terminal_updates: Arc<Mutex<Vec<(String, HostState)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let errs: Arc<Mutex<Vec<BackfillError>>> = Arc::new(Mutex::new(Vec::new()));

        let mut handles = Vec::with_capacity(hosts.len());
        for host in hosts {
            let engine = Arc::clone(self);
            let run_cancel = run_cancel.clone();
            let active = Arc::clone(&active);
            let global_slots = Arc::clone(global_slots);
            let builder = Arc::clone(builder);
            let terminal_updates = Arc::clone(&terminal_updates);
            let errs = Arc::clone(&errs);

            handles.push(tokio::spawn(async move {
                match engine
                    .run_host_manager(
                        &run_cancel,
                        &active,
                        &global_slots,
                        &builder,
                        host.info.clone(),
                    )
                    .await
                {
                    Ok(state) => {
                        terminal_updates
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push((host.info.hostname, state));
                    }
                    Err(err) => {
                        errs.lock().unwrap_or_else(|e| e.into_inner()).push(err);
                        run_cancel.cancel();
                    }
                }
            }));
        }

        for handle in handles {
            let _ = handle.await;
        }

        for (hostname, state) in terminal_updates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            terminal.insert(hostname, state);
        }

        let mut cancellation_err: Option<BackfillError> = None;
        for err in errs.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            if !matches!(err, BackfillError::Cancelled) {
                return Err(err);
            }
            if cancellation_err.is_none() {
                cancellation_err = Some(err);
            }
        }
        if cancel.is_cancelled() {
            return Err(BackfillError::Cancelled);
        }
        if let Some(err) = cancellation_err {
            return Err(err);
        }
        Ok(())
    }

    async fn run_host_manager(
        self: &Arc<Self>,
        cancel: &CancellationToken,
        active: &Arc<Semaphore>,
        global_slots: &Arc<Semaphore>,
        builder: &HostClientBuilder,
        host: HostInfo,
    ) -> Result<HostState, BackfillError> {
        let mut client: Option<Arc<SyncClient>> = None;
        let mut last_err: Option<BackfillError> = None;
        let mut pages_remaining = self.max_pages_per_host();
        let max_attempts = self.host_max_attempts();

        for attempt in 1..=max_attempts {
            self.notify_host_state(&host, HostState::Pending, attempt, None);
            if client.is_none() {
                match builder(&host.hostname) {
                    Ok(c) => client = Some(c),
                    Err(source) => {
                        last_err = Some(BackfillError::HostClient {
                            host: host.hostname.clone(),
                            source,
                        });
                    }
                }
            }

            if let Some(host_client) = &client {
                let permit = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(BackfillError::Cancelled),
                    res = active.acquire() => {
                        res.map_err(|_| BackfillError::Cancelled)?
                    }
                };
                self.active_hosts.fetch_add(1, Ordering::Relaxed);
                self.notify_host_state(&host, HostState::Running, attempt, None);

                let attempt_res = self
                    .run_host_attempt(
                        cancel,
                        &host,
                        host_client,
                        global_slots,
                        &mut pages_remaining,
                    )
                    .await;

                drop(permit);
                self.active_hosts.fetch_sub(1, Ordering::Relaxed);

                match attempt_res {
                    Ok(last_non_empty) => {
                        self.opts
                            .store
                            .on_host_drained(&host.hostname, &last_non_empty)
                            .await
                            .map_err(|source| BackfillError::Store {
                                context: format!("on_host_drained {}", host.hostname),
                                source,
                            })?;
                        self.hosts_drained.fetch_add(1, Ordering::Relaxed);
                        self.notify_host_state(&host, HostState::Drained, attempt, None);
                        return Ok(HostState::Drained);
                    }
                    Err(AttemptErr::Cancelled) => return Err(BackfillError::Cancelled),
                    Err(AttemptErr::Fatal(err)) => return Err(err),
                    Err(AttemptErr::PageLimit(err)) => {
                        return self.exhaust_host(&host, err, attempt).await;
                    }
                    Err(AttemptErr::Retryable(err)) => {
                        if cancel.is_cancelled() {
                            return Err(BackfillError::Cancelled);
                        }
                        last_err = Some(err);
                    }
                }
            }

            if attempt == max_attempts {
                break;
            }
            self.notify_host_state(&host, HostState::Backoff, attempt, last_err.as_ref());
            let delay = backoff_delay(
                self.host_backoff_base(),
                self.host_backoff_max(),
                attempt - 1,
            );
            sleep_cancellable(cancel, delay).await?;
        }

        let cause = last_err.unwrap_or_else(|| {
            BackfillError::Sync(SyncError::Sync(format!(
                "host {} exhausted without error",
                host.hostname
            )))
        });
        self.exhaust_host(&host, cause, max_attempts).await
    }

    async fn exhaust_host(
        &self,
        host: &HostInfo,
        cause: BackfillError,
        attempts: usize,
    ) -> Result<HostState, BackfillError> {
        self.opts
            .store
            .on_host_exhausted(&host.hostname, &cause, attempts)
            .await
            .map_err(|source| BackfillError::Store {
                context: format!("on_host_exhausted {}", host.hostname),
                source,
            })?;
        self.hosts_exhausted.fetch_add(1, Ordering::Relaxed);
        self.notify_host_state(host, HostState::Exhausted, attempts, Some(&cause));
        Ok(HostState::Exhausted)
    }

    async fn run_host_attempt(
        self: &Arc<Self>,
        cancel: &CancellationToken,
        host: &HostInfo,
        client: &Arc<SyncClient>,
        global_slots: &Arc<Semaphore>,
        pages_remaining: &mut usize,
    ) -> Result<String, AttemptErr> {
        if *pages_remaining == 0 {
            return Err(AttemptErr::PageLimit(BackfillError::HostPageLimit(
                format!("host {}", host.hostname),
            )));
        }
        let states = self
            .opts
            .store
            .host_cursor(std::slice::from_ref(&host.hostname))
            .await
            .map_err(|source| {
                AttemptErr::Fatal(BackfillError::Store {
                    context: format!("host_cursor {}", host.hostname),
                    source,
                })
            })?;
        if states.len() != 1 {
            return Err(AttemptErr::Fatal(BackfillError::Store {
                context: format!("host_cursor returned {} states for 1 host", states.len()),
                source: Box::new(std::io::Error::other("short host_cursor response")),
            }));
        }
        let start_cursor = states[0].cursor.clone();

        let workers = self.worker_count(host.relay_accounts);
        let (tx, rx) = mpsc::channel::<RepoJob>(workers * 2);
        let shared_rx = Arc::new(tokio::sync::Mutex::new(rx));
        let mut worker_handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let engine = Arc::clone(self);
            let cancel = cancel.clone();
            let shared_rx = Arc::clone(&shared_rx);
            let global_slots = Arc::clone(global_slots);
            worker_handles.push(tokio::spawn(async move {
                engine.worker_loop(&cancel, shared_rx, &global_slots).await;
            }));
        }

        let result = self
            .run_host_attempt_body(cancel, host, client, &tx, &start_cursor, pages_remaining)
            .await;

        // Close jobs channel and wait for all workers to drain before returning.
        drop(tx);
        for handle in worker_handles {
            let _ = handle.await;
        }
        result
    }

    async fn run_host_attempt_body(
        &self,
        cancel: &CancellationToken,
        host: &HostInfo,
        client: &Arc<SyncClient>,
        jobs_tx: &mpsc::Sender<RepoJob>,
        start_cursor: &str,
        pages_remaining: &mut usize,
    ) -> Result<String, AttemptErr> {
        let mut batch: Vec<RepoJob> = Vec::with_capacity(self.batch_size());
        let mut batch_entries: usize = 0;
        let mut batch_cursor = String::new();
        let mut last_non_empty = start_cursor.to_owned();

        let mut pager = client.list_repos_pages(LIST_PAGE_LIMIT, start_cursor);
        loop {
            if cancel.is_cancelled() {
                self.release_claims(&batch).await;
                return Err(AttemptErr::Cancelled);
            }
            let next_item = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    self.release_claims(&batch).await;
                    return Err(AttemptErr::Cancelled);
                }
                item = pager.next() => item,
            };
            let Some(item) = next_item else {
                break;
            };
            let page = match item {
                Ok(page) => page,
                Err(err @ SyncError::ListEntry(_)) => {
                    self.notify_entry_error(&err);
                    continue;
                }
                Err(err) => {
                    self.release_claims(&batch).await;
                    return Err(AttemptErr::Retryable(BackfillError::Sync(err)));
                }
            };

            *pages_remaining = pages_remaining.saturating_sub(1);
            batch_entries += page.entries.len();
            batch_cursor = page.next_cursor.clone();
            if !page.next_cursor.is_empty() {
                last_non_empty = page.next_cursor.clone();
            }
            self.enumerated
                .fetch_add(page.entries.len() as i64, Ordering::Relaxed);

            let page_jobs = match self
                .reconcile_page(&host.hostname, client, &page.entries)
                .await
            {
                Ok(jobs) => jobs,
                Err(err) => {
                    self.release_claims(&batch).await;
                    return Err(AttemptErr::Fatal(err));
                }
            };
            batch.extend(page_jobs);

            if batch_entries >= self.batch_size() {
                let to_dispatch = std::mem::take(&mut batch);
                if let Err(err) = self
                    .finish_batch(cancel, jobs_tx, to_dispatch, &host.hostname, &batch_cursor)
                    .await
                {
                    return Err(classify_batch_err(err));
                }
                batch_entries = 0;
                batch_cursor.clear();
            }

            if *pages_remaining == 0 && !page.next_cursor.is_empty() {
                self.release_claims(&batch).await;
                return Err(AttemptErr::PageLimit(BackfillError::HostPageLimit(
                    format!(
                        "host {} exceeded {} pages",
                        host.hostname,
                        self.max_pages_per_host()
                    ),
                )));
            }
        }

        if cancel.is_cancelled() {
            self.release_claims(&batch).await;
            return Err(AttemptErr::Cancelled);
        }

        if batch_entries > 0 {
            let to_dispatch = std::mem::take(&mut batch);
            if let Err(err) = self
                .finish_batch(cancel, jobs_tx, to_dispatch, &host.hostname, &batch_cursor)
                .await
            {
                return Err(classify_batch_err(err));
            }
        }

        Ok(last_non_empty)
    }

    async fn reconcile_page(
        &self,
        host: &str,
        client: &Arc<SyncClient>,
        mut entries: &[ListReposEntry],
    ) -> Result<Vec<RepoJob>, BackfillError> {
        let mut jobs = Vec::new();
        while !entries.is_empty() {
            // Split at repeated DIDs so the second sighting reconciles against
            // the first one's durable Store result.
            let n = distinct_prefix(entries);
            match self.reconcile(host, client, &entries[..n]).await {
                Ok(chunk) => jobs.extend(chunk),
                Err(err) => {
                    self.release_claims(&jobs).await;
                    return Err(err);
                }
            }
            entries = &entries[n..];
        }
        Ok(jobs)
    }

    async fn reconcile(
        &self,
        host: &str,
        client: &Arc<SyncClient>,
        entries: &[ListReposEntry],
    ) -> Result<Vec<RepoJob>, BackfillError> {
        let dids: Vec<Did> = entries.iter().map(|e| e.did.clone()).collect();
        let _guard = self.did_locks.lock_sorted(&dids).await;

        let recs = self
            .opts
            .store
            .lookup(&dids)
            .await
            .map_err(|source| BackfillError::Store {
                context: format!("lookup ({} dids)", dids.len()),
                source,
            })?;
        if recs.len() != dids.len() {
            return Err(BackfillError::Store {
                context: format!(
                    "lookup returned {} entries for {} dids",
                    recs.len(),
                    dids.len()
                ),
                source: Box::new(std::io::Error::other("short lookup response")),
            });
        }

        let mut discovered = Vec::new();
        let mut updated = Vec::new();
        for (entry, rec) in entries.iter().zip(recs.iter()) {
            if rec.state == State::Unknown {
                discovered.push(entry.clone());
            } else if rec.active != entry.active {
                updated.push(entry.clone());
            }
        }
        if !discovered.is_empty() {
            self.opts
                .store
                .on_discover(host, &discovered)
                .await
                .map_err(|source| BackfillError::Store {
                    context: format!("on_discover ({} dids)", discovered.len()),
                    source,
                })?;
        }
        if !updated.is_empty() {
            self.opts
                .store
                .on_update(host, &updated)
                .await
                .map_err(|source| BackfillError::Store {
                    context: format!("on_update ({} dids)", updated.len()),
                    source,
                })?;
        }

        let mut jobs = Vec::new();
        for (entry, rec) in entries.iter().zip(recs.iter()) {
            if self.dispatchable(entry, *rec) {
                let mut claims = self.claim_shards[did_shard(&entry.did)]
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                jobs.push(claim_locked(&mut claims, host, client, entry));
            }
        }
        Ok(jobs)
    }

    fn dispatchable(&self, entry: &ListReposEntry, rec: StoreEntry) -> bool {
        !self.opts.discover_only.unwrap_or(false) && entry.active && rec.state != State::Complete
    }

    async fn finish_batch(
        &self,
        cancel: &CancellationToken,
        jobs_tx: &mpsc::Sender<RepoJob>,
        batch: Vec<RepoJob>,
        host: &str,
        cursor: &str,
    ) -> Result<(), BackfillError> {
        self.dispatch_batch(cancel, jobs_tx, batch).await?;
        self.opts
            .store
            .save_host_cursor(host, cursor)
            .await
            .map_err(|source| BackfillError::Store {
                context: format!("save_host_cursor {host}"),
                source,
            })
    }

    async fn dispatch_batch(
        &self,
        cancel: &CancellationToken,
        jobs_tx: &mpsc::Sender<RepoJob>,
        batch: Vec<RepoJob>,
    ) -> Result<(), BackfillError> {
        let mut receivers = Vec::with_capacity(batch.len());
        let mut waits: Vec<Arc<DidClaim>> = Vec::new();
        let mut iter = batch.into_iter();

        while let Some(mut job) = iter.next() {
            if let Some(wait_claim) = job.wait.take() {
                waits.push(wait_claim);
                continue;
            }
            let (done_tx, done_rx) = oneshot::channel();
            job.done = Some(done_tx);

            let permit = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    // Release this unsent job + remaining unsent jobs.
                    self.resolve_claim(&job.entry.did, job.claim.as_ref(), false).await;
                    let rest: Vec<RepoJob> = iter.collect();
                    self.release_claims(&rest).await;
                    for rx in receivers {
                        let _ = rx.await;
                    }
                    return Err(BackfillError::Cancelled);
                }
                res = jobs_tx.reserve() => match res {
                    Ok(permit) => permit,
                    Err(_) => {
                        self.resolve_claim(&job.entry.did, job.claim.as_ref(), false).await;
                        let rest: Vec<RepoJob> = iter.collect();
                        self.release_claims(&rest).await;
                        return Err(BackfillError::Cancelled);
                    }
                },
            };
            permit.send(job);
            receivers.push(done_rx);
        }

        for rx in receivers {
            let outcome = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(BackfillError::Cancelled),
                res = rx => res,
            };
            match outcome {
                Ok(Ok(())) => {}
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err(BackfillError::Cancelled),
            }
        }

        // Cross-host claims last: the cursor this barrier gates covers DIDs
        // owned by another host's pipeline, so it must not be saved until each
        // reached a terminal Store transition too.
        for claim in waits {
            await_claim(cancel, &claim).await?;
        }
        Ok(())
    }

    async fn worker_loop(
        &self,
        cancel: &CancellationToken,
        shared_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<RepoJob>>>,
        global_slots: &Arc<Semaphore>,
    ) {
        loop {
            let maybe_job = {
                let mut rx = shared_rx.lock().await;
                rx.recv().await
            };
            let Some(mut job) = maybe_job else {
                break;
            };
            let done_tx = job.done.take();
            if cancel.is_cancelled() {
                self.resolve_claim(&job.entry.did, job.claim.as_ref(), false)
                    .await;
                if let Some(tx) = done_tx {
                    let _ = tx.send(Err(BackfillError::Cancelled));
                }
                continue;
            }
            let res = self.process_repo(cancel, &job, global_slots).await;
            self.resolve_claim(&job.entry.did, job.claim.as_ref(), res.is_ok())
                .await;
            if let Some(tx) = done_tx {
                let _ = tx.send(res);
            }
        }
    }

    async fn resolve_claim(&self, did: &Did, claim: Option<&Arc<DidClaim>>, terminal: bool) {
        let Some(claim) = claim else {
            return;
        };
        let _guard = self.did_locks.lock_sorted(std::slice::from_ref(did)).await;
        let _ = claim.tx.send(Some(terminal));
        let mut claims = self.claim_shards[did_shard(did)]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = claims.get(did)
            && Arc::ptr_eq(existing, claim)
        {
            claims.remove(did);
        }
    }

    async fn release_claims(&self, jobs: &[RepoJob]) {
        for job in jobs {
            self.resolve_claim(&job.entry.did, job.claim.as_ref(), false)
                .await;
        }
    }

    async fn process_repo(
        &self,
        cancel: &CancellationToken,
        job: &RepoJob,
        global_slots: &Arc<Semaphore>,
    ) -> Result<(), BackfillError> {
        let max_retries = self.opts.max_retries.unwrap_or(DEFAULT_MAX_RETRIES);
        let rl_max_attempts = self
            .opts
            .retry_rate_limit_max_attempts
            .unwrap_or(DEFAULT_RETRY_RATE_LIMIT_MAX_ATTEMPTS);
        let total_retry_limit = max_retries.max(rl_max_attempts);
        let base_delay = self
            .opts
            .retry_base_delay
            .unwrap_or(DEFAULT_RETRY_BASE_DELAY);
        let max_delay = self.opts.retry_max_delay.unwrap_or(DEFAULT_RETRY_MAX_DELAY);

        let mut transient_attempt: usize = 0;
        let mut rl_attempt: usize = 0;
        let mut retries: usize = 0;
        let mut attempts: usize = 0;

        loop {
            let res = self.try_repo(cancel, job, global_slots).await;
            attempts += 1;
            match res {
                Ok(()) => return Ok(()),
                Err(err) => {
                    if cancel.is_cancelled() || matches!(err, BackfillError::Cancelled) {
                        return Err(BackfillError::Cancelled);
                    }
                    if matches!(err, BackfillError::OnCompleteRecorded(_)) {
                        return Err(err);
                    }
                    if matches!(err, BackfillError::DownloadTimeout(_)) {
                        return self
                            .record_fail(&job.entry.did, &job.host, &err, attempts)
                            .await;
                    }
                    let rate_limited = err.is_rate_limited();
                    let delay = if rate_limited {
                        if rl_attempt >= rl_max_attempts || retries >= total_retry_limit {
                            let exhausted = BackfillError::RateLimitExhausted {
                                attempts: rl_attempt + 1,
                                source: Box::new(err),
                            };
                            return self
                                .record_fail(&job.entry.did, &job.host, &exhausted, attempts)
                                .await;
                        }
                        rl_attempt += 1;
                        rate_limit_delay(&err, base_delay, rl_attempt, self.rate_limit_max_wait())
                    } else {
                        if !err.is_transient()
                            || transient_attempt >= max_retries
                            || retries >= total_retry_limit
                        {
                            return self
                                .record_fail(&job.entry.did, &job.host, &err, attempts)
                                .await;
                        }
                        let d = backoff_delay(base_delay, max_delay, transient_attempt);
                        transient_attempt += 1;
                        d
                    };
                    retries += 1;
                    sleep_cancellable(cancel, delay).await?;
                    if rate_limited {
                        self.notify_rate_limit_wait(&job.host, delay);
                    }
                }
            }
        }
    }

    async fn try_repo(
        &self,
        cancel: &CancellationToken,
        job: &RepoJob,
        global_slots: &Arc<Semaphore>,
    ) -> Result<(), BackfillError> {
        let Some(client) = &job.client else {
            return Err(BackfillError::InvalidOptions(
                "missing host client for repo job".into(),
            ));
        };
        let permit = self
            .acquire_download_slot(cancel, &job.host, client, global_slots)
            .await?;
        let dl_res = self.download(cancel, client, &job.entry.did, permit).await;
        let (rp, commit, _response_host) = dl_res?;

        self.opts
            .handler
            .handle_repo(&job.entry.did, &rp, &commit)
            .await
            .map_err(BackfillError::Handler)?;

        if let Err(source) = self
            .opts
            .store
            .on_complete(&job.entry.did, &job.host, &commit)
            .await
        {
            let store_err = BackfillError::Store {
                context: "on_complete".into(),
                source,
            };
            if let Some(cb) = &self.opts.on_error {
                cb(&job.entry.did, &store_err);
            }
            return Err(BackfillError::OnCompleteRecorded(store_err.to_string()));
        }
        self.notify_complete();
        Ok(())
    }

    /// Take a fleet-wide download slot once `client` no longer has `getRepo`
    /// parked. A parked host waits holding no slot so a few rate-limited hosts
    /// cannot starve the rest of the fleet.
    async fn acquire_download_slot<'a>(
        &self,
        cancel: &CancellationToken,
        host: &str,
        client: &SyncClient,
        global_slots: &'a Arc<Semaphore>,
    ) -> Result<tokio::sync::SemaphorePermit<'a>, BackfillError> {
        let mut slot_wait = Duration::ZERO;
        loop {
            let waited = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(BackfillError::Cancelled),
                w = client.wait_get_repo_rate_limit() => w,
            };
            if !waited.is_zero() {
                self.notify_rate_limit_wait(host, waited);
            }

            let started = Instant::now();
            let permit = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(BackfillError::Cancelled),
                res = global_slots.acquire() => {
                    res.map_err(|_| BackfillError::Cancelled)?
                }
            };
            slot_wait += started.elapsed();

            if client.get_repo_rate_limited_remaining().is_none() {
                if let Some(cb) = &self.opts.on_download_slot_wait {
                    cb(slot_wait);
                }
                return Ok(permit);
            }
            // Another worker parked the host while we were waiting for a slot;
            // release the slot and wait out the park.
            drop(permit);
        }
    }

    async fn download(
        &self,
        cancel: &CancellationToken,
        client: &SyncClient,
        did: &Did,
        permit: tokio::sync::SemaphorePermit<'_>,
    ) -> Result<(Repo, Commit, String), BackfillError> {
        let timeout = self.download_timeout();
        if timeout.is_zero() {
            return self.download_inner(cancel, client, did, permit).await;
        }
        match tokio::time::timeout(timeout, self.download_inner(cancel, client, did, permit)).await
        {
            Ok(res) => res,
            Err(_) => {
                if cancel.is_cancelled() {
                    Err(BackfillError::Cancelled)
                } else {
                    Err(BackfillError::DownloadTimeout(format!(
                        "exceeded {timeout:?}"
                    )))
                }
            }
        }
    }

    async fn download_inner(
        &self,
        cancel: &CancellationToken,
        client: &SyncClient,
        did: &Did,
        permit: tokio::sync::SemaphorePermit<'_>,
    ) -> Result<(Repo, Commit, String), BackfillError> {
        let (mut stream, host) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(BackfillError::Cancelled),
            res = client.get_repo_car_stream_with_host(did, None) => res?,
        };

        let max_bytes = self.max_repo_bytes();
        let mut car_buf = Vec::new();
        let mut rate_monitor =
            TransferRateMonitor::new(BULK_MIN_TRANSFER_BYTES, BULK_MIN_TRANSFER_WINDOW);

        loop {
            let chunk_opt = tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(BackfillError::Cancelled),
                res = tokio::time::timeout(BULK_IDLE_TIMEOUT, stream.next()) => {
                    match res {
                        Ok(item) => item,
                        Err(_) => {
                            return Err(BackfillError::TransferStalled(format!(
                                "idle for {BULK_IDLE_TIMEOUT:?} while reading CAR for {did}"
                            )));
                        }
                    }
                }
            };
            let Some(chunk_res) = chunk_opt else {
                break;
            };
            let chunk = chunk_res?;
            let new_len = (car_buf.len() as u64).saturating_add(chunk.len() as u64);
            if new_len > max_bytes {
                return Err(BackfillError::RepoTooLarge);
            }
            car_buf.extend_from_slice(&chunk);
            rate_monitor.record(chunk.len() as u64)?;
        }

        // Release the fleet-wide network download slot before CPU-bound CAR
        // verification and MST traversal.
        drop(permit);

        // Repo::load_car verifies every block CID and checks full MST/record
        // completeness. Offload large CARs so they do not stall Tokio async I/O
        // worker threads.
        let rp = if car_buf.len() >= SPAWN_BLOCKING_CAR_THRESHOLD {
            tokio::task::spawn_blocking(move || Repo::load_car(&car_buf))
                .await
                .map_err(|e| {
                    BackfillError::Sync(SyncError::Sync(format!("load_car task: {e}")))
                })??
        } else {
            Repo::load_car(&car_buf)?
        };
        if rp.did() != did {
            return Err(BackfillError::DidMismatch {
                requested: did.to_string(),
                actual: rp.did().to_string(),
            });
        }
        let commit = rp.head().cloned().ok_or(crate::repo::RepoError::NoCommit)?;

        if self.opts.verify_commits.unwrap_or(false)
            && let Some(dir) = &self.opts.directory
        {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(BackfillError::Cancelled),
                res = verify_commit_with_directory(dir, &commit) => {
                    res.map_err(|e| BackfillError::Verification(e.to_string()))?;
                }
            }
        }

        Ok((rp, commit, host))
    }

    async fn record_fail(
        &self,
        did: &Did,
        host: &str,
        cause: &BackfillError,
        attempts: usize,
    ) -> Result<(), BackfillError> {
        if let Some(cb) = &self.opts.on_error {
            cb(did, cause);
        }
        if let Err(source) = self.opts.store.on_fail(did, host, cause, attempts).await {
            let store_err = BackfillError::Store {
                context: format!("on_fail {did}"),
                source,
            };
            if let Some(cb) = &self.opts.on_error {
                cb(did, &store_err);
            }
            return Err(store_err);
        }
        self.failed.fetch_add(1, Ordering::Relaxed);
        self.notify_progress();
        Ok(())
    }

    fn notify_complete(&self) {
        if self.opts.on_progress.is_none() {
            self.completed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let _guard = self
            .progress_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.completed.fetch_add(1, Ordering::Relaxed);
        if let Some(cb) = &self.opts.on_progress {
            cb(self.stats());
        }
    }

    fn notify_progress(&self) {
        let Some(cb) = &self.opts.on_progress else {
            return;
        };
        let _guard = self
            .progress_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cb(self.stats());
    }

    fn notify_host_state(
        &self,
        host: &HostInfo,
        state: HostState,
        attempts: usize,
        err: Option<&BackfillError>,
    ) {
        if let Some(cb) = &self.opts.on_host_state {
            cb(host, state, attempts, err);
        }
        self.notify_progress();
    }

    fn notify_rate_limit_wait(&self, host: &str, d: Duration) {
        if !d.is_zero()
            && let Some(cb) = &self.opts.on_rate_limit_wait
        {
            cb(host, d);
        }
    }

    fn notify_entry_error(&self, err: &SyncError) {
        if let Some(cb) = &self.opts.on_entry_error {
            cb(err);
        }
    }

    fn stats(&self) -> Stats {
        Stats {
            completed: self.completed.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            repos_enumerated: self.enumerated.load(Ordering::Relaxed),
            active_hosts: self.active_hosts.load(Ordering::Relaxed),
            hosts_drained: self.hosts_drained.load(Ordering::Relaxed),
            hosts_exhausted: self.hosts_exhausted.load(Ordering::Relaxed),
        }
    }

    fn global_download_count(&self) -> usize {
        self.opts
            .global_downloads
            .unwrap_or(DEFAULT_GLOBAL_DOWNLOADS)
    }

    fn host_worker_limit(&self) -> usize {
        self.opts.host_workers.unwrap_or(DEFAULT_HOST_WORKERS)
    }

    fn max_active_hosts(&self) -> usize {
        self.opts
            .max_active_hosts
            .unwrap_or(DEFAULT_MAX_ACTIVE_HOSTS)
    }

    fn max_hosts(&self) -> usize {
        self.opts.max_hosts.unwrap_or(DEFAULT_MAX_HOSTS)
    }

    fn max_pages_per_host(&self) -> usize {
        self.opts
            .max_pages_per_host
            .unwrap_or(DEFAULT_MAX_PAGES_PER_HOST)
    }

    fn host_max_attempts(&self) -> usize {
        self.opts
            .host_max_attempts
            .unwrap_or(DEFAULT_HOST_MAX_ATTEMPTS)
    }

    fn host_backoff_base(&self) -> Duration {
        self.opts
            .host_backoff_base
            .unwrap_or(DEFAULT_HOST_BACKOFF_BASE)
    }

    fn host_backoff_max(&self) -> Duration {
        self.opts
            .host_backoff_max
            .unwrap_or(DEFAULT_HOST_BACKOFF_MAX)
    }

    fn batch_size(&self) -> usize {
        self.opts.batch_size.unwrap_or(DEFAULT_BATCH_SIZE)
    }

    fn download_timeout(&self) -> Duration {
        self.opts
            .download_timeout
            .unwrap_or(DEFAULT_DOWNLOAD_TIMEOUT)
    }

    fn max_repo_bytes(&self) -> u64 {
        self.opts.max_repo_bytes.unwrap_or(DEFAULT_MAX_REPO_BYTES)
    }

    fn rate_limit_max_wait(&self) -> Duration {
        self.opts
            .rate_limit_max_wait
            .unwrap_or(DEFAULT_RATE_LIMIT_MAX_WAIT)
    }

    fn worker_count(&self, relay_accounts: i64) -> usize {
        let scaled = if relay_accounts <= 0 {
            1
        } else {
            usize::try_from(relay_accounts / 10_000)
                .unwrap_or(usize::MAX)
                .max(1)
        };
        scaled.min(self.host_worker_limit())
    }
}

fn classify_batch_err(err: BackfillError) -> AttemptErr {
    match err {
        BackfillError::Cancelled => AttemptErr::Cancelled,
        BackfillError::ClaimNotTerminal => AttemptErr::Retryable(err),
        other => AttemptErr::Fatal(other),
    }
}

fn distinct_prefix(entries: &[ListReposEntry]) -> usize {
    let mut seen: HashSet<&Did> = HashSet::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        if !seen.insert(&entry.did) {
            return i;
        }
    }
    entries.len()
}

fn claim_locked(
    claims: &mut HashMap<Did, Arc<DidClaim>>,
    host: &str,
    client: &Arc<SyncClient>,
    entry: &ListReposEntry,
) -> RepoJob {
    if let Some(owner) = claims.get(&entry.did) {
        return RepoJob {
            host: host.to_owned(),
            client: None,
            entry: entry.clone(),
            done: None,
            claim: None,
            wait: Some(Arc::clone(owner)),
        };
    }
    let claim = Arc::new(DidClaim::new());
    claims.insert(entry.did.clone(), Arc::clone(&claim));
    RepoJob {
        host: host.to_owned(),
        client: Some(Arc::clone(client)),
        entry: entry.clone(),
        done: None,
        claim: Some(claim),
        wait: None,
    }
}

async fn await_claim(cancel: &CancellationToken, claim: &DidClaim) -> Result<(), BackfillError> {
    let mut rx = claim.rx.clone();
    let res = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(BackfillError::Cancelled),
        res = rx.wait_for(|v| v.is_some()) => res,
    };
    match res {
        Ok(val) if *val == Some(true) => Ok(()),
        _ => Err(BackfillError::ClaimNotTerminal),
    }
}

async fn sleep_cancellable(
    cancel: &CancellationToken,
    delay: Duration,
) -> Result<(), BackfillError> {
    if delay.is_zero() {
        return if cancel.is_cancelled() {
            Err(BackfillError::Cancelled)
        } else {
            Ok(())
        };
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(BackfillError::Cancelled),
        _ = tokio::time::sleep(delay) => Ok(()),
    }
}

/// Wait after a 429: server's reset clamped to `ceiling`, or exponential
/// backoff when the server gave no reset.
pub(crate) fn rate_limit_delay(
    err: &BackfillError,
    base_delay: Duration,
    attempt: usize,
    ceiling: Duration,
) -> Duration {
    if let Some(wait) = err.retry_after()
        && !wait.is_zero()
    {
        return wait.min(ceiling);
    }
    base_delay.max(backoff_delay(
        base_delay,
        MAX_SERVER_DIRECTED_DELAY,
        attempt.saturating_sub(1),
    ))
}

/// Exponential backoff with jitter in `[delay, 1.5 * delay)` capped at
/// `max_delay`. A zero `base` or `max_delay` returns `Duration::ZERO`.
pub(crate) fn backoff_delay(base: Duration, max_delay: Duration, attempt: usize) -> Duration {
    if base.is_zero() || max_delay.is_zero() {
        return Duration::ZERO;
    }
    let shift = u32::try_from(attempt).unwrap_or(u32::MAX);
    let mut delay = base
        .checked_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX))
        .unwrap_or(max_delay)
        .min(max_delay);

    let half_nanos = delay.as_nanos() / 2;
    if half_nanos > 0 {
        let half_u64 = u64::try_from(half_nanos).unwrap_or(u64::MAX);
        let jitter = rand::rng().random_range(0..half_u64);
        delay = delay.saturating_add(Duration::from_nanos(jitter));
    }
    delay.min(max_delay)
}

/// Rolling-window throughput monitor matching `gttp.WithMinTransferRate`.
///
/// Tracks bytes received over a sliding `window` (60s). Once the transfer has
/// run for at least `window`, if the rolling average rate drops below
/// `min_bytes_per_sec` (64 KiB/s), returns [`BackfillError::TransferStalled`].
pub(crate) struct TransferRateMonitor {
    min_bytes_per_sec: u64,
    window: Duration,
    started: Instant,
    samples: VecDeque<(Instant, u64)>,
    window_bytes: u64,
}

impl TransferRateMonitor {
    pub(crate) fn new(min_bytes_per_sec: u64, window: Duration) -> Self {
        Self::new_at(min_bytes_per_sec, window, Instant::now())
    }

    pub(crate) fn new_at(min_bytes_per_sec: u64, window: Duration, now: Instant) -> Self {
        Self {
            min_bytes_per_sec,
            window,
            started: now,
            samples: VecDeque::new(),
            window_bytes: 0,
        }
    }

    pub(crate) fn record(&mut self, bytes: u64) -> Result<(), BackfillError> {
        self.record_at(bytes, Instant::now())
    }

    pub(crate) fn record_at(&mut self, bytes: u64, now: Instant) -> Result<(), BackfillError> {
        if self.min_bytes_per_sec == 0 || self.window.is_zero() {
            return Ok(());
        }
        self.samples.push_back((now, bytes));
        self.window_bytes = self.window_bytes.saturating_add(bytes);

        let cutoff = now.checked_sub(self.window);
        if let Some(cutoff) = cutoff {
            while let Some(&(ts, n)) = self.samples.front() {
                if ts < cutoff {
                    self.samples.pop_front();
                    self.window_bytes = self.window_bytes.saturating_sub(n);
                } else {
                    break;
                }
            }
        }

        if now.saturating_duration_since(self.started) >= self.window {
            let min_window_bytes = self
                .min_bytes_per_sec
                .saturating_mul(self.window.as_secs().max(1));
            if self.window_bytes < min_window_bytes {
                return Err(BackfillError::TransferStalled(format!(
                    "transfer rate {} B/s below minimum {} B/s over {:?}",
                    self.window_bytes / self.window.as_secs().max(1),
                    self.min_bytes_per_sec,
                    self.window
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use super::*;
    use crate::backfill::host::{is_blocked_dial_ip, validate_hostname};
    use std::net::IpAddr;

    #[test]
    fn backoff_delay_zero_means_no_delay() {
        assert_eq!(
            backoff_delay(Duration::ZERO, Duration::from_secs(30), 0),
            Duration::ZERO
        );
        assert_eq!(
            backoff_delay(Duration::from_secs(1), Duration::ZERO, 0),
            Duration::ZERO
        );
        assert_eq!(
            backoff_delay(Duration::ZERO, Duration::ZERO, 5),
            Duration::ZERO
        );
    }

    #[test]
    fn backoff_delay_caps_at_max_and_does_not_overflow() {
        let max_d = Duration::from_secs(30);
        for attempt in [0, 1, 5, 31, 64, 1000] {
            let d = backoff_delay(Duration::from_secs(1), max_d, attempt);
            assert!(d <= max_d, "attempt {attempt}: {d:?} > {max_d:?}");
        }
    }

    #[test]
    fn validate_hostname_accepts_and_rejects() {
        for good in ["bsky.social", "pds-1.example.com", "a.b.c.example.org"] {
            assert!(validate_hostname(good).is_ok(), "should accept {good}");
        }
        for bad in [
            "",
            "localhost",
            "singlelabel",
            "127.0.0.1",
            "::1",
            "pds.local",
            "pds.internal",
            "pds.lan",
            "example.com.",
            " example.com",
            "example.com:8080",
            "https://example.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad_label.example.com",
            "a..b.example.com",
        ] {
            assert!(validate_hostname(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn blocked_dial_ip_covers_all_private_and_special_ranges() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "255.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "198.18.0.1",
            "198.19.255.254",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_blocked_dial_ip(ip), "expected {blocked} to be blocked");
        }
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(!is_blocked_dial_ip(ip), "expected {allowed} to be allowed");
        }
    }

    #[test]
    fn transfer_rate_monitor_evicts_sustained_trickle_but_allows_healthy_slow() {
        let start = Instant::now();
        let mut mon = TransferRateMonitor::new_at(64 * 1024, Duration::from_secs(60), start);
        // Before the 60s window elapses, low rate does not fail yet.
        assert!(mon.record_at(1024, start + Duration::from_secs(30)).is_ok());
        // At 60s, only 2 KiB total -> far below 64 KiB/s * 60 = 3840 KiB -> stalls!
        assert!(matches!(
            mon.record_at(1024, start + Duration::from_secs(60)),
            Err(BackfillError::TransferStalled(_))
        ));

        // Healthy 100 KiB/s transfer over 60s passes easily.
        let mut healthy = TransferRateMonitor::new_at(64 * 1024, Duration::from_secs(60), start);
        for s in 1..=65 {
            assert!(
                healthy
                    .record_at(100 * 1024, start + Duration::from_secs(s))
                    .is_ok()
            );
        }
    }

    #[tokio::test]
    async fn did_locks_are_exclusive_and_deadlock_free() {
        let locks = Arc::new(DidLocks::default());
        let dids: Vec<Did> = (0..8)
            .map(|i| Did::try_from(format!("did:plc:locktest00000000000000{i}").as_str()).unwrap())
            .collect();
        let in_use: Arc<Vec<AtomicBool>> =
            Arc::new((0..8).map(|_| AtomicBool::new(false)).collect());

        let mut handles = Vec::new();
        for task_idx in 0..16 {
            let locks = Arc::clone(&locks);
            let dids = dids.clone();
            let in_use = Arc::clone(&in_use);
            handles.push(tokio::spawn(async move {
                for round in 0..20 {
                    let mut subset: Vec<usize> = vec![
                        (task_idx + round) % 8,
                        (task_idx * 3 + round + 1) % 8,
                        (task_idx * 5 + round + 2) % 8,
                    ];
                    subset.sort_unstable();
                    subset.dedup();
                    let to_lock: Vec<Did> = subset.iter().map(|&i| dids[i].clone()).collect();
                    let _guard = locks.lock_sorted(&to_lock).await;
                    for &i in &subset {
                        assert!(
                            !in_use[i].swap(true, Ordering::SeqCst),
                            "DID {i} held concurrently!"
                        );
                    }
                    tokio::task::yield_now().await;
                    for &i in &subset {
                        in_use[i].store(false, Ordering::SeqCst);
                    }
                }
            }));
        }
        for h in handles {
            h.await.unwrap();
        }
    }
}
