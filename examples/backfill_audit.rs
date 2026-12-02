//! One-off AT Protocol network backfill & bug-hunting harness for Shrike.
//!
//! Modes:
//!   --test-car <PATH>      Parse a single CAR file with Repo::load_car + full MST/CBOR record walk.
//!   (default)              Run `shrike::backfill::Engine` against a relay until `--target` repos
//!                          have been downloaded and parsed, collecting latency/throughput stats
//!                          and categorizing every error encountered.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use shrike::backfill::{
    BackfillError, BoxError, Engine, Handler, HostCursorState, HostInfo, HostState, Options, State,
    Store, StoreEntry,
};
use shrike::cbor::{Cid, decode as cbor_decode, validate_atproto_record};
use shrike::mst::{BlockSource, DetachedTree, MstError};
use shrike::repo::{Commit, MemRepoStore, Repo, RepoStore};
use shrike::sync::{ListReposEntry, SyncClient};
use shrike::syntax::{Did, Nsid, RecordKey};
use shrike::xrpc::Client as XrpcClient;
use tokio_util::sync::CancellationToken;

struct MemStore {
    dids: Mutex<HashMap<Did, StoreEntry>>,
    hosts: Mutex<HashMap<String, HostCursorState>>,
}

impl MemStore {
    fn new() -> Self {
        Self {
            dids: Mutex::new(HashMap::with_capacity(600_000)),
            hosts: Mutex::new(HashMap::with_capacity(4_096)),
        }
    }
}

#[async_trait]
impl Store for MemStore {
    async fn lookup(&self, dids: &[Did]) -> Result<Vec<StoreEntry>, BoxError> {
        let map = self.dids.lock().unwrap_or_else(|e| e.into_inner());
        Ok(dids
            .iter()
            .map(|d| map.get(d).copied().unwrap_or_default())
            .collect())
    }

    async fn on_discover(&self, _host: &str, entries: &[ListReposEntry]) -> Result<(), BoxError> {
        let mut map = self.dids.lock().unwrap_or_else(|e| e.into_inner());
        for e in entries {
            map.insert(
                e.did.clone(),
                StoreEntry {
                    state: State::Discovered,
                    active: e.active,
                },
            );
        }
        Ok(())
    }

    async fn on_update(&self, _host: &str, entries: &[ListReposEntry]) -> Result<(), BoxError> {
        let mut map = self.dids.lock().unwrap_or_else(|e| e.into_inner());
        for e in entries {
            if let Some(entry) = map.get_mut(&e.did) {
                entry.active = e.active;
            }
        }
        Ok(())
    }

    async fn on_complete(&self, did: &Did, _host: &str, _commit: &Commit) -> Result<(), BoxError> {
        let mut map = self.dids.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(did.clone()).or_default();
        entry.state = State::Complete;
        Ok(())
    }

    async fn on_fail(
        &self,
        did: &Did,
        _host: &str,
        _err: &BackfillError,
        _attempts: usize,
    ) -> Result<(), BoxError> {
        let mut map = self.dids.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(did.clone()).or_default();
        entry.state = State::Failed;
        Ok(())
    }

    async fn on_host(&self, _hosts: &[HostInfo]) -> Result<(), BoxError> {
        Ok(())
    }

    async fn host_cursor(&self, hostnames: &[String]) -> Result<Vec<HostCursorState>, BoxError> {
        let map = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        Ok(hostnames
            .iter()
            .map(|h| map.get(h).cloned().unwrap_or_default())
            .collect())
    }

    async fn save_host_cursor(&self, hostname: &str, cursor: &str) -> Result<(), BoxError> {
        let mut map = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(hostname.to_owned()).or_default();
        entry.cursor = cursor.to_owned();
        Ok(())
    }

    async fn on_host_drained(
        &self,
        hostname: &str,
        last_non_empty_cursor: &str,
    ) -> Result<(), BoxError> {
        let mut map = self.hosts.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(hostname.to_owned()).or_default();
        entry.cursor = last_non_empty_cursor.to_owned();
        entry.drained = true;
        Ok(())
    }

    async fn on_host_exhausted(
        &self,
        _hostname: &str,
        _err: &BackfillError,
        _attempts: usize,
    ) -> Result<(), BoxError> {
        Ok(())
    }
}

struct RepoBlockSource<'a>(&'a MemRepoStore);

impl BlockSource for RepoBlockSource<'_> {
    fn read_block(&self, cid: &Cid) -> Result<Option<Cow<'_, [u8]>>, MstError> {
        self.0
            .borrow_block(cid)
            .map_err(|e| MstError::Storage(Box::new(e)))
    }
}

#[derive(Default)]
struct ErrorBucket {
    count: u64,
    samples: Vec<String>,
}

impl ErrorBucket {
    fn record(&mut self, sample: String) {
        self.count += 1;
        if self.samples.len() < 10 {
            self.samples.push(sample);
        }
    }
}

struct AuditMetrics {
    target: u64,
    cancel: CancellationToken,
    parse_records: bool,
    started_at: Instant,

    repos_completed: AtomicU64,
    repos_failed: AtomicU64,
    records_total: AtomicU64,
    blocks_total: AtomicU64,
    record_bytes_total: AtomicU64,
    mst_walk_errors: AtomicU64,
    key_parse_errors: AtomicU64,
    cbor_decode_errors: AtomicU64,
    atproto_validate_errors: AtomicU64,
    slot_wait_ns_total: AtomicU64,
    slot_wait_count: AtomicU64,
    rate_limit_wait_ns_total: AtomicU64,
    rate_limit_wait_count: AtomicU64,
    entry_errors: AtomicU64,
    hostnames_rejected: AtomicU64,

    // Latency samples (microseconds) for handler execution (MST walk + CBOR decode + validate)
    handler_latencies_us: Mutex<Vec<u64>>,
    slot_wait_latencies_us: Mutex<Vec<u64>>,
    // Categorized errors
    backfill_errors: Mutex<HashMap<String, ErrorBucket>>,
    record_errors: Mutex<HashMap<String, ErrorBucket>>,
    host_errors: Mutex<HashMap<String, ErrorBucket>>,
}

impl AuditMetrics {
    fn new(target: u64, cancel: CancellationToken, parse_records: bool) -> Self {
        Self {
            target,
            cancel,
            parse_records,
            started_at: Instant::now(),
            repos_completed: AtomicU64::new(0),
            repos_failed: AtomicU64::new(0),
            records_total: AtomicU64::new(0),
            blocks_total: AtomicU64::new(0),
            record_bytes_total: AtomicU64::new(0),
            mst_walk_errors: AtomicU64::new(0),
            key_parse_errors: AtomicU64::new(0),
            cbor_decode_errors: AtomicU64::new(0),
            atproto_validate_errors: AtomicU64::new(0),
            slot_wait_ns_total: AtomicU64::new(0),
            slot_wait_count: AtomicU64::new(0),
            rate_limit_wait_ns_total: AtomicU64::new(0),
            rate_limit_wait_count: AtomicU64::new(0),
            entry_errors: AtomicU64::new(0),
            hostnames_rejected: AtomicU64::new(0),
            handler_latencies_us: Mutex::new(Vec::with_capacity(target.min(500_000) as usize)),
            slot_wait_latencies_us: Mutex::new(Vec::with_capacity(target.min(500_000) as usize)),
            backfill_errors: Mutex::new(HashMap::new()),
            record_errors: Mutex::new(HashMap::new()),
            host_errors: Mutex::new(HashMap::new()),
        }
    }

    fn record_backfill_err(&self, did: &Did, err: &BackfillError) {
        let cat = classify_backfill_error(err);
        let mut map = self
            .backfill_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(cat).or_default().record(format!("{did}: {err}"));
    }

    fn record_parse_err(&self, cat: &str, detail: String) {
        let mut map = self.record_errors.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(cat.to_owned()).or_default().record(detail);
    }

    fn record_host_err(&self, host: &str, state: HostState, err: &BackfillError) {
        let cat = format!("{state}:{}", classify_backfill_error(err));
        let mut map = self.host_errors.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(cat).or_default().record(format!("{host}: {err}"));
    }
}

fn classify_backfill_error(err: &BackfillError) -> String {
    match err {
        BackfillError::Repo(r) => {
            let s = format!("{r:?}");
            let variant = s.split('(').next().unwrap_or("Repo");
            format!("Repo::{variant}")
        }
        BackfillError::Sync(s) => {
            let dbg = format!("{s:?}");
            let variant = dbg.split('(').next().unwrap_or("Sync");
            format!("Sync::{variant}")
        }
        BackfillError::Xrpc(x) => {
            let dbg = format!("{x:?}");
            let variant = dbg.split(['(', '{']).next().unwrap_or("Xrpc").trim();
            format!("Xrpc::{variant}")
        }
        BackfillError::DownloadTimeout(_) => "DownloadTimeout".into(),
        BackfillError::TransferStalled(_) => "TransferStalled".into(),
        BackfillError::RepoTooLarge => "RepoTooLarge".into(),
        BackfillError::DidMismatch { .. } => "DidMismatch".into(),
        BackfillError::Verification(_) => "Verification".into(),
        BackfillError::RateLimitExhausted { .. } => "RateLimitExhausted".into(),
        BackfillError::HostPageLimit(_) => "HostPageLimit".into(),
        BackfillError::Cancelled => "Cancelled".into(),
        other => format!(
            "Other:{}",
            format!("{other:?}").split('(').next().unwrap_or("?")
        ),
    }
}

struct AuditHandler {
    metrics: Arc<AuditMetrics>,
}

fn audit_repo_records(
    did: &Did,
    repo: &Repo,
    commit: &Commit,
    metrics: &AuditMetrics,
) -> (u64, u64) {
    let store = repo.store();
    let src = RepoBlockSource(store);
    let mut tree = DetachedTree::load(commit.data);
    let mut rec_count = 0u64;
    let mut rec_bytes = 0u64;

    let walk_res = tree.walk(&src, |key, cid| {
        rec_count += 1;
        // Validate MST key -> (collection, rkey)
        match key.split_once('/') {
            Some((col, rk)) => {
                if let Err(e) = Nsid::try_from(col) {
                    metrics.key_parse_errors.fetch_add(1, Ordering::Relaxed);
                    metrics.record_parse_err("InvalidNsid", format!("{did} key={key:?}: {e}"));
                }
                if let Err(e) = RecordKey::try_from(rk) {
                    metrics.key_parse_errors.fetch_add(1, Ordering::Relaxed);
                    metrics.record_parse_err("InvalidRecordKey", format!("{did} key={key:?}: {e}"));
                }
            }
            None => {
                metrics.key_parse_errors.fetch_add(1, Ordering::Relaxed);
                metrics.record_parse_err("KeyMissingSlash", format!("{did} key={key:?}"));
            }
        }

        // Read & decode record CBOR
        match store.borrow_block(&cid) {
            Ok(Some(bytes)) => {
                rec_bytes += bytes.len() as u64;
                match cbor_decode(&bytes) {
                    Ok(_val) => {
                        if let Err(e) = validate_atproto_record(&bytes) {
                            metrics
                                .atproto_validate_errors
                                .fetch_add(1, Ordering::Relaxed);
                            metrics.record_parse_err(
                                "ValidateAtprotoRecord",
                                format!("{did} key={key} cid={cid}: {e}"),
                            );
                        }
                    }
                    Err(e) => {
                        metrics.cbor_decode_errors.fetch_add(1, Ordering::Relaxed);
                        metrics.record_parse_err(
                            "CborDecode",
                            format!("{did} key={key} cid={cid}: {e}"),
                        );
                    }
                }
            }
            Ok(None) => {
                metrics.mst_walk_errors.fetch_add(1, Ordering::Relaxed);
                metrics
                    .record_parse_err("MissingRecordBlock", format!("{did} key={key} cid={cid}"));
            }
            Err(e) => {
                metrics.mst_walk_errors.fetch_add(1, Ordering::Relaxed);
                metrics
                    .record_parse_err("StoreReadError", format!("{did} key={key} cid={cid}: {e}"));
            }
        }
        Ok(())
    });

    if let Err(e) = walk_res {
        metrics.mst_walk_errors.fetch_add(1, Ordering::Relaxed);
        metrics.record_parse_err("MstWalkError", format!("{did}: {e}"));
    }

    (rec_count, rec_bytes)
}

#[async_trait]
impl Handler for AuditHandler {
    async fn handle_repo(&self, did: &Did, repo: &Repo, commit: &Commit) -> Result<(), BoxError> {
        let t0 = Instant::now();
        self.metrics
            .blocks_total
            .fetch_add(repo.store().len() as u64, Ordering::Relaxed);

        if self.metrics.parse_records {
            let (recs, bytes) = audit_repo_records(did, repo, commit, &self.metrics);
            self.metrics
                .records_total
                .fetch_add(recs, Ordering::Relaxed);
            self.metrics
                .record_bytes_total
                .fetch_add(bytes, Ordering::Relaxed);
        }

        let elapsed_us = t0.elapsed().as_micros() as u64;
        if let Ok(mut v) = self.metrics.handler_latencies_us.lock() {
            v.push(elapsed_us);
        }

        let prev = self.metrics.repos_completed.fetch_add(1, Ordering::Relaxed);
        if prev + 1 >= self.metrics.target {
            self.metrics.cancel.cancel();
        }
        Ok(())
    }
}

fn percentiles(sorted: &[u64]) -> (f64, u64, u64, u64, u64, u64) {
    if sorted.is_empty() {
        return (0.0, 0, 0, 0, 0, 0);
    }
    let sum: u128 = sorted.iter().map(|&x| x as u128).sum();
    let mean = sum as f64 / sorted.len() as f64;
    let at = |p: f64| -> u64 {
        let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    };
    (mean, at(0.50), at(0.90), at(0.95), at(0.99), at(0.999))
}

fn test_single_car(path: &str) -> Result<(), BoxError> {
    let data = std::fs::read(path)?;
    println!("Testing CAR file: {path} ({} bytes)", data.len());

    let t_load = Instant::now();
    let repo = Repo::load_car(&data)?;
    let load_ms = t_load.elapsed().as_secs_f64() * 1000.0;
    let commit = repo.head().ok_or("no commit in repo")?;
    println!(
        "Repo::load_car OK in {:.2} ms | did={} rev={} blocks={}",
        load_ms,
        repo.did(),
        commit.rev,
        repo.store().len()
    );

    let cancel = CancellationToken::new();
    let metrics = AuditMetrics::new(1, cancel, true);
    let t_walk = Instant::now();
    let (recs, bytes) = audit_repo_records(repo.did(), &repo, commit, &metrics);
    let walk_ms = t_walk.elapsed().as_secs_f64() * 1000.0;

    println!(
        "MST walk + CBOR decode + validate OK in {:.2} ms | records={} record_bytes={}",
        walk_ms, recs, bytes
    );
    println!(
        "  mst_walk_errors={} key_parse_errors={} cbor_decode_errors={} atproto_validate_errors={}",
        metrics.mst_walk_errors.load(Ordering::Relaxed),
        metrics.key_parse_errors.load(Ordering::Relaxed),
        metrics.cbor_decode_errors.load(Ordering::Relaxed),
        metrics.atproto_validate_errors.load(Ordering::Relaxed),
    );
    if let Ok(map) = metrics.record_errors.lock() {
        for (cat, bucket) in map.iter() {
            println!("  [{}] count={}", cat, bucket.count);
            for s in &bucket.samples {
                println!("    sample: {s}");
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().collect();
    let mut test_car: Option<String> = None;
    let mut relay_url = "https://relay1.us-east.bsky.network".to_owned();
    let mut target: u64 = 500_000;
    let mut global_downloads: Option<usize> = None;
    let mut host_workers: Option<usize> = None;
    let mut max_active_hosts: Option<usize> = None;
    let mut parse_records = true;
    let mut metrics_out: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--test-car" => {
                i += 1;
                test_car = args.get(i).cloned();
            }
            "--relay" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    relay_url = v.clone();
                }
            }
            "--target" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    target = v.parse()?;
                }
            }
            "--global-downloads" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    global_downloads = Some(v.parse()?);
                }
            }
            "--host-workers" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    host_workers = Some(v.parse()?);
                }
            }
            "--max-active-hosts" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    max_active_hosts = Some(v.parse()?);
                }
            }
            "--no-parse-records" => {
                parse_records = false;
            }
            "--metrics-out" => {
                i += 1;
                metrics_out = args.get(i).cloned();
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if let Some(path) = test_car {
        return test_single_car(&path);
    }

    println!(
        "Starting Shrike backfill audit: relay={relay_url} target={target} parse_records={parse_records} global_downloads={global_downloads:?} host_workers={host_workers:?} max_active_hosts={max_active_hosts:?}"
    );

    let cancel = CancellationToken::new();
    let metrics = Arc::new(AuditMetrics::new(target, cancel.clone(), parse_records));
    let store = Arc::new(MemStore::new());
    let handler = Arc::new(AuditHandler {
        metrics: Arc::clone(&metrics),
    });
    let relay = Arc::new(SyncClient::new(XrpcClient::new(&relay_url)));

    let mut opts = Options::new(relay, store, handler);
    opts.global_downloads = global_downloads;
    opts.host_workers = host_workers;
    opts.max_active_hosts = max_active_hosts;

    {
        let m = Arc::clone(&metrics);
        opts.on_error = Some(Arc::new(move |did, err| {
            m.repos_failed.fetch_add(1, Ordering::Relaxed);
            m.record_backfill_err(did, err);
        }));
    }
    {
        let m = Arc::clone(&metrics);
        opts.on_host_state = Some(Arc::new(move |host, state, _attempts, err| {
            if let Some(e) = err {
                m.record_host_err(&host.hostname, state, e);
            }
        }));
    }
    {
        let m = Arc::clone(&metrics);
        opts.on_entry_error = Some(Arc::new(move |_err| {
            m.entry_errors.fetch_add(1, Ordering::Relaxed);
        }));
    }
    {
        let m = Arc::clone(&metrics);
        opts.on_hostname_rejected = Some(Arc::new(move |_host, _reason| {
            m.hostnames_rejected.fetch_add(1, Ordering::Relaxed);
        }));
    }
    {
        let m = Arc::clone(&metrics);
        opts.on_download_slot_wait = Some(Arc::new(move |d| {
            m.slot_wait_ns_total
                .fetch_add(d.as_nanos() as u64, Ordering::Relaxed);
            m.slot_wait_count.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut v) = m.slot_wait_latencies_us.lock() {
                v.push(d.as_micros() as u64);
            }
        }));
    }
    {
        let m = Arc::clone(&metrics);
        opts.on_rate_limit_wait = Some(Arc::new(move |_host, d| {
            m.rate_limit_wait_ns_total
                .fetch_add(d.as_nanos() as u64, Ordering::Relaxed);
            m.rate_limit_wait_count.fetch_add(1, Ordering::Relaxed);
        }));
    }

    let engine = Arc::new(Engine::new(opts));

    // Periodic progress & time-series reporter (every 5 seconds).
    let timeseries: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let reporter_handle = {
        let engine = Arc::clone(&engine);
        let metrics = Arc::clone(&metrics);
        let cancel = cancel.clone();
        let timeseries = Arc::clone(&timeseries);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            let mut prev_completed = 0u64;
            let mut prev_records = 0u64;
            let mut prev_t = Instant::now();
            loop {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {}
                }
                let now = Instant::now();
                let dt = now.duration_since(prev_t).as_secs_f64().max(0.001);
                let elapsed = metrics.started_at.elapsed().as_secs_f64();
                let completed = metrics.repos_completed.load(Ordering::Relaxed);
                let failed = metrics.repos_failed.load(Ordering::Relaxed);
                let records = metrics.records_total.load(Ordering::Relaxed);
                let bytes = metrics.record_bytes_total.load(Ordering::Relaxed);
                let st = engine.stats();
                let rate = (completed - prev_completed) as f64 / dt;
                let rec_rate = (records - prev_records) as f64 / dt;
                prev_completed = completed;
                prev_records = records;
                prev_t = now;

                println!(
                    "[{elapsed:6.1}s] completed={completed} (+{rate:6.1}/s) failed={failed} enum={} active_hosts={} drained={} exhausted={} records={records} ({rec_rate:.0}/s) bytes={:.1}MB",
                    st.repos_enumerated,
                    st.active_hosts,
                    st.hosts_drained,
                    st.hosts_exhausted,
                    bytes as f64 / (1024.0 * 1024.0),
                );
                if let Ok(mut ts) = timeseries.lock() {
                    ts.push(serde_json::json!({
                        "elapsed_s": elapsed,
                        "completed": completed,
                        "interval_repos_per_sec": rate,
                        "failed": failed,
                        "enumerated": st.repos_enumerated,
                        "active_hosts": st.active_hosts,
                        "hosts_drained": st.hosts_drained,
                        "hosts_exhausted": st.hosts_exhausted,
                        "records": records,
                        "interval_records_per_sec": rec_rate,
                        "record_bytes": bytes,
                    }));
                }
            }
        })
    };

    let run_res = engine.run(cancel.clone()).await;
    let total_elapsed = metrics.started_at.elapsed();
    let _ = reporter_handle.await;

    let completed = metrics.repos_completed.load(Ordering::Relaxed);
    let failed = metrics.repos_failed.load(Ordering::Relaxed);
    let records = metrics.records_total.load(Ordering::Relaxed);
    let blocks = metrics.blocks_total.load(Ordering::Relaxed);
    let rec_bytes = metrics.record_bytes_total.load(Ordering::Relaxed);
    let st = engine.stats();

    let mut handler_lats = metrics
        .handler_latencies_us
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default();
    handler_lats.sort_unstable();
    let (h_mean, h_p50, h_p90, h_p95, h_p99, h_p999) = percentiles(&handler_lats);

    let mut slot_lats = metrics
        .slot_wait_latencies_us
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default();
    slot_lats.sort_unstable();
    let (s_mean, s_p50, s_p90, s_p95, s_p99, s_p999) = percentiles(&slot_lats);

    println!("\n=== BACKFILL AUDIT SUMMARY ===");
    println!("Run result: {run_res:?}");
    println!(
        "Elapsed: {:.2}s | Completed: {completed} ({:.1} repos/s) | Failed: {failed} | Enumerated: {}",
        total_elapsed.as_secs_f64(),
        completed as f64 / total_elapsed.as_secs_f64().max(0.001),
        st.repos_enumerated,
    );
    println!(
        "Blocks: {blocks} | Records: {records} ({:.0} rec/s) | Record bytes: {:.2} MiB",
        records as f64 / total_elapsed.as_secs_f64().max(0.001),
        rec_bytes as f64 / (1024.0 * 1024.0),
    );
    println!(
        "Handler latency (us): mean={h_mean:.1} p50={h_p50} p90={h_p90} p95={h_p95} p99={h_p99} p999={h_p999}"
    );
    println!(
        "Slot wait (us): count={} mean={s_mean:.1} p50={s_p50} p90={s_p90} p95={s_p95} p99={s_p99} p999={s_p999}",
        metrics.slot_wait_count.load(Ordering::Relaxed),
    );
    println!(
        "Rate limit waits: count={} total_s={:.2} | entry_errors={} hostnames_rejected={}",
        metrics.rate_limit_wait_count.load(Ordering::Relaxed),
        metrics.rate_limit_wait_ns_total.load(Ordering::Relaxed) as f64 / 1e9,
        metrics.entry_errors.load(Ordering::Relaxed),
        metrics.hostnames_rejected.load(Ordering::Relaxed),
    );
    println!(
        "Record parse errors: mst_walk={} key_parse={} cbor_decode={} atproto_validate={}",
        metrics.mst_walk_errors.load(Ordering::Relaxed),
        metrics.key_parse_errors.load(Ordering::Relaxed),
        metrics.cbor_decode_errors.load(Ordering::Relaxed),
        metrics.atproto_validate_errors.load(Ordering::Relaxed),
    );

    println!("\n--- Backfill Errors ---");
    let mut bf_err_json = serde_json::Map::new();
    if let Ok(map) = metrics.backfill_errors.lock() {
        let mut items: Vec<_> = map.iter().collect();
        items.sort_by_key(|b| std::cmp::Reverse(b.1.count));
        for (cat, b) in items {
            println!("  {cat}: {}", b.count);
            for s in b.samples.iter().take(3) {
                println!("    e.g. {s}");
            }
            bf_err_json.insert(
                cat.clone(),
                serde_json::json!({ "count": b.count, "samples": b.samples }),
            );
        }
    }

    println!("\n--- Record Parse Errors ---");
    let mut rec_err_json = serde_json::Map::new();
    if let Ok(map) = metrics.record_errors.lock() {
        let mut items: Vec<_> = map.iter().collect();
        items.sort_by_key(|b| std::cmp::Reverse(b.1.count));
        for (cat, b) in items {
            println!("  {cat}: {}", b.count);
            for s in b.samples.iter().take(5) {
                println!("    e.g. {s}");
            }
            rec_err_json.insert(
                cat.clone(),
                serde_json::json!({ "count": b.count, "samples": b.samples }),
            );
        }
    }

    println!("\n--- Host Errors ---");
    let mut host_err_json = serde_json::Map::new();
    if let Ok(map) = metrics.host_errors.lock() {
        let mut items: Vec<_> = map.iter().collect();
        items.sort_by_key(|b| std::cmp::Reverse(b.1.count));
        for (cat, b) in items {
            println!("  {cat}: {}", b.count);
            for s in b.samples.iter().take(3) {
                println!("    e.g. {s}");
            }
            host_err_json.insert(
                cat.clone(),
                serde_json::json!({ "count": b.count, "samples": b.samples }),
            );
        }
    }

    if let Some(out_path) = metrics_out {
        let ts = timeseries.lock().map(|v| v.clone()).unwrap_or_default();
        let report = serde_json::json!({
            "elapsed_s": total_elapsed.as_secs_f64(),
            "completed": completed,
            "failed": failed,
            "enumerated": st.repos_enumerated,
            "repos_per_sec": completed as f64 / total_elapsed.as_secs_f64().max(0.001),
            "blocks_total": blocks,
            "records_total": records,
            "record_bytes_total": rec_bytes,
            "handler_latency_us": {
                "mean": h_mean, "p50": h_p50, "p90": h_p90, "p95": h_p95, "p99": h_p99, "p999": h_p999
            },
            "slot_wait_us": {
                "count": metrics.slot_wait_count.load(Ordering::Relaxed),
                "mean": s_mean, "p50": s_p50, "p90": s_p90, "p95": s_p95, "p99": s_p99, "p999": s_p999
            },
            "rate_limit_waits": {
                "count": metrics.rate_limit_wait_count.load(Ordering::Relaxed),
                "total_s": metrics.rate_limit_wait_ns_total.load(Ordering::Relaxed) as f64 / 1e9,
            },
            "entry_errors": metrics.entry_errors.load(Ordering::Relaxed),
            "hostnames_rejected": metrics.hostnames_rejected.load(Ordering::Relaxed),
            "record_error_counts": {
                "mst_walk": metrics.mst_walk_errors.load(Ordering::Relaxed),
                "key_parse": metrics.key_parse_errors.load(Ordering::Relaxed),
                "cbor_decode": metrics.cbor_decode_errors.load(Ordering::Relaxed),
                "atproto_validate": metrics.atproto_validate_errors.load(Ordering::Relaxed),
            },
            "backfill_errors": bf_err_json,
            "record_errors": rec_err_json,
            "host_errors": host_err_json,
            "timeseries": ts,
        });
        std::fs::write(&out_path, serde_json::to_string_pretty(&report)?)?;
        println!("Wrote metrics JSON to {out_path}");
    }

    Ok(())
}
