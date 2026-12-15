#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Query, State as AxumState};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use shrike::backfill::{
    BackfillError, BoxError, Engine, Handler, HostClientBuilder, HostCursorState, HostInfo,
    Options, State, Stats, Store, StoreEntry,
};
use shrike::crypto::{P256SigningKey, SigningKey};
use shrike::identity::Directory;
use shrike::repo::{Commit, Repo};
use shrike::sync::{ListReposEntry, SyncClient};
use shrike::syntax::{Did, Nsid, RecordKey, TidClock};
use shrike::xrpc::{Client as XrpcClient, RetryPolicy};

// ---------------------------------------------------------------------------
// Test helpers: CAR builder, in-memory Store, mock Relay & PDS servers
// ---------------------------------------------------------------------------

fn make_did(suffix: &str) -> Did {
    let padded = format!("did:plc:{suffix:0<24}");
    Did::try_from(&padded[..32]).unwrap()
}

fn build_repo_car(did: &Did, num_records: usize) -> (P256SigningKey, Commit, Vec<u8>) {
    let sk = P256SigningKey::generate();
    let clock = TidClock::new(0).unwrap();
    let mut repo = Repo::new(did.clone(), clock);
    let col = Nsid::try_from("app.bsky.feed.post").unwrap();
    for i in 0..num_records {
        let rk = RecordKey::try_from(format!("rec{i:04}").as_str()).unwrap();
        let data = b"\xa1\x64text\x65hello";
        repo.create(&col, &rk, data).unwrap();
    }
    let commit = repo.commit(&sk).unwrap().commit;
    let car = repo.export_car().unwrap();
    (sk, commit, car)
}

/// Remove the last block from a valid CAR so it parses cleanly as CAR v1 but
/// is missing a reachable block (block-boundary truncation).
fn boundary_truncate_car(car: &[u8]) -> Vec<u8> {
    let (roots, mut blocks) = shrike::car::read_all(car).unwrap();
    assert!(blocks.len() > 2, "need >2 blocks to boundary-truncate");
    // Drop a non-root block (last block is typically a record or leaf MST node).
    let root = roots[0];
    let drop_idx = blocks
        .iter()
        .rposition(|b| b.cid != root)
        .expect("non-root block");
    blocks.remove(drop_idx);
    shrike::car::write_all(&roots, &blocks).unwrap()
}

fn no_retry_sync_client(url: &str) -> Arc<SyncClient> {
    no_retry_sync_client_with_http(url, reqwest::Client::new())
}

fn no_retry_sync_client_with_http(url: &str, http: reqwest::Client) -> Arc<SyncClient> {
    let xc = XrpcClient::with_http_client(url, http).with_retry_policy(RetryPolicy {
        max_retries: 0,
        ..RetryPolicy::default()
    });
    Arc::new(SyncClient::new(xc))
}

#[derive(Default)]
struct MemStoreInner {
    state: HashMap<Did, StoreEntry>,
    discoveries: Vec<(String, Did, bool)>,
    updates: Vec<(String, Did, bool)>,
    completes: Vec<(Did, String, String)>,
    fails: HashMap<Did, (String, usize, String)>,
    hosts: HashMap<String, HostInfo>,
    host_cursors: HashMap<String, HostCursorState>,
    saved_cursors: Vec<(String, String)>,
    drained: Vec<(String, String)>,
    exhausted: Vec<(String, usize, String)>,
    fail_on_complete: bool,
    fail_on_discover: bool,
}

#[derive(Clone, Default)]
struct MemStore {
    inner: Arc<Mutex<MemStoreInner>>,
    on_complete_notify: Arc<Notify>,
    lookup_count: Arc<AtomicUsize>,
    on_lookup_notify: Arc<Notify>,
}

impl MemStore {
    fn new() -> Self {
        Self::default()
    }

    async fn wait_for_lookups(&self, target: usize) {
        loop {
            let notified = self.on_lookup_notify.notified();
            if self.lookup_count.load(Ordering::SeqCst) >= target {
                return;
            }
            notified.await;
        }
    }

    fn seed_did(&self, did: Did, state: State, active: bool) {
        self.inner
            .lock()
            .unwrap()
            .state
            .insert(did, StoreEntry { state, active });
    }

    fn seed_host_cursor(&self, host: &str, cursor: &str, drained: bool) {
        self.inner.lock().unwrap().host_cursors.insert(
            host.to_owned(),
            HostCursorState {
                cursor: cursor.to_owned(),
                drained,
            },
        );
    }
}

#[async_trait]
impl Store for MemStore {
    async fn lookup(&self, dids: &[Did]) -> Result<Vec<StoreEntry>, BoxError> {
        let g = self.inner.lock().unwrap();
        let out = dids
            .iter()
            .map(|d| g.state.get(d).copied().unwrap_or_default())
            .collect();
        drop(g);
        self.lookup_count.fetch_add(1, Ordering::SeqCst);
        self.on_lookup_notify.notify_waiters();
        Ok(out)
    }

    async fn on_discover(&self, host: &str, entries: &[ListReposEntry]) -> Result<(), BoxError> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_on_discover {
            return Err("injected on_discover failure".into());
        }
        for e in entries {
            g.state.insert(
                e.did.clone(),
                StoreEntry {
                    state: State::Discovered,
                    active: e.active,
                },
            );
            g.discoveries
                .push((host.to_owned(), e.did.clone(), e.active));
        }
        Ok(())
    }

    async fn on_update(&self, host: &str, entries: &[ListReposEntry]) -> Result<(), BoxError> {
        let mut g = self.inner.lock().unwrap();
        for e in entries {
            if let Some(row) = g.state.get_mut(&e.did) {
                row.active = e.active;
            }
            g.updates.push((host.to_owned(), e.did.clone(), e.active));
        }
        Ok(())
    }

    async fn on_complete(&self, did: &Did, host: &str, commit: &Commit) -> Result<(), BoxError> {
        let mut g = self.inner.lock().unwrap();
        if g.fail_on_complete {
            return Err("injected on_complete failure".into());
        }
        let active = g.state.get(did).is_none_or(|r| r.active);
        g.state.insert(
            did.clone(),
            StoreEntry {
                state: State::Complete,
                active,
            },
        );
        g.completes
            .push((did.clone(), host.to_owned(), commit.rev.to_string()));
        drop(g);
        self.on_complete_notify.notify_waiters();
        Ok(())
    }

    async fn on_fail(
        &self,
        did: &Did,
        host: &str,
        err: &BackfillError,
        attempts: usize,
    ) -> Result<(), BoxError> {
        let mut g = self.inner.lock().unwrap();
        let active = g.state.get(did).is_none_or(|r| r.active);
        g.state.insert(
            did.clone(),
            StoreEntry {
                state: State::Failed,
                active,
            },
        );
        g.fails
            .insert(did.clone(), (host.to_owned(), attempts, err.to_string()));
        Ok(())
    }

    async fn on_host(&self, hosts: &[HostInfo]) -> Result<(), BoxError> {
        let mut g = self.inner.lock().unwrap();
        for h in hosts {
            g.hosts.insert(h.hostname.clone(), h.clone());
        }
        Ok(())
    }

    async fn host_cursor(&self, hostnames: &[String]) -> Result<Vec<HostCursorState>, BoxError> {
        let g = self.inner.lock().unwrap();
        Ok(hostnames
            .iter()
            .map(|h| g.host_cursors.get(h).cloned().unwrap_or_default())
            .collect())
    }

    async fn save_host_cursor(&self, hostname: &str, cursor: &str) -> Result<(), BoxError> {
        let mut g = self.inner.lock().unwrap();
        let entry = g.host_cursors.entry(hostname.to_owned()).or_default();
        entry.cursor = cursor.to_owned();
        g.saved_cursors
            .push((hostname.to_owned(), cursor.to_owned()));
        Ok(())
    }

    async fn on_host_drained(
        &self,
        hostname: &str,
        last_non_empty_cursor: &str,
    ) -> Result<(), BoxError> {
        let mut g = self.inner.lock().unwrap();
        let entry = g.host_cursors.entry(hostname.to_owned()).or_default();
        entry.cursor = last_non_empty_cursor.to_owned();
        entry.drained = true;
        g.drained
            .push((hostname.to_owned(), last_non_empty_cursor.to_owned()));
        Ok(())
    }

    async fn on_host_exhausted(
        &self,
        hostname: &str,
        err: &BackfillError,
        attempts: usize,
    ) -> Result<(), BoxError> {
        let mut g = self.inner.lock().unwrap();
        g.exhausted
            .push((hostname.to_owned(), attempts, err.to_string()));
        Ok(())
    }
}

struct RecordingHandler {
    handled: Mutex<Vec<Did>>,
    fail: AtomicBool,
    wait_lookups: Option<(Arc<MemStore>, usize)>,
}

impl RecordingHandler {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            handled: Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
            wait_lookups: None,
        })
    }

    fn wait_for_lookups(store: Arc<MemStore>, target: usize) -> Arc<Self> {
        Arc::new(Self {
            handled: Mutex::new(Vec::new()),
            fail: AtomicBool::new(false),
            wait_lookups: Some((store, target)),
        })
    }
}

#[async_trait]
impl Handler for RecordingHandler {
    async fn handle_repo(&self, did: &Did, _repo: &Repo, _commit: &Commit) -> Result<(), BoxError> {
        if let Some((store, target)) = &self.wait_lookups {
            store.wait_for_lookups(*target).await;
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err("handler rejected repo".into());
        }
        self.handled.lock().unwrap().push(did.clone());
        Ok(())
    }
}

async fn spawn_router(app: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// Spawn a simple relay serving a fixed list of hosts.
async fn spawn_relay(hosts: Vec<(&str, &str, i64)>) -> String {
    let hosts_json: Vec<serde_json::Value> = hosts
        .into_iter()
        .map(|(hostname, status, accounts)| {
            json!({
                "hostname": hostname,
                "status": status,
                "accountCount": accounts,
                "seq": 1,
            })
        })
        .collect();
    let app = Router::new().route(
        "/xrpc/com.atproto.sync.listHosts",
        get(move || {
            let h = hosts_json.clone();
            async move { Json(json!({ "hosts": h })) }
        }),
    );
    spawn_router(app).await
}

#[derive(Clone)]
struct SimplePdsEntry {
    did: Did,
    active: bool,
    car: Vec<u8>,
}

struct SimplePdsState {
    entries: Vec<(String, bool)>,
    cars: HashMap<String, Vec<u8>>,
    page_size: usize,
}

async fn spawn_simple_pds(entries: Vec<SimplePdsEntry>, page_size: usize) -> String {
    let cars: HashMap<String, Vec<u8>> = entries
        .iter()
        .map(|e| (e.did.to_string(), e.car.clone()))
        .collect();
    let list_entries: Vec<(String, bool)> = entries
        .iter()
        .map(|e| (e.did.to_string(), e.active))
        .collect();
    let state = Arc::new(SimplePdsState {
        entries: list_entries,
        cars,
        page_size: page_size.max(1),
    });

    let app = Router::new()
        .route(
            "/xrpc/com.atproto.sync.listRepos",
            get(
                |AxumState(st): AxumState<Arc<SimplePdsState>>,
                 Query(params): Query<HashMap<String, String>>| async move {
                    let offset: usize = params
                        .get("cursor")
                        .and_then(|c| c.parse().ok())
                        .unwrap_or(0);
                    let end = (offset + st.page_size).min(st.entries.len());
                    let slice = if offset < st.entries.len() {
                        &st.entries[offset..end]
                    } else {
                        &[]
                    };
                    let repos: Vec<serde_json::Value> = slice
                        .iter()
                        .map(|(did, active)| {
                            json!({
                                "did": did,
                                "head": "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454",
                                "rev": "3jzfcijpj2z2a",
                                "active": active,
                            })
                        })
                        .collect();
                    let next = if end < st.entries.len() {
                        Some(end.to_string())
                    } else {
                        None
                    };
                    let mut body = json!({ "repos": repos });
                    if let Some(c) = next {
                        body["cursor"] = json!(c);
                    }
                    Json(body)
                },
            ),
        )
        .route(
            "/xrpc/com.atproto.sync.getRepo",
            get(
                |AxumState(st): AxumState<Arc<SimplePdsState>>,
                 Query(params): Query<HashMap<String, String>>| async move {
                    let Some(did) = params.get("did") else {
                        return StatusCode::BAD_REQUEST.into_response();
                    };
                    match st.cars.get(did) {
                        Some(car) => (StatusCode::OK, car.clone()).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .with_state(state);

    spawn_router(app).await
}

fn map_builder(host_urls: HashMap<String, String>) -> HostClientBuilder {
    let http = reqwest::Client::new();
    Arc::new(move |hostname: &str| {
        let url = host_urls
            .get(hostname)
            .ok_or_else(|| format!("unknown test host {hostname}"))?;
        Ok(no_retry_sync_client_with_http(url, http.clone()))
    })
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn discovers_and_completes_happy_path_and_single_shot() {
    let did1 = make_did("alice");
    let did2 = make_did("bob");
    let (_, _, car1) = build_repo_car(&did1, 3);
    let (_, _, car2) = build_repo_car(&did2, 2);

    let pds_url = spawn_simple_pds(
        vec![
            SimplePdsEntry {
                did: did1.clone(),
                active: true,
                car: car1,
            },
            SimplePdsEntry {
                did: did2.clone(),
                active: true,
                car: car2,
            },
        ],
        1,
    )
    .await;
    let relay_url = spawn_relay(vec![("pds1.example.com", "active", 2)]).await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let progress_snapshots: Arc<Mutex<Vec<Stats>>> = Arc::new(Mutex::new(Vec::new()));
    let prog_clone = Arc::clone(&progress_snapshots);

    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds1.example.com".into(),
        pds_url,
    )])));
    opts.batch_size = Some(1);
    opts.on_progress = Some(Arc::new(move |s| {
        prog_clone.lock().unwrap().push(s);
    }));

    let engine = Engine::new(opts);
    engine.run(CancellationToken::new()).await.unwrap();

    // Single-shot enforcement.
    assert!(matches!(
        engine.run(CancellationToken::new()).await,
        Err(BackfillError::EngineAlreadyRan)
    ));

    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&did1].state, State::Complete);
    assert_eq!(g.state[&did2].state, State::Complete);
    assert_eq!(g.drained.len(), 1);
    assert_eq!(g.drained[0].0, "pds1.example.com");
    assert_eq!(g.saved_cursors.len(), 2);

    let stats = engine.stats();
    assert_eq!(stats.completed, 2);
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.repos_enumerated, 2);
    assert_eq!(stats.hosts_drained, 1);

    // on_progress completed count is monotonically non-decreasing.
    let snaps = progress_snapshots.lock().unwrap();
    assert!(!snaps.is_empty());
    for w in snaps.windows(2) {
        assert!(w[1].completed >= w[0].completed);
    }
}

#[tokio::test]
async fn validates_invalid_options() {
    let relay = no_retry_sync_client("http://127.0.0.1:1");
    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();

    // verify_commits without directory
    let mut opts = Options::new(relay.clone(), store.clone(), handler.clone());
    opts.verify_commits = Some(true);
    let err = Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, BackfillError::InvalidOptions(_)));

    // global_downloads == 0
    let mut opts = Options::new(relay.clone(), store.clone(), handler.clone());
    opts.global_downloads = Some(0);
    let err = Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, BackfillError::InvalidOptions(_)));

    // max_repo_bytes == 0
    let mut opts = Options::new(relay, store, handler);
    opts.max_repo_bytes = Some(0);
    let err = Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, BackfillError::InvalidOptions(_)));
}

#[tokio::test]
async fn skips_complete_and_inactive_and_tracks_active_flips() {
    let did_complete = make_did("complete");
    let did_inactive = make_did("inactive");
    let did_revived = make_did("revived");
    let did_tombstoned = make_did("tombstone");

    let (_, _, car_revived) = build_repo_car(&did_revived, 1);
    let (_, _, car_dummy) = build_repo_car(&did_complete, 1);

    let pds_url = spawn_simple_pds(
        vec![
            SimplePdsEntry {
                did: did_complete.clone(),
                active: true,
                car: car_dummy.clone(),
            },
            SimplePdsEntry {
                did: did_inactive.clone(),
                active: false,
                car: car_dummy.clone(),
            },
            SimplePdsEntry {
                did: did_revived.clone(),
                active: true,
                car: car_revived,
            },
            SimplePdsEntry {
                did: did_tombstoned.clone(),
                active: false,
                car: car_dummy,
            },
        ],
        10,
    )
    .await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 4)]).await;

    let store = Arc::new(MemStore::new());
    store.seed_did(did_complete.clone(), State::Complete, true);
    store.seed_did(did_revived.clone(), State::Discovered, false); // flips false -> true
    store.seed_did(did_tombstoned.clone(), State::Complete, true); // flips true -> false

    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    // Only did_revived should be downloaded & handled.
    assert_eq!(*handler.handled.lock().unwrap(), vec![did_revived.clone()]);
    let g = store.inner.lock().unwrap();
    assert_eq!(
        g.state[&did_inactive],
        StoreEntry {
            state: State::Discovered,
            active: false
        }
    );
    assert_eq!(
        g.state[&did_revived],
        StoreEntry {
            state: State::Complete,
            active: true
        }
    );
    assert_eq!(
        g.state[&did_tombstoned],
        StoreEntry {
            state: State::Complete,
            active: false
        }
    );
    // Two active flips recorded via on_update.
    assert_eq!(g.updates.len(), 2);
}

#[tokio::test]
async fn discover_only_never_downloads() {
    let did = make_did("discoveronly");
    let (_, _, car) = build_repo_car(&did, 1);
    let pds_url = spawn_simple_pds(
        vec![SimplePdsEntry {
            did: did.clone(),
            active: true,
            car,
        }],
        10,
    )
    .await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 1)]).await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));
    opts.discover_only = Some(true);

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    assert!(handler.handled.lock().unwrap().is_empty());
    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&did].state, State::Discovered);
    assert_eq!(g.drained.len(), 1);
}

#[tokio::test]
async fn transient_retry_then_succeeds_and_handler_error_fails() {
    let did_retry = make_did("retryme");
    let did_fail = make_did("failhandler");
    let (_, _, car_retry) = build_repo_car(&did_retry, 1);
    let (_, _, car_fail) = build_repo_car(&did_fail, 1);

    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts);
    let did_retry_s = did_retry.to_string();
    let did_fail_s = did_fail.to_string();

    let app = Router::new()
        .route(
            "/xrpc/com.atproto.sync.listRepos",
            get({
                let d1 = did_retry_s.clone();
                let d2 = did_fail_s.clone();
                move || {
                    let body = json!({
                        "repos": [
                            { "did": d1, "head": "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454", "rev": "3jzfcijpj2z2a", "active": true },
                            { "did": d2, "head": "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454", "rev": "3jzfcijpj2z2a", "active": true },
                        ]
                    });
                    async move { Json(body) }
                }
            }),
        )
        .route(
            "/xrpc/com.atproto.sync.getRepo",
            get(move |Query(p): Query<HashMap<String, String>>| {
                let attempts = Arc::clone(&attempts_clone);
                let d1 = did_retry_s.clone();
                let c1 = car_retry.clone();
                let c2 = car_fail.clone();
                async move {
                    if p.get("did").map(String::as_str) == Some(d1.as_str()) {
                        let n = attempts.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        return (StatusCode::OK, c1).into_response();
                    }
                    (StatusCode::OK, c2).into_response()
                }
            }),
        );
    let pds_url = spawn_router(app).await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 2)]).await;

    struct SelectiveHandler(Did);
    #[async_trait]
    impl Handler for SelectiveHandler {
        async fn handle_repo(&self, did: &Did, _r: &Repo, _c: &Commit) -> Result<(), BoxError> {
            if *did == self.0 {
                return Err("boom".into());
            }
            Ok(())
        }
    }

    let store = Arc::new(MemStore::new());
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        Arc::new(SelectiveHandler(did_fail.clone())),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));
    opts.max_retries = Some(2);
    opts.retry_base_delay = Some(Duration::ZERO);
    opts.retry_max_delay = Some(Duration::ZERO);

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&did_retry].state, State::Complete);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(g.state[&did_fail].state, State::Failed);
    assert_eq!(g.fails[&did_fail].1, 1); // handler errors are not transient
}

#[tokio::test]
async fn on_complete_failure_does_not_call_on_fail() {
    let did = make_did("oncompfail");
    let (_, _, car) = build_repo_car(&did, 1);
    let pds_url = spawn_simple_pds(
        vec![SimplePdsEntry {
            did: did.clone(),
            active: true,
            car,
        }],
        10,
    )
    .await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 1)]).await;

    let store = Arc::new(MemStore::new());
    store.inner.lock().unwrap().fail_on_complete = true;
    let handler = RecordingHandler::new();

    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));

    let err = Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, BackfillError::OnCompleteRecorded(_)));
    assert!(store.inner.lock().unwrap().fails.is_empty());
}

#[tokio::test]
async fn did_mismatched_car_fails_without_retry() {
    let requested = make_did("requested");
    let imposter = make_did("imposter");
    let (_, _, imposter_car) = build_repo_car(&imposter, 1);

    let pds_url = spawn_simple_pds(
        vec![SimplePdsEntry {
            did: requested.clone(),
            active: true,
            car: imposter_car,
        }],
        10,
    )
    .await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 1)]).await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));
    opts.max_retries = Some(3);
    opts.retry_base_delay = Some(Duration::ZERO);

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    assert!(handler.handled.lock().unwrap().is_empty());
    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&requested].state, State::Failed);
    assert_eq!(g.fails[&requested].1, 1);
    assert!(g.fails[&requested].2.contains("DID mismatch"));
}

#[tokio::test]
async fn boundary_truncated_car_retries_and_completes() {
    let did = make_did("trunc");
    let (_, _, full_car) = build_repo_car(&did, 20);
    let trunc_car = boundary_truncate_car(&full_car);
    assert!(Repo::load_car(&trunc_car).is_err());

    let serves = Arc::new(AtomicUsize::new(0));
    let serves_clone = Arc::clone(&serves);
    let did_s = did.to_string();

    let app = Router::new()
        .route(
            "/xrpc/com.atproto.sync.listRepos",
            get(move || {
                let d = did_s.clone();
                async move {
                    Json(json!({
                        "repos": [{ "did": d, "head": "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454", "rev": "3jzfcijpj2z2a", "active": true }]
                    }))
                }
            }),
        )
        .route(
            "/xrpc/com.atproto.sync.getRepo",
            get(move || {
                let n = serves_clone.fetch_add(1, Ordering::SeqCst);
                let body = if n < 2 {
                    trunc_car.clone()
                } else {
                    full_car.clone()
                };
                async move { (StatusCode::OK, body) }
            }),
        );
    let pds_url = spawn_router(app).await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 1)]).await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));
    opts.max_retries = Some(3);
    opts.retry_base_delay = Some(Duration::ZERO);
    opts.retry_max_delay = Some(Duration::ZERO);

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    assert_eq!(serves.load(Ordering::SeqCst), 3);
    assert_eq!(*handler.handled.lock().unwrap(), vec![did.clone()]);
    assert_eq!(
        store.inner.lock().unwrap().state[&did].state,
        State::Complete
    );
}

#[tokio::test]
async fn oversized_car_rejected_as_repo_too_large() {
    let did = make_did("oversized");
    let (_, _, car) = build_repo_car(&did, 5);
    let cap = (car.len() / 2) as u64;
    let pds_url = spawn_simple_pds(
        vec![SimplePdsEntry {
            did: did.clone(),
            active: true,
            car,
        }],
        10,
    )
    .await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 1)]).await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));
    opts.max_repo_bytes = Some(cap);
    opts.max_retries = Some(2);

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&did].state, State::Failed);
    assert_eq!(g.fails[&did].1, 1); // RepoTooLarge is non-transient
    assert!(g.fails[&did].2.contains("max_repo_bytes"));
}

#[tokio::test]
async fn download_timeout_fails_without_retry() {
    let did = make_did("hang");
    let did_s = did.to_string();
    let req_received = Arc::new(Notify::new());
    let req_received_srv = Arc::clone(&req_received);
    let app = Router::new()
        .route(
            "/xrpc/com.atproto.sync.listRepos",
            get(move || {
                let d = did_s.clone();
                async move {
                    Json(json!({
                        "repos": [{ "did": d, "head": "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454", "rev": "3jzfcijpj2z2a", "active": true }]
                    }))
                }
            }),
        )
        .route(
            "/xrpc/com.atproto.sync.getRepo",
            get(move || {
                let n = Arc::clone(&req_received_srv);
                async move {
                    n.notify_one();
                    std::future::pending::<StatusCode>().await
                }
            }),
        );
    let pds_url = spawn_router(app).await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 1)]).await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));
    opts.download_timeout = Some(Duration::from_secs(10));
    opts.max_retries = Some(3);

    // Pause the Tokio clock once the hanging request reaches the server so
    // the 10 s timeout fires immediately with zero wall-clock sleep.
    tokio::spawn(async move {
        req_received.notified().await;
        tokio::time::pause();
    });

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&did].state, State::Failed);
    assert_eq!(g.fails[&did].1, 1);
    assert!(g.fails[&did].2.contains("download_timeout"));
}

#[tokio::test]
async fn rate_limit_429_honored_and_parked_host_holds_no_slot() {
    let did_a = make_did("hosta");
    let did_b = make_did("hostb");
    let (_, _, car_a) = build_repo_car(&did_a, 1);
    let (_, _, car_b) = build_repo_car(&did_b, 1);

    let a_calls = Arc::new(AtomicUsize::new(0));
    let a_calls_clone = Arc::clone(&a_calls);
    let a_429_sent = Arc::new(Notify::new());
    let a_429_sent_srv = Arc::clone(&a_429_sent);
    let did_a_s = did_a.to_string();
    let did_b_s = did_b.to_string();

    // Host A returns 429 with Retry-After: 60 on first call, then 200.
    let app_a = Router::new()
        .route(
            "/xrpc/com.atproto.sync.listRepos",
            get(move || {
                let d = did_a_s.clone();
                async move {
                    Json(json!({
                        "repos": [{ "did": d, "head": "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454", "rev": "3jzfcijpj2z2a", "active": true }]
                    }))
                }
            }),
        )
        .route(
            "/xrpc/com.atproto.sync.getRepo",
            get(move || {
                let n = a_calls_clone.fetch_add(1, Ordering::SeqCst);
                let car = car_a.clone();
                let sent = Arc::clone(&a_429_sent_srv);
                async move {
                    if n == 0 {
                        sent.notify_one();
                        let mut headers = HeaderMap::new();
                        headers.insert("retry-after", HeaderValue::from_static("60"));
                        return (StatusCode::TOO_MANY_REQUESTS, headers).into_response();
                    }
                    (StatusCode::OK, car).into_response()
                }
            }),
        );
    // Gate host B's listRepos until host A has returned 429 so host A is
    // guaranteed to hit the single download slot first and park before B runs.
    let a_429_for_b = Arc::clone(&a_429_sent);
    let app_b = Router::new()
        .route(
            "/xrpc/com.atproto.sync.listRepos",
            get(move || {
                let d = did_b_s.clone();
                let wait = Arc::clone(&a_429_for_b);
                async move {
                    wait.notified().await;
                    Json(json!({
                        "repos": [{ "did": d, "head": "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454", "rev": "3jzfcijpj2z2a", "active": true }]
                    }))
                }
            }),
        )
        .route(
            "/xrpc/com.atproto.sync.getRepo",
            get(move || {
                let car = car_b.clone();
                async move { (StatusCode::OK, car).into_response() }
            }),
        );
    let pds_a_url = spawn_router(app_a).await;
    let pds_b_url = spawn_router(app_b).await;
    let relay_url = spawn_relay(vec![
        ("a.example.com", "active", 10),
        ("b.example.com", "active", 5),
    ])
    .await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let rl_waits: Arc<Mutex<Vec<(String, Duration)>>> = Arc::new(Mutex::new(Vec::new()));
    let rl_waits_clone = Arc::clone(&rl_waits);

    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([
        ("a.example.com".into(), pds_a_url),
        ("b.example.com".into(), pds_b_url),
    ])));
    // Single fleet-wide download slot: host A parked on 429 must NOT block host B!
    opts.global_downloads = Some(1);
    opts.rate_limit_max_wait = Some(Duration::from_secs(60));
    opts.retry_base_delay = Some(Duration::ZERO);
    opts.on_rate_limit_wait = Some(Arc::new(move |host, d| {
        rl_waits_clone.lock().unwrap().push((host.to_owned(), d));
    }));

    // Once host B completes while host A is still parked on its 60 s Retry-After,
    // pause the clock so host A's rate-limit wait advances immediately.
    let store_watch = Arc::clone(&store);
    let a_calls_watch = Arc::clone(&a_calls);
    tokio::spawn(async move {
        store_watch.on_complete_notify.notified().await;
        assert_eq!(
            a_calls_watch.load(Ordering::SeqCst),
            1,
            "host B must complete while host A is still parked"
        );
        tokio::time::pause();
    });

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&did_a].state, State::Complete);
    assert_eq!(g.state[&did_b].state, State::Complete);
    assert!(a_calls.load(Ordering::SeqCst) >= 2);
    assert!(!rl_waits.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cross_host_did_deduplicated_and_claim_gates_second_host_cursor() {
    let shared_did = make_did("migrating");
    let (_, _, car) = build_repo_car(&shared_did, 1);

    let pds_a_url = spawn_simple_pds(
        vec![SimplePdsEntry {
            did: shared_did.clone(),
            active: true,
            car: car.clone(),
        }],
        10,
    )
    .await;
    let pds_b_url = spawn_simple_pds(
        vec![SimplePdsEntry {
            did: shared_did.clone(),
            active: true,
            car,
        }],
        10,
    )
    .await;
    let relay_url = spawn_relay(vec![
        ("a.example.com", "active", 10),
        ("b.example.com", "active", 10),
    ])
    .await;

    let store = Arc::new(MemStore::new());
    // Hold the winning handler until both hosts have looked up the shared DID
    // so both hosts observe the shared DID concurrently with no sleep.
    let handler = RecordingHandler::wait_for_lookups(Arc::clone(&store), 2);

    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([
        ("a.example.com".into(), pds_a_url),
        ("b.example.com".into(), pds_b_url),
    ])));

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    // Handler must run EXACTLY ONCE across both hosts!
    assert_eq!(handler.handled.lock().unwrap().len(), 1);
    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&shared_did].state, State::Complete);
    assert_eq!(g.drained.len(), 2);
}

#[tokio::test]
async fn final_relist_discovers_new_host_and_retries_transient_list_hosts() {
    let did_a = make_did("hosta");
    let did_b = make_did("hostb");
    let (_, _, car_a) = build_repo_car(&did_a, 1);
    let (_, _, car_b) = build_repo_car(&did_b, 1);

    let pds_a_url = spawn_simple_pds(
        vec![SimplePdsEntry {
            did: did_a.clone(),
            active: true,
            car: car_a,
        }],
        10,
    )
    .await;
    let pds_b_url = spawn_simple_pds(
        vec![SimplePdsEntry {
            did: did_b.clone(),
            active: true,
            car: car_b,
        }],
        10,
    )
    .await;

    // Relay: 1st call -> 503 (transient), 2nd call -> [host A], 3rd+ call -> [host A, host B].
    let list_calls = Arc::new(AtomicUsize::new(0));
    let list_calls_clone = Arc::clone(&list_calls);
    let relay_app = Router::new().route(
        "/xrpc/com.atproto.sync.listHosts",
        get(move || {
            let n = list_calls_clone.fetch_add(1, Ordering::SeqCst);
            async move {
                if n == 0 {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                if n == 1 {
                    return Json(json!({
                        "hosts": [{ "hostname": "a.example.com", "status": "active", "accountCount": 1, "seq": 1 }]
                    }))
                    .into_response();
                }
                Json(json!({
                    "hosts": [
                        { "hostname": "a.example.com", "status": "active", "accountCount": 1, "seq": 1 },
                        { "hostname": "b.example.com", "status": "active", "accountCount": 1, "seq": 2 }
                    ]
                }))
                .into_response()
            }
        }),
    );
    let relay_url = spawn_router(relay_app).await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([
        ("a.example.com".into(), pds_a_url),
        ("b.example.com".into(), pds_b_url),
    ])));
    opts.host_backoff_base = Some(Duration::ZERO);
    opts.host_backoff_max = Some(Duration::ZERO);

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&did_a].state, State::Complete);
    assert_eq!(g.state[&did_b].state, State::Complete);
    assert_eq!(g.drained.len(), 2);
}

#[tokio::test]
async fn max_pages_per_host_exhausts_endless_pagination_without_blocking_healthy_host() {
    let did_ok = make_did("healthy");
    let (_, _, car_ok) = build_repo_car(&did_ok, 1);
    let pds_ok_url = spawn_simple_pds(
        vec![SimplePdsEntry {
            did: did_ok.clone(),
            active: true,
            car: car_ok,
        }],
        10,
    )
    .await;

    // Endless PDS returns a unique cursor on every page.
    let page_num = Arc::new(AtomicUsize::new(0));
    let page_num_clone = Arc::clone(&page_num);
    let endless_app = Router::new().route(
        "/xrpc/com.atproto.sync.listRepos",
        get(move || {
            let n = page_num_clone.fetch_add(1, Ordering::SeqCst);
            async move {
                let did = make_did(&format!("endless{n}"));
                Json(json!({
                    "cursor": format!("page-{n}"),
                    "repos": [{ "did": did.as_str(), "head": "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454", "rev": "3jzfcijpj2z2a", "active": false }]
                }))
            }
        }),
    );
    let endless_url = spawn_router(endless_app).await;
    let relay_url = spawn_relay(vec![
        ("endless.example.com", "active", 10),
        ("healthy.example.com", "active", 1),
    ])
    .await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([
        ("endless.example.com".into(), endless_url),
        ("healthy.example.com".into(), pds_ok_url),
    ])));
    opts.max_pages_per_host = Some(3);

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&did_ok].state, State::Complete);
    assert_eq!(g.drained.len(), 1);
    assert_eq!(g.drained[0].0, "healthy.example.com");
    assert_eq!(g.exhausted.len(), 1);
    assert_eq!(g.exhausted[0].0, "endless.example.com");
    assert!(g.exhausted[0].2.contains("page limit"));
}

#[tokio::test]
async fn resumes_from_per_host_cursor() {
    let did1 = make_did("page1");
    let did2 = make_did("page2");
    let (_, _, car1) = build_repo_car(&did1, 1);
    let (_, _, car2) = build_repo_car(&did2, 1);

    let pds_url = spawn_simple_pds(
        vec![
            SimplePdsEntry {
                did: did1.clone(),
                active: true,
                car: car1,
            },
            SimplePdsEntry {
                did: did2.clone(),
                active: true,
                car: car2,
            },
        ],
        1,
    )
    .await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 2)]).await;

    let store = Arc::new(MemStore::new());
    // Seed cursor "1" so page 0 (did1) is skipped and only page 1 (did2) is enumerated.
    store.seed_host_cursor("pds.example.com", "1", false);

    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    assert_eq!(*handler.handled.lock().unwrap(), vec![did2.clone()]);
    assert!(!store.inner.lock().unwrap().state.contains_key(&did1));
}

#[tokio::test]
async fn verify_commits_with_directory_accepts_valid_and_rejects_wrong_key() {
    let did_good = make_did("goodsig");
    let did_bad = make_did("badsig");
    let (sk_good, _, car_good) = build_repo_car(&did_good, 1);
    let (_, _, car_bad) = build_repo_car(&did_bad, 1);
    let wrong_sk = P256SigningKey::generate();

    let good_multibase = sk_good.public_key().did_key();
    let bad_multibase = wrong_sk.public_key().did_key();
    let good_key_mb = good_multibase.strip_prefix("did:key:").unwrap().to_owned();
    let bad_key_mb = bad_multibase.strip_prefix("did:key:").unwrap().to_owned();

    let did_good_s = did_good.to_string();
    let did_bad_s = did_bad.to_string();

    // Mock PLC directory serving DID documents for both DIDs.
    let plc_app = Router::new().route(
        "/{did}",
        get(
            move |axum::extract::Path(did): axum::extract::Path<String>| {
                let g_did = did_good_s.clone();
                let b_did = did_bad_s.clone();
                let g_mb = good_key_mb.clone();
                let b_mb = bad_key_mb.clone();
                async move {
                    let mb = if did == g_did {
                        g_mb
                    } else if did == b_did {
                        b_mb
                    } else {
                        return StatusCode::NOT_FOUND.into_response();
                    };
                    Json(json!({
                        "id": did,
                        "alsoKnownAs": [],
                        "verificationMethod": [{
                            "id": format!("{did}#atproto"),
                            "type": "Multikey",
                            "controller": did,
                            "publicKeyMultibase": mb,
                        }],
                        "service": []
                    }))
                    .into_response()
                }
            },
        ),
    );
    let plc_url = spawn_router(plc_app).await;
    let dir = Arc::new(Directory::with_plc_url(&plc_url));

    let pds_url = spawn_simple_pds(
        vec![
            SimplePdsEntry {
                did: did_good.clone(),
                active: true,
                car: car_good,
            },
            SimplePdsEntry {
                did: did_bad.clone(),
                active: true,
                car: car_bad,
            },
        ],
        10,
    )
    .await;
    let relay_url = spawn_relay(vec![("pds.example.com", "active", 2)]).await;

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(HashMap::from([(
        "pds.example.com".into(),
        pds_url,
    )])));
    opts.verify_commits = Some(true);
    opts.directory = Some(dir);

    Engine::new(opts)
        .run(CancellationToken::new())
        .await
        .unwrap();

    let g = store.inner.lock().unwrap();
    assert_eq!(g.state[&did_good].state, State::Complete);
    assert_eq!(g.state[&did_bad].state, State::Failed);
    assert!(g.fails[&did_bad].2.contains("verification failed"));
    assert_eq!(*handler.handled.lock().unwrap(), vec![did_good]);
}

#[tokio::test]
async fn fleet_caps_global_downloads_and_max_active_hosts() {
    let mut host_urls = HashMap::new();
    let mut relay_hosts = Vec::new();
    let in_flight_dl = Arc::new(AtomicUsize::new(0));
    let max_dl = Arc::new(AtomicUsize::new(0));

    let overlap_barrier = Arc::new(tokio::sync::Barrier::new(2));

    for i in 0..4 {
        let hostname = format!("pds{i}.example.com");
        let did = make_did(&format!("fleet{i}"));
        let (_, _, car) = build_repo_car(&did, 1);
        let did_s = did.to_string();
        let in_flight = Arc::clone(&in_flight_dl);
        let max_seen = Arc::clone(&max_dl);
        let barrier = Arc::clone(&overlap_barrier);

        let app = Router::new()
            .route(
                "/xrpc/com.atproto.sync.listRepos",
                get(move || {
                    let d = did_s.clone();
                    async move {
                        Json(json!({
                            "repos": [{ "did": d, "head": "bafyreie5cvv4h45feadgeuwhbcutmh6t2ceseocckahdoe6uat64zmz454", "rev": "3jzfcijpj2z2a", "active": true }]
                        }))
                    }
                }),
            )
            .route(
                "/xrpc/com.atproto.sync.getRepo",
                get(move || {
                    let in_flight = Arc::clone(&in_flight);
                    let max_seen = Arc::clone(&max_seen);
                    let barrier = Arc::clone(&barrier);
                    let car = car.clone();
                    async move {
                        let cur = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_seen.fetch_max(cur, Ordering::SeqCst);
                        let _ = tokio::time::timeout(Duration::from_secs(2), barrier.wait()).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                        (StatusCode::OK, car)
                    }
                }),
            );
        let url = spawn_router(app).await;
        host_urls.insert(hostname.clone(), url);
        relay_hosts.push((hostname, "active", 1i64));
    }

    let relay_hosts_ref: Vec<(&str, &str, i64)> = relay_hosts
        .iter()
        .map(|(h, s, c)| (h.as_str(), *s, *c))
        .collect();
    let relay_url = spawn_relay(relay_hosts_ref).await;

    let max_active_seen = Arc::new(AtomicUsize::new(0));
    let max_active_clone = Arc::clone(&max_active_seen);

    let store = Arc::new(MemStore::new());
    let handler = RecordingHandler::new();
    let mut opts = Options::new(
        no_retry_sync_client(&relay_url),
        store.clone(),
        handler.clone(),
    );
    opts.new_host_client = Some(map_builder(host_urls));
    opts.global_downloads = Some(2);
    opts.max_active_hosts = Some(2);
    opts.on_progress = Some(Arc::new(move |stats| {
        if stats.active_hosts > 0 {
            max_active_clone.fetch_max(stats.active_hosts as usize, Ordering::SeqCst);
        }
    }));

    let engine = Engine::new(opts);
    engine.run(CancellationToken::new()).await.unwrap();

    assert_eq!(engine.stats().completed, 4);
    assert_eq!(engine.stats().hosts_drained, 4);
    assert!(
        max_dl.load(Ordering::SeqCst) <= 2,
        "global_downloads cap exceeded: {}",
        max_dl.load(Ordering::SeqCst)
    );
    assert!(
        max_active_seen.load(Ordering::SeqCst) <= 2,
        "max_active_hosts cap exceeded: {}",
        max_active_seen.load(Ordering::SeqCst)
    );
}
