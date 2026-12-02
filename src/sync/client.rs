use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use serde::Deserialize;

use crate::syntax::Did;

use crate::sync::{
    DEFAULT_MAX_REPO_CAR_BYTES, DownloadedRepo, ListEntryError, ListHostsEntry, ListHostsPage,
    ListReposEntry, ListReposPage, RepoCarStream, RepoEntry, SyncError,
};

const GET_REPO_NSID: &str = "com.atproto.sync.getRepo";
const LIST_REPOS_NSID: &str = "com.atproto.sync.listRepos";
const LIST_HOSTS_NSID: &str = "com.atproto.sync.listHosts";

/// Bounds opaque pagination state retained in memory and echoed into
/// subsequent request URLs.
pub const MAX_CURSOR_LENGTH: usize = 4 << 10;

/// Prevents a server from keeping a pagination loop alive forever with unique
/// cursors that never enumerate anything.
pub const MAX_CONSECUTIVE_EMPTY_PAGES: usize = 10;

/// Bounds advisory fields (`rev`, `head`, `status`) before callers persist or
/// log them.
pub const MAX_LIST_METADATA_LENGTH: usize = 4 << 10;

#[derive(Deserialize)]
struct WireListReposOutput {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    repos: Vec<WireRepoRef>,
}

#[derive(Deserialize)]
struct WireRepoRef {
    did: String,
    #[serde(default)]
    head: String,
    #[serde(default)]
    rev: String,
    #[serde(default)]
    active: Option<bool>,
}

#[derive(Deserialize)]
struct WireListHostsOutput {
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    hosts: Vec<WireHostInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireHostInfo {
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    account_count: Option<i64>,
    #[serde(default)]
    seq: Option<i64>,
}

/// A client for the `com.atproto.sync.*` XRPC namespace.
pub struct SyncClient {
    xrpc: crate::xrpc::Client,
    // Retained for future identity-verified sync operations.
    #[allow(dead_code)]
    identity: Option<Arc<crate::identity::Directory>>,
}

impl SyncClient {
    /// Create a new `SyncClient` backed by an XRPC client without identity resolution.
    pub fn new(xrpc: crate::xrpc::Client) -> Self {
        SyncClient {
            xrpc,
            identity: None,
        }
    }

    /// Create a new `SyncClient` with an identity directory for DID verification.
    pub fn with_identity(xrpc: crate::xrpc::Client, dir: Arc<crate::identity::Directory>) -> Self {
        SyncClient {
            xrpc,
            identity: Some(dir),
        }
    }

    /// Download an entire repository as a CAR file and parse the commit and blocks.
    ///
    /// Calls `com.atproto.sync.getRepo` with the given DID and decodes the CAR
    /// as it streams in. Bodies over [`DEFAULT_MAX_REPO_CAR_BYTES`] are
    /// rejected.
    pub async fn get_repo(&self, did: &Did) -> Result<DownloadedRepo, SyncError> {
        let mut car = self.get_repo_car_stream(did).await?;
        let mut reader = crate::car::IncrementalReader::new();
        let mut blocks = Vec::new();
        let mut size = 0;
        while let Some(chunk) = car.next().await {
            let chunk = chunk?;
            size += chunk.len();
            if size > DEFAULT_MAX_REPO_CAR_BYTES {
                return Err(crate::xrpc::Error::ResponseTooLarge {
                    size: size as u64,
                    limit: DEFAULT_MAX_REPO_CAR_BYTES as u64,
                }
                .into());
            }
            reader.push(&chunk);
            while let Some(block) = reader.next_block()? {
                blocks.push(block);
            }
        }
        reader.finish()?;

        let root_cid = reader
            .roots()
            .and_then(|roots| roots.first())
            .ok_or_else(|| SyncError::Sync("CAR has no roots".into()))?;

        let root_block = blocks
            .iter()
            .find(|b| b.cid == *root_cid)
            .ok_or_else(|| SyncError::Sync("root block not found in CAR".into()))?;

        let commit = crate::repo::Commit::from_cbor(&root_block.data)?;

        Ok(DownloadedRepo {
            did: commit.did.clone(),
            commit,
            blocks,
        })
    }

    /// Download an entire repository as raw CAR bytes, up to 512 MB.
    pub async fn get_repo_car(&self, did: &Did) -> Result<Vec<u8>, SyncError> {
        let params = serde_json::json!({ "did": did.as_str() });
        Ok(self
            .xrpc
            .query_raw("com.atproto.sync.getRepo", &params)
            .await?)
    }

    /// Stream an entire repository's raw CAR bytes as they arrive.
    ///
    /// No size limit applies; the caller must bound how much it reads. Feed the
    /// chunks to a [`car::IncrementalReader`](crate::car::IncrementalReader) to
    /// decode blocks without buffering the whole repo.
    pub async fn get_repo_car_stream(&self, did: &Did) -> Result<RepoCarStream, SyncError> {
        let (stream, _) = self.get_repo_car_stream_with_host(did, None).await?;
        Ok(stream)
    }

    /// Stream an entire repository's raw CAR bytes as they arrive, also
    /// returning the final post-redirect host (`host` or `host:port`) that
    /// served the CAR.
    ///
    /// If `since` is `Some` and non-empty, requests a diff from that revision.
    pub async fn get_repo_car_stream_with_host(
        &self,
        did: &Did,
        since: Option<&str>,
    ) -> Result<(RepoCarStream, String), SyncError> {
        let params = match since.filter(|s| !s.is_empty()) {
            Some(rev) => serde_json::json!({ "did": did.as_str(), "since": rev }),
            None => serde_json::json!({ "did": did.as_str() }),
        };
        let resp = self.xrpc.query_response(GET_REPO_NSID, &params).await?;
        let host = match (resp.url().host_str(), resp.url().port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            (None, _) => String::new(),
        };
        let stream = resp
            .bytes_stream()
            .map(|chunk| chunk.map_err(|e| crate::xrpc::Error::Network(e).into()))
            .boxed();
        Ok((stream, host))
    }

    /// Access the underlying XRPC client.
    pub fn xrpc(&self) -> &crate::xrpc::Client {
        &self.xrpc
    }

    /// Remaining park duration for `com.atproto.sync.getRepo` on this client's
    /// host, or `None` if not currently parked.
    pub fn get_repo_rate_limited_remaining(&self) -> Option<Duration> {
        self.xrpc.rate_limited_remaining(GET_REPO_NSID)
    }

    /// Sleep while `com.atproto.sync.getRepo` is parked for this client's host
    /// and return how long was waited.
    pub async fn wait_get_repo_rate_limit(&self) -> Duration {
        self.xrpc.wait_rate_limit(GET_REPO_NSID).await
    }

    /// Paginate through repositories on the service starting at `start_cursor`,
    /// yielding one [`ListReposPage`] at a time.
    ///
    /// Per-entry parse errors are yielded as [`SyncError::ListEntry`] without
    /// terminating iteration; transport and protocol errors terminate iteration.
    pub fn list_repos_pages(&self, limit: u32, start_cursor: &str) -> ListReposPager<'_> {
        ListReposPager::new(self, limit, start_cursor)
    }

    /// Paginate through upstream hosts known by a relay starting at
    /// `start_cursor`, yielding one [`ListHostsPage`] at a time.
    ///
    /// Malformed entries are yielded as [`SyncError::ListEntry`] without
    /// terminating iteration; transport and protocol errors terminate iteration.
    pub fn list_hosts_pages(&self, limit: u32, start_cursor: &str) -> ListHostsPager<'_> {
        ListHostsPager::new(self, limit, start_cursor)
    }

    /// List a single page of repositories available on a PDS or relay.
    pub async fn list_repos(
        &self,
        cursor: Option<&str>,
    ) -> Result<(Vec<RepoEntry>, Option<String>), SyncError> {
        let params = match cursor.filter(|c| !c.is_empty()) {
            Some(c) => serde_json::json!({ "cursor": c }),
            None => serde_json::json!({}),
        };
        let out: WireListReposOutput = self.xrpc.query(LIST_REPOS_NSID, &params).await?;
        let mut entries = Vec::with_capacity(out.repos.len());
        for r in out.repos {
            let did = Did::try_from(r.did.as_str())
                .map_err(|e| SyncError::Sync(format!("invalid DID in listRepos: {e}")))?;
            let head: crate::cbor::Cid = r
                .head
                .parse()
                .map_err(|e| SyncError::Sync(format!("invalid head CID in listRepos: {e}")))?;
            entries.push(RepoEntry { did, head });
        }
        let next = out.cursor.filter(|c| !c.is_empty());
        Ok((entries, next))
    }
}

/// Async pager for `com.atproto.sync.listRepos`.
pub struct ListReposPager<'a> {
    client: &'a SyncClient,
    limit: u32,
    cursor: String,
    seen: HashSet<String>,
    empty_pages: usize,
    done: bool,
    init_err: Option<SyncError>,
    pending_errors: VecDeque<ListEntryError>,
    pending_page: Option<ListReposPage>,
    deferred_err: Option<SyncError>,
}

impl<'a> ListReposPager<'a> {
    fn new(client: &'a SyncClient, limit: u32, start_cursor: &str) -> Self {
        let mut init_err = None;
        if limit == 0 {
            init_err = Some(SyncError::Sync(
                "sync: listRepos limit must be positive".into(),
            ));
        } else if start_cursor.len() > MAX_CURSOR_LENGTH {
            init_err = Some(SyncError::Sync(format!(
                "sync: listRepos cursor exceeds {MAX_CURSOR_LENGTH} bytes"
            )));
        }
        let mut seen = HashSet::new();
        if !start_cursor.is_empty() {
            seen.insert(start_cursor.to_owned());
        }
        Self {
            client,
            limit,
            cursor: start_cursor.to_owned(),
            seen,
            empty_pages: 0,
            done: false,
            init_err,
            pending_errors: VecDeque::new(),
            pending_page: None,
            deferred_err: None,
        }
    }

    /// Advance to the next page or per-entry error. Returns `None` when
    /// pagination is complete.
    pub async fn next(&mut self) -> Option<Result<ListReposPage, SyncError>> {
        if let Some(err) = self.init_err.take() {
            self.done = true;
            return Some(Err(err));
        }
        if let Some(entry_err) = self.pending_errors.pop_front() {
            return Some(Err(SyncError::ListEntry(entry_err)));
        }
        if let Some(page) = self.pending_page.take() {
            return Some(Ok(page));
        }
        if let Some(err) = self.deferred_err.take() {
            self.done = true;
            return Some(Err(err));
        }
        if self.done {
            return None;
        }

        loop {
            let params = if self.cursor.is_empty() {
                serde_json::json!({ "limit": self.limit })
            } else {
                serde_json::json!({ "limit": self.limit, "cursor": self.cursor })
            };
            let out: WireListReposOutput =
                match self.client.xrpc.query(LIST_REPOS_NSID, &params).await {
                    Ok(out) => out,
                    Err(e) => {
                        self.done = true;
                        return Some(Err(e.into()));
                    }
                };
            if out.repos.len() > self.limit as usize {
                self.done = true;
                return Some(Err(SyncError::Sync(format!(
                    "sync: listRepos returned {} entries with limit {}",
                    out.repos.len(),
                    self.limit
                ))));
            }
            let next = out.cursor.unwrap_or_default();
            if next.len() > MAX_CURSOR_LENGTH {
                self.done = true;
                return Some(Err(SyncError::Sync(format!(
                    "sync: listRepos cursor exceeds {MAX_CURSOR_LENGTH} bytes"
                ))));
            }
            if out.repos.is_empty() {
                self.empty_pages += 1;
                if self.empty_pages > MAX_CONSECUTIVE_EMPTY_PAGES {
                    self.done = true;
                    return Some(Err(SyncError::Sync(format!(
                        "sync: listRepos exceeded {MAX_CONSECUTIVE_EMPTY_PAGES} consecutive empty pages"
                    ))));
                }
            } else {
                self.empty_pages = 0;
            }
            // Only entries-empty AND cursor-empty is terminal.
            if out.repos.is_empty() && next.is_empty() {
                self.done = true;
                return None;
            }

            let mut batch = Vec::with_capacity(out.repos.len());
            for (i, r) in out.repos.into_iter().enumerate() {
                if r.rev.len() > MAX_LIST_METADATA_LENGTH || r.head.len() > MAX_LIST_METADATA_LENGTH
                {
                    self.pending_errors.push_back(ListEntryError {
                        endpoint: "listRepos",
                        index: i,
                        message: format!("rev or head exceeds {MAX_LIST_METADATA_LENGTH} bytes"),
                    });
                    continue;
                }
                let did = match Did::try_from(r.did.as_str()) {
                    Ok(d) => d,
                    Err(e) => {
                        self.pending_errors.push_back(ListEntryError {
                            endpoint: "listRepos",
                            index: i,
                            message: e.to_string(),
                        });
                        continue;
                    }
                };
                batch.push(ListReposEntry {
                    did,
                    rev: r.rev,
                    head: r.head,
                    active: r.active.unwrap_or(true),
                });
            }

            if !batch.is_empty() || !next.is_empty() {
                self.pending_page = Some(ListReposPage {
                    entries: batch,
                    next_cursor: next.clone(),
                });
            }

            if next.is_empty() {
                self.done = true;
            } else if !self.seen.insert(next.clone()) {
                self.deferred_err = Some(SyncError::Sync(format!(
                    "sync: listRepos cursor loop at {next:?}"
                )));
            } else {
                self.cursor = next;
            }

            if let Some(entry_err) = self.pending_errors.pop_front() {
                return Some(Err(SyncError::ListEntry(entry_err)));
            }
            if let Some(page) = self.pending_page.take() {
                return Some(Ok(page));
            }
            if let Some(err) = self.deferred_err.take() {
                self.done = true;
                return Some(Err(err));
            }
            if self.done {
                return None;
            }
        }
    }
}

/// Async pager for `com.atproto.sync.listHosts`.
pub struct ListHostsPager<'a> {
    client: &'a SyncClient,
    limit: u32,
    cursor: String,
    seen: HashSet<String>,
    empty_pages: usize,
    done: bool,
    init_err: Option<SyncError>,
    pending_errors: VecDeque<ListEntryError>,
    pending_page: Option<ListHostsPage>,
    deferred_err: Option<SyncError>,
}

impl<'a> ListHostsPager<'a> {
    fn new(client: &'a SyncClient, limit: u32, start_cursor: &str) -> Self {
        let mut init_err = None;
        if limit == 0 {
            init_err = Some(SyncError::Sync(
                "sync: listHosts limit must be positive".into(),
            ));
        } else if start_cursor.len() > MAX_CURSOR_LENGTH {
            init_err = Some(SyncError::Sync(format!(
                "sync: listHosts cursor exceeds {MAX_CURSOR_LENGTH} bytes"
            )));
        }
        let mut seen = HashSet::new();
        if !start_cursor.is_empty() {
            seen.insert(start_cursor.to_owned());
        }
        Self {
            client,
            limit,
            cursor: start_cursor.to_owned(),
            seen,
            empty_pages: 0,
            done: false,
            init_err,
            pending_errors: VecDeque::new(),
            pending_page: None,
            deferred_err: None,
        }
    }

    /// Advance to the next page or per-entry error. Returns `None` when
    /// pagination is complete.
    pub async fn next(&mut self) -> Option<Result<ListHostsPage, SyncError>> {
        if let Some(err) = self.init_err.take() {
            self.done = true;
            return Some(Err(err));
        }
        if let Some(entry_err) = self.pending_errors.pop_front() {
            return Some(Err(SyncError::ListEntry(entry_err)));
        }
        if let Some(page) = self.pending_page.take() {
            return Some(Ok(page));
        }
        if let Some(err) = self.deferred_err.take() {
            self.done = true;
            return Some(Err(err));
        }
        if self.done {
            return None;
        }

        loop {
            let params = if self.cursor.is_empty() {
                serde_json::json!({ "limit": self.limit })
            } else {
                serde_json::json!({ "limit": self.limit, "cursor": self.cursor })
            };
            let out: WireListHostsOutput =
                match self.client.xrpc.query(LIST_HOSTS_NSID, &params).await {
                    Ok(out) => out,
                    Err(e) => {
                        self.done = true;
                        return Some(Err(e.into()));
                    }
                };
            if out.hosts.len() > self.limit as usize {
                self.done = true;
                return Some(Err(SyncError::Sync(format!(
                    "sync: listHosts returned {} entries with limit {}",
                    out.hosts.len(),
                    self.limit
                ))));
            }
            let next = out.cursor.unwrap_or_default();
            if next.len() > MAX_CURSOR_LENGTH {
                self.done = true;
                return Some(Err(SyncError::Sync(format!(
                    "sync: listHosts cursor exceeds {MAX_CURSOR_LENGTH} bytes"
                ))));
            }
            if out.hosts.is_empty() {
                self.empty_pages += 1;
                if self.empty_pages > MAX_CONSECUTIVE_EMPTY_PAGES {
                    self.done = true;
                    return Some(Err(SyncError::Sync(format!(
                        "sync: listHosts exceeded {MAX_CONSECUTIVE_EMPTY_PAGES} consecutive empty pages"
                    ))));
                }
            } else {
                self.empty_pages = 0;
            }
            if out.hosts.is_empty() && next.is_empty() {
                self.done = true;
                return None;
            }

            let mut entries = Vec::with_capacity(out.hosts.len());
            for (i, host) in out.hosts.into_iter().enumerate() {
                if host.hostname.is_empty() {
                    self.pending_errors.push_back(ListEntryError {
                        endpoint: "listHosts",
                        index: i,
                        message: "empty hostname".into(),
                    });
                    continue;
                }
                let status = host.status.unwrap_or_default();
                if status.len() > MAX_LIST_METADATA_LENGTH {
                    self.pending_errors.push_back(ListEntryError {
                        endpoint: "listHosts",
                        index: i,
                        message: format!("status exceeds {MAX_LIST_METADATA_LENGTH} bytes"),
                    });
                    continue;
                }
                let account_count = host.account_count.unwrap_or(0);
                let seq = host.seq.unwrap_or(0);
                if account_count < 0 || seq < 0 {
                    self.pending_errors.push_back(ListEntryError {
                        endpoint: "listHosts",
                        index: i,
                        message: "negative accountCount or seq".into(),
                    });
                    continue;
                }
                entries.push(ListHostsEntry {
                    hostname: host.hostname,
                    status,
                    account_count,
                    seq,
                });
            }

            if !entries.is_empty() || !next.is_empty() {
                self.pending_page = Some(ListHostsPage {
                    entries,
                    next_cursor: next.clone(),
                });
            }

            if next.is_empty() {
                self.done = true;
            } else if !self.seen.insert(next.clone()) {
                self.deferred_err = Some(SyncError::Sync(format!(
                    "sync: listHosts cursor loop at {next:?}"
                )));
            } else {
                self.cursor = next;
            }

            if let Some(entry_err) = self.pending_errors.pop_front() {
                return Some(Err(SyncError::ListEntry(entry_err)));
            }
            if let Some(page) = self.pending_page.take() {
                return Some(Ok(page));
            }
            if let Some(err) = self.deferred_err.take() {
                self.done = true;
                return Some(Err(err));
            }
            if self.done {
                return None;
            }
        }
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
    use crate::cbor::{Cid, Codec};
    use crate::crypto::P256SigningKey;
    use crate::syntax::{Did, Nsid, RecordKey, TidClock};

    fn make_test_commit() -> crate::repo::Commit {
        let sk = P256SigningKey::generate();
        let did = Did::try_from("did:plc:test123456789abcdefghij").unwrap();
        let clock = TidClock::new(0).unwrap();
        let mut repo = crate::repo::Repo::new(did, clock);
        let col = Nsid::try_from("app.bsky.feed.post").unwrap();
        repo.create(&col, &RecordKey::try_from("a").unwrap(), b"\xa0")
            .unwrap();
        repo.commit(&sk).unwrap().commit
    }

    #[test]
    fn sync_client_construction() {
        let client = SyncClient::new(crate::xrpc::Client::new("https://bsky.social"));
        // Just verify it compiles and constructs without error.
        let _ = client;
    }

    #[test]
    fn sync_client_with_identity_construction() {
        let dir = Arc::new(crate::identity::Directory::new());
        let client =
            SyncClient::with_identity(crate::xrpc::Client::new("https://bsky.social"), dir);
        let _ = client;
    }

    // --- SyncClient configuration: with_identity accepts any Directory ---

    #[test]
    fn sync_client_with_custom_plc_url() {
        let dir = Arc::new(crate::identity::Directory::with_plc_url(
            "https://custom-plc.example.com",
        ));
        let client =
            SyncClient::with_identity(crate::xrpc::Client::new("https://pds.example.com"), dir);
        let _ = client;
    }

    #[test]
    fn sync_client_with_default_directory() {
        let dir = Arc::new(crate::identity::Directory::default());
        let client =
            SyncClient::with_identity(crate::xrpc::Client::new("https://bsky.social"), dir);
        let _ = client;
    }

    // --- DownloadedRepo construction: verify fields accessible ---

    #[test]
    fn downloaded_repo_fields_accessible() {
        let commit = make_test_commit();
        let did = Did::try_from("did:plc:test123456789abcdefghij").unwrap();

        let data = b"test block data".to_vec();
        let cid = Cid::compute(Codec::Raw, &data);
        let blocks = vec![crate::car::Block { cid, data }];

        let repo = DownloadedRepo {
            did: did.clone(),
            commit,
            blocks,
        };

        assert_eq!(repo.did.as_str(), "did:plc:test123456789abcdefghij");
        assert_eq!(repo.blocks.len(), 1);
        assert_eq!(repo.blocks[0].cid, cid);
        assert_eq!(repo.blocks[0].data, b"test block data");
        // commit.did should match the constructed DID
        assert_eq!(repo.commit.did.as_str(), "did:plc:test123456789abcdefghij");
    }

    #[test]
    fn downloaded_repo_empty_blocks() {
        let commit = make_test_commit();
        let did = Did::try_from("did:plc:test123456789abcdefghij").unwrap();

        let repo = DownloadedRepo {
            did,
            commit,
            blocks: vec![],
        };

        assert!(repo.blocks.is_empty());
    }

    // --- Record type: field access ---

    #[test]
    fn record_field_access() {
        let collection = Nsid::try_from("app.bsky.feed.post").unwrap();
        let rkey = RecordKey::try_from("3jwdwj2ctlk26").unwrap();
        let data = b"record payload".to_vec();
        let cid = Cid::compute(Codec::Drisl, &data);

        let record = crate::sync::Record {
            collection: collection.clone(),
            rkey: rkey.clone(),
            cid,
            data: data.clone(),
        };

        assert_eq!(record.collection.as_str(), "app.bsky.feed.post");
        assert_eq!(record.rkey.as_str(), "3jwdwj2ctlk26");
        assert_eq!(record.cid, cid);
        assert_eq!(record.data, data);
    }

    #[test]
    fn repo_entry_field_access() {
        let did = Did::try_from("did:plc:test123456789abcdefghij").unwrap();
        let head = Cid::compute(Codec::Drisl, b"head block");

        let entry = crate::sync::RepoEntry {
            did: did.clone(),
            head,
        };

        assert_eq!(entry.did.as_str(), "did:plc:test123456789abcdefghij");
        assert_eq!(entry.head, head);
    }

    // --- getRepo over HTTP ---

    /// A CAR holding a signed commit (the root) and one record block.
    fn repo_car() -> (crate::repo::Commit, Vec<u8>) {
        let commit = make_test_commit();
        let commit_bytes = commit.to_cbor().unwrap();
        let root = Cid::compute(Codec::Drisl, &commit_bytes);
        let record = b"\xa1\x61a\x01".to_vec();
        let blocks = [
            crate::car::Block {
                cid: root,
                data: commit_bytes,
            },
            crate::car::Block {
                cid: Cid::compute(Codec::Drisl, &record),
                data: record,
            },
        ];
        (commit, crate::car::write_all(&[root], &blocks).unwrap())
    }

    /// Serve `car` from getRepo as a chunked body of `chunk`-byte pieces.
    async fn serve_repo(car: Vec<u8>, chunk: usize) -> String {
        use axum::{Router, body::Body, routing::get};
        let app = Router::new().route(
            "/xrpc/com.atproto.sync.getRepo",
            get(move || {
                let chunks: Vec<Result<bytes::Bytes, std::io::Error>> = car
                    .chunks(chunk)
                    .map(|c| Ok(bytes::Bytes::copy_from_slice(c)))
                    .collect();
                async move { Body::from_stream(futures::stream::iter(chunks)) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    fn did() -> Did {
        Did::try_from("did:plc:test123456789abcdefghij").unwrap()
    }

    #[tokio::test]
    async fn get_repo_decodes_chunked_car() {
        let (commit, car) = repo_car();
        let client = SyncClient::new(crate::xrpc::Client::new(&serve_repo(car, 5).await));
        let repo = client.get_repo(&did()).await.unwrap();
        assert_eq!(repo.did, did());
        assert_eq!(repo.commit.rev, commit.rev);
        assert_eq!(repo.commit.data, commit.data);
        assert_eq!(repo.blocks.len(), 2);
    }

    #[tokio::test]
    async fn get_repo_car_stream_yields_the_body() {
        let (_, car) = repo_car();
        let client = SyncClient::new(crate::xrpc::Client::new(&serve_repo(car.clone(), 3).await));
        let mut stream = client.get_repo_car_stream(&did()).await.unwrap();
        let mut body = Vec::new();
        while let Some(chunk) = stream.next().await {
            body.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(body, car);
        assert_eq!(client.get_repo_car(&did()).await.unwrap(), car);
    }

    #[tokio::test]
    async fn get_repo_rejects_truncated_car() {
        let (_, mut car) = repo_car();
        car.pop();
        let client = SyncClient::new(crate::xrpc::Client::new(&serve_repo(car, 64).await));
        let err = client.get_repo(&did()).await.err().unwrap();
        assert!(
            matches!(err, SyncError::Car(crate::car::CarError::InvalidBlock(ref m)) if m == "truncated block data"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn get_repo_rejects_car_missing_root_block() {
        let (_, car) = repo_car();
        let (roots, blocks) = crate::car::read_all(&car[..]).unwrap();
        let car = crate::car::write_all(&roots, &blocks[1..]).unwrap();
        let client = SyncClient::new(crate::xrpc::Client::new(&serve_repo(car, 64).await));
        let err = client.get_repo(&did()).await.err().unwrap();
        assert!(matches!(err, SyncError::Sync(ref m) if m == "root block not found in CAR"));
    }

    #[tokio::test]
    async fn list_repos_pager_skips_malformed_entries_and_detects_cursor_loop() {
        use axum::{Json, Router, routing::get};
        let app = Router::new().route(
            "/xrpc/com.atproto.sync.listRepos",
            get(|| async {
                Json(serde_json::json!({
                    "cursor": "loop-cursor",
                    "repos": [
                        { "did": "not-a-did", "head": "h", "rev": "r", "active": true },
                        { "did": "did:plc:test123456789abcdefghij", "head": "h", "rev": "r", "active": false }
                    ]
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = SyncClient::new(crate::xrpc::Client::new(&format!("http://{addr}")));
        let mut pager = client.list_repos_pages(10, "loop-cursor");

        // First item is the malformed entry error.
        let err = pager.next().await.unwrap().unwrap_err();
        assert!(matches!(err, SyncError::ListEntry(_)), "{err:?}");

        // Second item is the valid page with the 1 valid entry.
        let page = pager.next().await.unwrap().unwrap();
        assert_eq!(page.entries.len(), 1);
        assert!(!page.entries[0].active);

        // Third item detects the cursor loop because "loop-cursor" was already seen.
        let loop_err = pager.next().await.unwrap().unwrap_err();
        assert!(
            matches!(loop_err, SyncError::Sync(ref m) if m.contains("cursor loop")),
            "{loop_err:?}"
        );
    }

    #[tokio::test]
    async fn list_hosts_pager_rejects_oversized_cursor_and_bad_entries() {
        let client = SyncClient::new(crate::xrpc::Client::new("http://127.0.0.1:1"));
        let oversized = "x".repeat(MAX_CURSOR_LENGTH + 1);
        let mut pager = client.list_hosts_pages(10, &oversized);
        let err = pager.next().await.unwrap().unwrap_err();
        assert!(
            matches!(err, SyncError::Sync(ref m) if m.contains("cursor exceeds")),
            "{err:?}"
        );

        let mut zero_limit = client.list_hosts_pages(0, "");
        let err = zero_limit.next().await.unwrap().unwrap_err();
        assert!(
            matches!(err, SyncError::Sync(ref m) if m.contains("limit must be positive")),
            "{err:?}"
        );
    }
}
