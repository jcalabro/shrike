//! Verified incremental space repository sync engine (`SpaceReader::sync_repo`).
//!
//! Mirrors `@atproto/space`'s sync consumer:
//! - Verifies Commit MAC on every `listRepoOps` page.
//! - Rejects commit rollbacks (`commit.rev < state.rev`).
//! - Handles mid-pagination commit advances cleanly.
//! - Verifies inlined record values by re-encoding JSON to canonical DRISL CBOR
//!   and checking `Cid::compute(Codec::Drisl, &drisl) == op.cid`.
//! - Fetches missing values (e.g. `excludeValues` or superseded mid-batch) via
//!   verified `get_record`.
//! - Collapses create+delete no-ops on the same `(collection, rkey)`.
//! - Verifies final `LtHash::digest() == target_commit.data`.
//! - Falls back transparently to a full STAR `get_repo` snapshot (`SyncEvent::Reset`)
//!   on oplog truncation, LtHash mismatch, or concurrent-update CID mismatch.
//! - Handles `RepoNotFound` cleanly as an empty repository.

use std::collections::{BTreeMap, HashSet};

use crate::cbor::json::{Integers, json_to_drisl};
use crate::cbor::{Cid, Codec};
use crate::identity::IdentityResolver;
use crate::space::SpaceError;
use crate::space::archive::RepoStarRecord;
use crate::space::lthash::LtHash;
use crate::space::mac::SpaceCommit;
use crate::space::reader::SpaceReader;
use crate::syntax::{Did, Nsid, RecordKey, SpaceRef, Tid};

/// Maximum `listRepoOps` pages before falling back to a full STAR snapshot.
const MAX_SYNC_PAGES: usize = 1_000;
/// Maximum buffered operations before falling back to a full STAR snapshot.
const MAX_SYNC_OPS: usize = 100_000;

/// Persistent sync cursor + set-hash state for one `(space, repo)` pair.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncState {
    pub rev: Option<Tid>,
    pub lthash: LtHash,
}

impl SyncState {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Verified state-change events emitted by [`SpaceReader::sync_repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncEvent {
    /// A record was created or updated; `drisl` is verified canonical DRISL CBOR
    /// whose CID equals `cid`.
    Put {
        collection: Nsid,
        rkey: RecordKey,
        cid: Cid,
        drisl: Vec<u8>,
    },
    /// A record was deleted.
    Delete { collection: Nsid, rkey: RecordKey },
    /// The entire repository was resynced from a verified STAR snapshot.
    Reset {
        commit: SpaceCommit,
        records: Vec<RepoStarRecord>,
    },
    /// The repository no longer exists (`RepoNotFound`); callers should clear
    /// any locally cached records for this `(space, repo)`.
    Cleared,
}

/// Result of a single [`SpaceReader::sync_repo`] pass.
#[derive(Debug, Clone)]
pub struct SyncOutcome {
    /// The verified commit now reflected by `state`, or `None` if the repo does
    /// not exist yet (`RepoNotFound`).
    pub commit: Option<SpaceCommit>,
    /// Verified events to apply to the caller's local materialized view.
    pub events: Vec<SyncEvent>,
    /// `true` if a full STAR `get_repo` resync was performed.
    pub full_resync: bool,
}

struct StagedOp {
    collection: Nsid,
    rkey: RecordKey,
    prev: Option<Cid>,
    cid: Option<Cid>,
    value: Option<serde_json::Value>,
}

#[derive(Debug)]
struct CoalescedOp {
    /// The `prev` CID of the *first* operation on this key in the batch.
    first_prev: Option<Cid>,
    /// The `cid` of the *last* operation on this key in the batch (`None` = delete).
    last_cid: Option<Cid>,
    /// The latest inlined JSON value, if present.
    last_value: Option<serde_json::Value>,
}

impl<R: IdentityResolver> SpaceReader<R> {
    /// Synchronize a single member repository in `space`, advancing `state`
    /// atomically only after cryptographic verification succeeds.
    pub async fn sync_repo(
        &self,
        space: &SpaceRef,
        repo: &Did,
        state: &mut SyncState,
    ) -> Result<SyncOutcome, SpaceError> {
        let Some(since) = state.rev else {
            return self.full_resync_repo(space, repo, state).await;
        };

        let mut cursor: Option<String> = None;
        let mut seen_cursors: HashSet<String> = HashSet::new();
        let mut pages: usize = 0;
        let mut target_commit: Option<SpaceCommit> = None;
        let mut staged_ops: Vec<StagedOp> = Vec::new();

        loop {
            pages += 1;
            if pages > MAX_SYNC_PAGES {
                return self.full_resync_repo(space, repo, state).await;
            }
            let page = match self
                .list_repo_ops(space, repo, Some(&since), None, cursor.as_deref(), None)
                .await
            {
                Ok(p) => p,
                Err(e) if is_repo_not_found(&e) => {
                    let had_state = state.rev.is_some();
                    state.rev = None;
                    state.lthash = LtHash::new();
                    return Ok(SyncOutcome {
                        commit: None,
                        events: if had_state {
                            vec![SyncEvent::Cleared]
                        } else {
                            Vec::new()
                        },
                        full_resync: false,
                    });
                }
                Err(e) if is_oplog_gap_error(&e) => {
                    return self.full_resync_repo(space, repo, state).await;
                }
                Err(e) => return Err(e),
            };

            // Anti-rollback: server commit rev must never go backwards.
            if page.commit.rev < since {
                return Err(SpaceError::ContentIntegrity(format!(
                    "commit rollback detected: server rev {} < local rev {since}",
                    page.commit.rev
                )));
            }
            if let Some(ref prev_commit) = target_commit
                && page.commit.rev < prev_commit.rev
            {
                return Err(SpaceError::ContentIntegrity(format!(
                    "mid-pagination commit rollback: {} < {}",
                    page.commit.rev, prev_commit.rev
                )));
            }
            target_commit = Some(page.commit);

            for op in page.ops {
                if staged_ops.len() >= MAX_SYNC_OPS {
                    return self.full_resync_repo(space, repo, state).await;
                }
                let prev = match op.prev {
                    Some(s) => Some(s.parse::<Cid>().map_err(|e| {
                        SpaceError::ContentIntegrity(format!("invalid op.prev CID: {e}"))
                    })?),
                    None => None,
                };
                let cid = match op.cid {
                    Some(s) => Some(s.parse::<Cid>().map_err(|e| {
                        SpaceError::ContentIntegrity(format!("invalid op.cid CID: {e}"))
                    })?),
                    None => None,
                };
                let val = if op.value.is_null() {
                    None
                } else {
                    Some(op.value)
                };
                staged_ops.push(StagedOp {
                    collection: op.collection,
                    rkey: op.rkey,
                    prev,
                    cid,
                    value: val,
                });
            }

            match page.cursor {
                Some(c) if !c.is_empty() => {
                    if !seen_cursors.insert(c.clone()) {
                        return Err(SpaceError::ContentIntegrity(format!(
                            "repeated listRepoOps cursor: {c:?}"
                        )));
                    }
                    cursor = Some(c);
                }
                _ => break,
            }
        }

        let Some(commit) = target_commit else {
            return Ok(SyncOutcome {
                commit: None,
                events: Vec::new(),
                full_resync: false,
            });
        };

        // Fast path: no ops and commit already matches our local rev & LtHash.
        if staged_ops.is_empty() && commit.rev == since && state.lthash.digest() == commit.data {
            return Ok(SyncOutcome {
                commit: Some(commit),
                events: Vec::new(),
                full_resync: false,
            });
        }

        // Apply all raw ops to a staged copy of LtHash, and coalesce per (collection, rkey)
        // to collapse create+delete no-ops and avoid fetching superseded intermediate values.
        let mut staged_hash = state.lthash.clone();
        let mut coalesced: BTreeMap<(Nsid, RecordKey), CoalescedOp> = BTreeMap::new();

        for op in staged_ops {
            let StagedOp {
                collection,
                rkey,
                prev,
                cid,
                value: val,
            } = op;
            if let Some(ref p) = prev {
                staged_hash.remove(&collection, &rkey, p);
            }
            if let Some(ref c) = cid {
                staged_hash.add(&collection, &rkey, c);
            }

            let key = (collection, rkey);
            if let Some(entry) = coalesced.get_mut(&key) {
                entry.last_cid = cid;
                entry.last_value = val;
            } else {
                coalesced.insert(
                    key,
                    CoalescedOp {
                        first_prev: prev,
                        last_cid: cid,
                        last_value: val,
                    },
                );
            }
        }

        // Verify LtHash against the authenticated commit! If it doesn't match (e.g.,
        // truncated history or concurrent mid-pagination advance), fall back to full STAR resync.
        if staged_hash.digest() != commit.data {
            return self.full_resync_repo(space, repo, state).await;
        }

        // Materialize verified events (filtering out create+delete no-ops where
        // first_prev == None && last_cid == None).
        let mut events = Vec::with_capacity(coalesced.len());
        for ((collection, rkey), op) in coalesced {
            match (op.first_prev, op.last_cid) {
                (None, None) => {
                    // Created and deleted within the same sync window: pure no-op.
                    continue;
                }
                (Some(_), None) => {
                    events.push(SyncEvent::Delete { collection, rkey });
                }
                (_, Some(expected_cid)) => {
                    let drisl = if let Some(val) = op.last_value {
                        let encoded = json_to_drisl(&val, Integers::Safe).map_err(|e| {
                            SpaceError::ContentIntegrity(format!(
                                "invalid record JSON in listRepoOps: {e}"
                            ))
                        })?;
                        let actual = Cid::compute(Codec::Drisl, &encoded);
                        if actual != expected_cid {
                            return Err(SpaceError::ContentIntegrity(format!(
                                "inlined op value CID mismatch for {collection}/{rkey}: expected {expected_cid}, got {actual}"
                            )));
                        }
                        encoded
                    } else {
                        // Missing value: fetch via verified getRecord. If the record was
                        // mutated/deleted concurrently since the op, fall back to full resync.
                        match self.get_record(space, repo, &collection, &rkey).await {
                            Ok(rec) if rec.cid == expected_cid => rec.drisl,
                            Ok(_) => {
                                return self.full_resync_repo(space, repo, state).await;
                            }
                            Err(e) if is_record_not_found(&e) => {
                                return self.full_resync_repo(space, repo, state).await;
                            }
                            Err(e) => return Err(e),
                        }
                    };
                    events.push(SyncEvent::Put {
                        collection,
                        rkey,
                        cid: expected_cid,
                        drisl,
                    });
                }
            }
        }

        state.rev = Some(commit.rev);
        state.lthash = staged_hash;
        Ok(SyncOutcome {
            commit: Some(commit),
            events,
            full_resync: false,
        })
    }

    async fn full_resync_repo(
        &self,
        space: &SpaceRef,
        repo: &Did,
        state: &mut SyncState,
    ) -> Result<SyncOutcome, SpaceError> {
        let snapshot = match self.get_repo(space, repo).await {
            Ok(s) => s,
            Err(e) if is_repo_not_found(&e) => {
                let had_state = state.rev.is_some();
                state.rev = None;
                state.lthash = LtHash::new();
                return Ok(SyncOutcome {
                    commit: None,
                    events: if had_state {
                        vec![SyncEvent::Cleared]
                    } else {
                        Vec::new()
                    },
                    full_resync: true,
                });
            }
            Err(e) => return Err(e),
        };

        // Anti-rollback on full-resync snapshots as well!
        if let Some(prev_rev) = state.rev
            && snapshot.commit.rev < prev_rev
        {
            return Err(SpaceError::ContentIntegrity(format!(
                "full-resync snapshot rollback detected: server rev {} < local rev {prev_rev}",
                snapshot.commit.rev
            )));
        }

        let mut new_hash = LtHash::new();
        for rec in &snapshot.records {
            new_hash.add(&rec.collection, &rec.rkey, &rec.cid);
        }
        state.rev = Some(snapshot.commit.rev);
        state.lthash = new_hash;

        Ok(SyncOutcome {
            commit: Some(snapshot.commit.clone()),
            events: vec![SyncEvent::Reset {
                commit: snapshot.commit,
                records: snapshot.records,
            }],
            full_resync: true,
        })
    }
}

fn is_repo_not_found(err: &SpaceError) -> bool {
    matches!(
        err,
        SpaceError::Xrpc(crate::xrpc::Error::Xrpc { error, .. }) if error == "RepoNotFound"
    )
}

fn is_record_not_found(err: &SpaceError) -> bool {
    matches!(
        err,
        SpaceError::Xrpc(crate::xrpc::Error::Xrpc { error, .. }) if error == "RecordNotFound"
    )
}

fn is_oplog_gap_error(err: &SpaceError) -> bool {
    matches!(
        err,
        SpaceError::Xrpc(crate::xrpc::Error::Xrpc { error, .. })
            if error == "RepoOpsTruncated" || error == "InvalidCursor"
    )
}
