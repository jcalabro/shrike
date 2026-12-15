//! End-to-end in-process Axum federation, incremental sync, singleflight,
//! revocation, and adversarial security tests for ATProto Spaces.

#![cfg(all(feature = "space", feature = "xrpc-server"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::json;
use shrike::api::Bytes as ApiBytes;
use shrike::api::com::atproto::{
    SpaceAuthorizeSpaceSyncInput, SpaceAuthorizeSpaceSyncOutput, SpaceConfirmRegistrationInput,
    SpaceDefsCommit, SpaceGetLatestCommitOutput, SpaceGetRecordOutput, SpaceListRepoOpsOpEntry,
    SpaceListRepoOpsOutput, SpaceListWritersOutput, SpaceNotifySpaceUpdateInput,
    SpaceNotifySpaceUpdateInputUpdateUnion, SpaceNotifySpaceUpdateSpaceDeleted,
};
use shrike::cbor::json::{Integers, json_to_drisl};
use shrike::cbor::{Cid, Codec};
use shrike::crypto::{P256SigningKey, SigningKey, VerifyingKey, parse_did_key};
use shrike::identity::{Identity, IdentityError, IdentityResolver, ServiceEndpoint};
use shrike::space::{
    AddressPolicy, COMMIT_MAC_HEADER, COMMIT_VERSION, CREDENTIAL_AUTH_SCHEME, DelegationSource,
    LtHash, MacProfile, MacResponseSigner, NotifyHub, RevocationSet, SpaceCommit,
    SpaceCredentialAuth, SpaceCredentials, SpaceError, SpaceReader, SyncEvent, SyncState,
    create_delegation_token, create_space_credential, encapsulate_mac_key, format_mac_request,
    sign_credential_request, verify_commit_mac, verify_delegation_token, write_repo_star,
};
use shrike::syntax::{AtUri, Did, Nsid, RecordKey, SpaceRef, Tid};
use shrike::xrpc_server::{Output, RequestContext, Server, ServerError};

/// In-memory identity resolver for our local federated swarm.
struct SwarmResolver {
    docs: Mutex<HashMap<Did, Arc<Identity>>>,
}

impl SwarmResolver {
    fn new() -> Self {
        Self {
            docs: Mutex::new(HashMap::new()),
        }
    }

    fn register(
        &self,
        did: &Did,
        pds_url: &str,
        signing_key: &P256SigningKey,
        kem_key: &P256SigningKey,
    ) {
        let mut keys: HashMap<String, Box<dyn VerifyingKey>> = HashMap::new();
        keys.insert(
            "#atproto".into(),
            parse_did_key(&signing_key.public_key().did_key()).unwrap(),
        );
        keys.insert(
            "#atproto_kem".into(),
            parse_did_key(&kem_key.public_key().did_key()).unwrap(),
        );
        let mut services = HashMap::new();
        services.insert(
            "#atproto_pds".into(),
            ServiceEndpoint {
                id: "#atproto_pds".into(),
                r#type: "AtprotoPersonalDataServer".into(),
                endpoint: pds_url.to_string(),
            },
        );
        let id = Arc::new(Identity {
            did: did.clone(),
            handle: None,
            keys,
            services,
        });
        self.docs.lock().unwrap().insert(did.clone(), id);
    }
}

#[async_trait]
impl IdentityResolver for SwarmResolver {
    async fn lookup_did_doc(&self, did: &Did) -> Result<Arc<Identity>, IdentityError> {
        self.docs
            .lock()
            .unwrap()
            .get(did)
            .cloned()
            .ok_or_else(|| IdentityError::NotFound(did.to_string()))
    }
    async fn purge(&self, _did: &Did) {}
}

struct DirectDelegationSource {
    user_did: Did,
    user_sk: Arc<P256SigningKey>,
}

#[async_trait]
impl DelegationSource for DirectDelegationSource {
    async fn get_delegation_token(
        &self,
        space: &SpaceRef,
        aud: &str,
    ) -> Result<String, SpaceError> {
        create_delegation_token(&self.user_did, space, aud, self.user_sk.as_ref(), Some(60))
    }
}

#[derive(Clone)]
struct StoredRecord {
    value: serde_json::Value,
    drisl: Vec<u8>,
    cid: Cid,
}

#[derive(Clone)]
struct OpLogEntry {
    rev: Tid,
    collection: Nsid,
    rkey: RecordKey,
    prev: Option<Cid>,
    cid: Option<Cid>,
    value: Option<serde_json::Value>,
}

struct MockMemberRepo {
    space: SpaceRef,
    repo: Did,
    rev: Tid,
    lthash: LtHash,
    records: BTreeMap<(Nsid, RecordKey), StoredRecord>,
    ops: Vec<OpLogEntry>,
    blobs: HashMap<Cid, Vec<u8>>,
    tamper_get_record_body: bool,
    tamper_blob: bool,
    truncate_ops: bool,
    rollback_commit: bool,
    repo_not_found: bool,
    omit_op_values: bool,
}

fn now_tid() -> Tid {
    let micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64;
    Tid::new(micros, 0).unwrap()
}

impl MockMemberRepo {
    fn new(space: SpaceRef, repo: Did) -> Self {
        Self {
            space,
            repo,
            rev: now_tid(),
            lthash: LtHash::new(),
            records: BTreeMap::new(),
            ops: Vec::new(),
            blobs: HashMap::new(),
            tamper_get_record_body: false,
            tamper_blob: false,
            truncate_ops: false,
            rollback_commit: false,
            repo_not_found: false,
            omit_op_values: false,
        }
    }

    fn next_rev(&mut self) -> Tid {
        let next = Tid::new(self.rev.timestamp_micros() + 1000, 0).unwrap();
        self.rev = next;
        next
    }

    fn put(&mut self, collection: &str, rkey: &str, value: serde_json::Value) -> Cid {
        let col: Nsid = collection.parse().unwrap();
        let rk: RecordKey = rkey.parse().unwrap();
        let drisl = json_to_drisl(&value, Integers::Safe).unwrap();
        let cid = Cid::compute(Codec::Drisl, &drisl);
        let prev = self
            .records
            .insert(
                (col.clone(), rk.clone()),
                StoredRecord {
                    value: value.clone(),
                    drisl,
                    cid,
                },
            )
            .map(|old| old.cid);
        if let Some(ref p) = prev {
            self.lthash.remove(&col, &rk, p);
        }
        self.lthash.add(&col, &rk, &cid);
        let rev = self.next_rev();
        self.ops.push(OpLogEntry {
            rev,
            collection: col,
            rkey: rk,
            prev,
            cid: Some(cid),
            value: Some(value),
        });
        cid
    }

    fn delete(&mut self, collection: &str, rkey: &str) {
        let col: Nsid = collection.parse().unwrap();
        let rk: RecordKey = rkey.parse().unwrap();
        let prev = self
            .records
            .remove(&(col.clone(), rk.clone()))
            .map(|r| r.cid);
        if let Some(ref p) = prev {
            self.lthash.remove(&col, &rk, p);
            let rev = self.next_rev();
            self.ops.push(OpLogEntry {
                rev,
                collection: col,
                rkey: rk,
                prev,
                cid: None,
                value: None,
            });
        }
    }

    fn commit(&self) -> SpaceCommit {
        let rev = if self.rollback_commit {
            Tid::new(1_000_000, 0).unwrap()
        } else {
            self.rev
        };
        SpaceCommit {
            ver: COMMIT_VERSION,
            repo: self.repo.clone(),
            space: self.space.clone(),
            rev,
            data: self.lthash.digest(),
        }
    }

    fn api_commit(&self) -> SpaceDefsCommit {
        let c = self.commit();
        SpaceDefsCommit {
            ver: c.ver,
            repo: c.repo,
            space: c.space,
            rev: c.rev,
            data: ApiBytes(c.data.to_vec()),
            extra: HashMap::new(),
            extra_cbor: Vec::new(),
        }
    }

    fn build_star(&self) -> Vec<u8> {
        let recs: Vec<(Nsid, RecordKey, Vec<u8>)> = self
            .records
            .iter()
            .map(|((c, r), sr)| (c.clone(), r.clone(), sr.drisl.clone()))
            .collect();
        write_repo_star(Vec::new(), &self.commit(), &recs).unwrap()
    }
}

async fn spawn_server(server: Server) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = server.into_router();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

#[tokio::test]
async fn federated_axum_swarm_end_to_end_sync_revocation_and_security() {
    let alice_did: Did = "did:plc:alice00000000000000000000".parse().unwrap();
    let bob_did: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
    let carol_did: Did = "did:plc:carol00000000000000000000".parse().unwrap();
    let space =
        SpaceRef::parse("at:space/did:plc:alice00000000000000000000/org.example.forum/self")
            .unwrap();

    let alice_sk = Arc::new(P256SigningKey::generate());
    let alice_kem = Arc::new(P256SigningKey::generate());
    let bob_sk = Arc::new(P256SigningKey::generate());
    let bob_kem = Arc::new(P256SigningKey::generate());
    let carol_sk = Arc::new(P256SigningKey::generate());
    let carol_kem = Arc::new(P256SigningKey::generate());

    let resolver = Arc::new(SwarmResolver::new());
    let revocations = Arc::new(RevocationSet::default());
    let auth_count = Arc::new(AtomicUsize::new(0));
    let last_issued_jti: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    // ---- Alice's Space Host Axum Server ----
    let alice_server = {
        let resolver = Arc::clone(&resolver);
        let alice_did = alice_did.clone();
        let alice_sk = Arc::clone(&alice_sk);
        let auth_count = Arc::clone(&auth_count);
        let last_issued_jti = Arc::clone(&last_issued_jti);
        let revocations = Arc::clone(&revocations);
        let alice_auth = SpaceCredentialAuth::new(
            alice_did.clone(),
            Arc::clone(&resolver),
            Arc::clone(&revocations),
        );

        Server::new()
            .procedure(
                "com.atproto.space.authorizeSpaceSync",
                move |input: SpaceAuthorizeSpaceSyncInput, _ctx: RequestContext| {
                    let resolver = Arc::clone(&resolver);
                    let alice_did = alice_did.clone();
                    let alice_sk = Arc::clone(&alice_sk);
                    let auth_count = Arc::clone(&auth_count);
                    let last_issued_jti = Arc::clone(&last_issued_jti);
                    async move {
                        auth_count.fetch_add(1, Ordering::SeqCst);
                        let del = input.delegation_token.as_deref().ok_or_else(|| {
                            ServerError::auth_required("missing delegation token")
                        })?;
                        let expected_aud = shrike::space::space_host_aud(&alice_did);
                        let _verified = verify_delegation_token(
                            del,
                            &expected_aud,
                            Some(&input.space),
                            resolver.as_ref(),
                            None,
                        )
                        .await
                        .map_err(|e| ServerError::auth_required(e.to_string()))?;

                        let cred_pk = shrike::crypto::parse_p256_did_key(&input.credential_key)
                            .map_err(|e| ServerError::invalid_request(e.to_string()))?;
                        let jwt = create_space_credential(
                            &alice_did,
                            &input.space,
                            &cred_pk,
                            alice_sk.as_ref(),
                            Some(300),
                        )
                        .map_err(|e| ServerError::internal(e.to_string()))?;

                        // Record jti for revocation test.
                        let v = shrike::space::verify_space_credential(
                            &jwt,
                            Some(&input.space),
                            resolver.as_ref(),
                        )
                        .await
                        .unwrap();
                        *last_issued_jti.lock().unwrap() = Some(v.jti);

                        Ok(SpaceAuthorizeSpaceSyncOutput {
                            credential: jwt,
                            space_rev: None,
                            extra: HashMap::new(),
                        })
                    }
                },
            )
            .route("com.atproto.space.listWriters")
            .auth(alice_auth)
            .query_raw(|ctx: RequestContext<SpaceCredentials>| async move {
                // Verify cursor was reset when older than 72h.
                let out = SpaceListWritersOutput {
                    cursor: ctx.params.get("cursor").map(str::to_owned),
                    repos: Vec::new(),
                    extra: HashMap::new(),
                };
                Output::json(&out)
            })
    };
    let alice_addr = spawn_server(alice_server).await;

    // ---- Bob's Member Repo Host Axum Server ----
    let bob_repo = Arc::new(Mutex::new(MockMemberRepo::new(
        space.clone(),
        bob_did.clone(),
    )));
    let bob_signer = Arc::new(MacResponseSigner::new(Arc::clone(&bob_kem)));

    let bob_server = {
        let make_auth = || {
            SpaceCredentialAuth::new(
                bob_did.clone(),
                Arc::clone(&resolver),
                Arc::clone(&revocations),
            )
        };

        let r1 = Arc::clone(&bob_repo);
        let s1 = Arc::clone(&bob_signer);
        let r2 = Arc::clone(&bob_repo);
        let s2 = Arc::clone(&bob_signer);
        let r3 = Arc::clone(&bob_repo);
        let s3 = Arc::clone(&bob_signer);
        let r4 = Arc::clone(&bob_repo);
        let s4 = Arc::clone(&bob_signer);
        let r5 = Arc::clone(&bob_repo);

        Server::new()
            .route("com.atproto.space.getRecord")
            .auth(make_auth())
            .query_raw(move |ctx: RequestContext<SpaceCredentials>| {
                let repo = Arc::clone(&r1);
                let signer = Arc::clone(&s1);
                async move {
                    let col: Nsid = ctx
                        .params
                        .get("collection")
                        .unwrap()
                        .parse()
                        .map_err(|_| ServerError::invalid_request("bad collection"))?;
                    let rk: RecordKey = ctx
                        .params
                        .get("rkey")
                        .unwrap()
                        .parse()
                        .map_err(|_| ServerError::invalid_request("bad rkey"))?;
                    let guard = repo.lock().unwrap();
                    let rec = guard
                        .records
                        .get(&(col.clone(), rk.clone()))
                        .ok_or_else(|| {
                            ServerError::invalid_request("not found").with_name("RecordNotFound")
                        })?
                        .clone();
                    let uri: AtUri = format!("{}/{}/{col}/{rk}", guard.space, guard.repo)
                        .parse()
                        .unwrap();
                    let value = if guard.tamper_get_record_body {
                        json!({"$type": "org.example.post", "text": "TAMPERED"})
                    } else {
                        rec.value
                    };
                    let out = Output::json(&SpaceGetRecordOutput {
                        cid: rec.cid.to_string(),
                        uri: uri.clone(),
                        value,
                        extra: HashMap::new(),
                    })?;
                    signer.attach_record_mac(&ctx.headers, &uri, &rec.cid, out)
                }
            })
            .route("com.atproto.space.getLatestCommit")
            .auth(make_auth())
            .query_raw(move |ctx: RequestContext<SpaceCredentials>| {
                let repo = Arc::clone(&r2);
                let signer = Arc::clone(&s2);
                async move {
                    let guard = repo.lock().unwrap();
                    let commit = guard.commit();
                    let out = Output::json(&SpaceGetLatestCommitOutput {
                        commit: guard.api_commit(),
                        extra: HashMap::new(),
                    })?;
                    signer.attach_commit_mac(&ctx.headers, &commit, out)
                }
            })
            .route("com.atproto.space.getRepo")
            .auth(make_auth())
            .query_raw(move |ctx: RequestContext<SpaceCredentials>| {
                let repo = Arc::clone(&r3);
                let signer = Arc::clone(&s3);
                async move {
                    let guard = repo.lock().unwrap();
                    if guard.repo_not_found {
                        return Err(
                            ServerError::invalid_request("missing").with_name("RepoNotFound")
                        );
                    }
                    let commit = guard.commit();
                    let star = guard.build_star();
                    let out = Output::bytes("application/octet-stream", star);
                    signer.attach_commit_mac(&ctx.headers, &commit, out)
                }
            })
            .route("com.atproto.space.listRepoOps")
            .auth(make_auth())
            .query_raw(move |ctx: RequestContext<SpaceCredentials>| {
                let repo = Arc::clone(&r4);
                let signer = Arc::clone(&s4);
                async move {
                    let guard = repo.lock().unwrap();
                    if guard.repo_not_found {
                        return Err(
                            ServerError::invalid_request("missing").with_name("RepoNotFound")
                        );
                    }
                    if guard.truncate_ops {
                        return Err(
                            ServerError::invalid_request("truncated").with_name("RepoOpsTruncated")
                        );
                    }
                    let since: Option<Tid> = ctx.params.get("since").and_then(|s| s.parse().ok());
                    let ops: Vec<SpaceListRepoOpsOpEntry> = guard
                        .ops
                        .iter()
                        .filter(|op| since.is_none_or(|s| op.rev > s))
                        .map(|op| SpaceListRepoOpsOpEntry {
                            cid: op.cid.as_ref().map(ToString::to_string),
                            collection: op.collection.clone(),
                            prev: op.prev.as_ref().map(ToString::to_string),
                            rev: op.rev,
                            rkey: op.rkey.clone(),
                            value: if guard.omit_op_values {
                                serde_json::Value::Null
                            } else {
                                op.value.clone().unwrap_or(serde_json::Value::Null)
                            },
                            extra: HashMap::new(),
                            extra_cbor: Vec::new(),
                        })
                        .collect();
                    let commit = guard.commit();
                    let out = Output::json(&SpaceListRepoOpsOutput {
                        commit: guard.api_commit(),
                        cursor: None,
                        ops,
                        extra: HashMap::new(),
                    })?;
                    signer.attach_commit_mac(&ctx.headers, &commit, out)
                }
            })
            .route("com.atproto.space.getBlob")
            .auth(make_auth())
            .query_raw(move |ctx: RequestContext<SpaceCredentials>| {
                let repo = Arc::clone(&r5);
                async move {
                    let cid: Cid = ctx
                        .params
                        .get("cid")
                        .unwrap()
                        .parse()
                        .map_err(|_| ServerError::invalid_request("bad cid"))?;
                    let guard = repo.lock().unwrap();
                    let bytes = guard
                        .blobs
                        .get(&cid)
                        .ok_or_else(|| ServerError::invalid_request("blob not found"))?
                        .clone();
                    let out_bytes = if guard.tamper_blob {
                        b"corrupted-blob".to_vec()
                    } else {
                        bytes
                    };
                    Ok(Output::bytes("application/octet-stream", out_bytes))
                }
            })
    };
    let bob_addr = spawn_server(bob_server).await;

    // Register all identities in the swarm resolver.
    resolver.register(
        &alice_did,
        &format!("http://{alice_addr}"),
        &alice_sk,
        &alice_kem,
    );
    resolver.register(&bob_did, &format!("http://{bob_addr}"), &bob_sk, &bob_kem);
    resolver.register(&carol_did, "http://127.0.0.1:1", &carol_sk, &carol_kem);

    // Seed Bob's repo with 1 record and 1 blob.
    let post_col: Nsid = "org.example.post".parse().unwrap();
    let rk1: RecordKey = "post1".parse().unwrap();
    let cid1 = bob_repo.lock().unwrap().put(
        "org.example.post",
        "post1",
        json!({"$type": "org.example.post", "text": "hello world"}),
    );
    let blob_data = b"hello-blob-bytes".to_vec();
    let blob_cid = Cid::compute(Codec::Raw, &blob_data);
    bob_repo
        .lock()
        .unwrap()
        .blobs
        .insert(blob_cid, blob_data.clone());

    // 1. SSRF check: default AddressPolicy::DenyLocal MUST refuse 127.0.0.1 PDS!
    let ssrf_reader = SpaceReader::builder(Arc::clone(&resolver))
        .delegation_source(Arc::new(DirectDelegationSource {
            user_did: carol_did.clone(),
            user_sk: Arc::clone(&carol_sk),
        }))
        .build();
    assert!(
        ssrf_reader
            .get_record(&space, &bob_did, &post_col, &rk1)
            .await
            .is_err()
    );

    // 2. Build Carol's SpaceReader with AddressPolicy::AllowLocal for local swarm.
    let reader = Arc::new(
        SpaceReader::builder(Arc::clone(&resolver))
            .address_policy(AddressPolicy::AllowLocal)
            .delegation_source(Arc::new(DirectDelegationSource {
                user_did: carol_did.clone(),
                user_sk: Arc::clone(&carol_sk),
            }))
            .build(),
    );

    // 3. Singleflight concurrency: 16 concurrent authorize_space calls -> 1 HTTP call!
    let mut handles = Vec::new();
    for _ in 0..16 {
        let r = Arc::clone(&reader);
        let sp = space.clone();
        handles.push(tokio::spawn(async move {
            r.authorize_space(&sp, false).await.unwrap()
        }));
    }
    let creds: Vec<_> = futures::future::join_all(handles)
        .await
        .into_iter()
        .map(|r| r.unwrap())
        .collect();
    assert_eq!(auth_count.load(Ordering::SeqCst), 1);
    for c in &creds[1..] {
        assert_eq!(c.credential, creds[0].credential);
    }

    // 4. Verified getRecord, getLatestCommit, getRepo, getBlob.
    let rec = reader
        .get_record(&space, &bob_did, &post_col, &rk1)
        .await
        .unwrap();
    assert_eq!(rec.cid, cid1);
    assert_eq!(rec.value["text"], "hello world");

    let commit = reader.get_latest_commit(&space, &bob_did).await.unwrap();
    assert_eq!(commit.ver, 1);
    assert_eq!(commit.repo, bob_did);

    let snap = reader.get_repo(&space, &bob_did).await.unwrap();
    assert_eq!(snap.records.len(), 1);
    assert_eq!(snap.records[0].cid, cid1);

    let got_blob = reader.get_blob(&space, &bob_did, &blob_cid).await.unwrap();
    assert_eq!(got_blob, blob_data);

    // 5. listWriters 72h cursor reset rule.
    let old_tid = Tid::new(1_000_000, 0).unwrap();
    let writers_old = reader
        .list_writers(&space, Some(&old_tid), None)
        .await
        .unwrap();
    assert_eq!(
        writers_old.cursor, None,
        "cursor older than 72h must be dropped"
    );
    let fresh_tid = now_tid();
    let writers_fresh = reader
        .list_writers(&space, Some(&fresh_tid), None)
        .await
        .unwrap();
    assert_eq!(
        writers_fresh.cursor.as_deref(),
        Some(fresh_tid.to_string().as_str())
    );

    // 6. Revocation -> transparent 401 re-auth retry!
    let revoked_jti = last_issued_jti.lock().unwrap().clone().unwrap();
    assert!(revocations.revoke(revoked_jti, i64::MAX / 2));
    // Saturated RevocationSet returns false without evicting live entries.
    let tiny_rev = RevocationSet::new(1);
    assert!(tiny_rev.revoke("jti-a", i64::MAX / 2));
    assert!(!tiny_rev.revoke("jti-b", i64::MAX / 2));
    assert!(tiny_rev.is_revoked("jti-a"));
    let rec_after_revoke = reader
        .get_record(&space, &bob_did, &post_col, &rk1)
        .await
        .unwrap();
    assert_eq!(rec_after_revoke.cid, cid1);
    assert_eq!(
        auth_count.load(Ordering::SeqCst),
        2,
        "must re-authorize once after revocation"
    );

    // 7. Tampered record JSON body with valid MAC -> ContentIntegrity error!
    bob_repo.lock().unwrap().tamper_get_record_body = true;
    assert!(matches!(
        reader.get_record(&space, &bob_did, &post_col, &rk1).await,
        Err(SpaceError::ContentIntegrity(_))
    ));
    bob_repo.lock().unwrap().tamper_get_record_body = false;

    // 8. Tampered blob bytes -> ContentIntegrity error!
    bob_repo.lock().unwrap().tamper_blob = true;
    assert!(matches!(
        reader.get_blob(&space, &bob_did, &blob_cid).await,
        Err(SpaceError::ContentIntegrity(_))
    ));
    bob_repo.lock().unwrap().tamper_blob = false;

    // 9. Incremental sync_repo full lifecycle:
    // (a) Empty state -> full STAR Reset
    let mut sync_state = SyncState::new();
    let out1 = reader
        .sync_repo(&space, &bob_did, &mut sync_state)
        .await
        .unwrap();
    assert!(out1.full_resync);
    assert!(
        matches!(out1.events.as_slice(), [SyncEvent::Reset { records, .. }] if records.len() == 1)
    );

    // (b) Incremental create + update + create-then-delete no-op
    {
        let mut g = bob_repo.lock().unwrap();
        g.put(
            "org.example.post",
            "post2",
            json!({"$type": "org.example.post", "text": "v1"}),
        );
        g.put(
            "org.example.post",
            "post2",
            json!({"$type": "org.example.post", "text": "v2"}),
        );
        g.put(
            "org.example.post",
            "ephemeral",
            json!({"$type": "org.example.post", "text": "gone"}),
        );
        g.delete("org.example.post", "ephemeral");
    }
    let out2 = reader
        .sync_repo(&space, &bob_did, &mut sync_state)
        .await
        .unwrap();
    assert!(!out2.full_resync);
    assert_eq!(
        out2.events.len(),
        1,
        "ephemeral create+delete must be collapsed"
    );
    assert!(matches!(&out2.events[0], SyncEvent::Put { rkey, .. } if rkey.as_str() == "post2"));

    // (c) Missing-value op (omit_op_values) -> transparently fetched via verified getRecord
    {
        let mut g = bob_repo.lock().unwrap();
        g.omit_op_values = true;
        g.put(
            "org.example.post",
            "post3",
            json!({"$type": "org.example.post", "text": "fetched"}),
        );
    }
    let out3 = reader
        .sync_repo(&space, &bob_did, &mut sync_state)
        .await
        .unwrap();
    assert!(!out3.full_resync);
    assert!(
        matches!(out3.events.as_slice(), [SyncEvent::Put { rkey, .. }] if rkey.as_str() == "post3")
    );
    bob_repo.lock().unwrap().omit_op_values = false;

    // (d) Truncated oplog -> transparent fallback to full STAR Reset
    bob_repo.lock().unwrap().truncate_ops = true;
    let out4 = reader
        .sync_repo(&space, &bob_did, &mut sync_state)
        .await
        .unwrap();
    assert!(out4.full_resync);
    assert!(
        matches!(out4.events.as_slice(), [SyncEvent::Reset { records, .. }] if records.len() == 3)
    );
    bob_repo.lock().unwrap().truncate_ops = false;

    // (e) Anti-rollback detection (both incremental AND via full-resync fallback!)
    bob_repo.lock().unwrap().rollback_commit = true;
    assert!(matches!(
        reader.sync_repo(&space, &bob_did, &mut sync_state).await,
        Err(SpaceError::ContentIntegrity(_))
    ));
    bob_repo.lock().unwrap().truncate_ops = true;
    assert!(matches!(
        reader.sync_repo(&space, &bob_did, &mut sync_state).await,
        Err(SpaceError::ContentIntegrity(_))
    ));
    bob_repo.lock().unwrap().truncate_ops = false;
    bob_repo.lock().unwrap().rollback_commit = false;

    // (f) RepoNotFound -> emits SyncEvent::Cleared and resets state
    bob_repo.lock().unwrap().repo_not_found = true;
    let out_empty = reader
        .sync_repo(&space, &bob_did, &mut sync_state)
        .await
        .unwrap();
    assert!(out_empty.commit.is_none());
    assert!(sync_state.rev.is_none());
    assert_eq!(out_empty.events, vec![SyncEvent::Cleared]);

    // 10. NotifyHub constant-time token verification & empty-token rejection
    let hub = NotifyHub::new();
    assert!(!hub.register(space.clone(), String::new()));
    assert!(hub.register(space.clone(), "secret-notify-token".into()));
    assert!(
        hub.verify_confirm(&SpaceConfirmRegistrationInput {
            challenge: "challenge-1".into(),
            space: space.clone(),
            token: "secret-notify-token".into(),
            extra: HashMap::new(),
        })
        .is_ok()
    );
    assert!(
        hub.verify_notify(&SpaceNotifySpaceUpdateInput {
            space: space.clone(),
            token: "wrong-token".into(),
            update: SpaceNotifySpaceUpdateInputUpdateUnion::SpaceNotifySpaceUpdateSpaceDeleted(
                Box::new(SpaceNotifySpaceUpdateSpaceDeleted {
                    extra: HashMap::new(),
                    extra_cbor: Vec::new(),
                }),
            ),
            extra: HashMap::new(),
        })
        .is_err()
    );
    let _ = AtomicBool::new(false);
}

#[tokio::test]
async fn singleflight_recovers_after_leader_cancellation() {
    use tokio::sync::Notify;

    struct BlockingOnceDelegation {
        first: AtomicBool,
        started: Arc<Notify>,
        user_did: Did,
        user_sk: Arc<P256SigningKey>,
    }

    #[async_trait]
    impl DelegationSource for BlockingOnceDelegation {
        async fn get_delegation_token(
            &self,
            space: &SpaceRef,
            aud: &str,
        ) -> Result<String, SpaceError> {
            if self.first.swap(false, Ordering::SeqCst) {
                self.started.notify_one();
                std::future::pending::<()>().await;
            }
            create_delegation_token(&self.user_did, space, aud, self.user_sk.as_ref(), Some(60))
        }
    }

    let alice_did: Did = "did:plc:alice00000000000000000000".parse().unwrap();
    let carol_did: Did = "did:plc:carol00000000000000000000".parse().unwrap();
    let space =
        SpaceRef::parse("at:space/did:plc:alice00000000000000000000/org.example.forum/self")
            .unwrap();

    let alice_sk = Arc::new(P256SigningKey::generate());
    let alice_kem = Arc::new(P256SigningKey::generate());
    let carol_sk = Arc::new(P256SigningKey::generate());
    let carol_kem = Arc::new(P256SigningKey::generate());
    let resolver = Arc::new(SwarmResolver::new());

    let alice_server = {
        let alice_did = alice_did.clone();
        let alice_sk = Arc::clone(&alice_sk);
        Server::new().procedure(
            "com.atproto.space.authorizeSpaceSync",
            move |input: SpaceAuthorizeSpaceSyncInput, _ctx: RequestContext| {
                let alice_did = alice_did.clone();
                let alice_sk = Arc::clone(&alice_sk);
                async move {
                    let cred_pk = shrike::crypto::parse_p256_did_key(&input.credential_key)
                        .map_err(|e| ServerError::invalid_request(e.to_string()))?;
                    let jwt = create_space_credential(
                        &alice_did,
                        &input.space,
                        &cred_pk,
                        alice_sk.as_ref(),
                        Some(300),
                    )
                    .map_err(|e| ServerError::internal(e.to_string()))?;
                    Ok(SpaceAuthorizeSpaceSyncOutput {
                        credential: jwt,
                        space_rev: None,
                        extra: HashMap::new(),
                    })
                }
            },
        )
    };
    let alice_addr = spawn_server(alice_server).await;
    resolver.register(
        &alice_did,
        &format!("http://{alice_addr}"),
        &alice_sk,
        &alice_kem,
    );
    resolver.register(&carol_did, "http://127.0.0.1:1", &carol_sk, &carol_kem);

    let started = Arc::new(Notify::new());
    let reader = Arc::new(
        SpaceReader::builder(Arc::clone(&resolver))
            .address_policy(AddressPolicy::AllowLocal)
            .delegation_source(Arc::new(BlockingOnceDelegation {
                first: AtomicBool::new(true),
                started: Arc::clone(&started),
                user_did: carol_did,
                user_sk: carol_sk,
            }))
            .build(),
    );

    // Spawn leader that blocks forever, then abort it mid-flight.
    let r1 = Arc::clone(&reader);
    let sp1 = space.clone();
    let leader = tokio::spawn(async move { r1.authorize_space(&sp1, false).await });
    started.notified().await;
    leader.abort();
    let _ = leader.await;

    // Subsequent authorize_space MUST recover and succeed as the new leader!
    let cred = reader.authorize_space(&space, false).await.unwrap();
    assert!(!cred.credential.is_empty());
}

/// Interop with other implementations' header spellings: the
/// `Atproto-Space-Credential` scheme is case-insensitive (RFC 9110 §11.1), and
/// the Dictionary fields `Signature-Input`, `Signature` and `Accept-Signature`
/// may be split across field lines, which are joined with ", " (RFC 9651 §4.2).
#[tokio::test]
async fn space_header_interop_scheme_case_and_split_field_lines() {
    let alice_did: Did = "did:plc:alice00000000000000000000".parse().unwrap();
    let bob_did: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
    let space =
        SpaceRef::parse("at:space/did:plc:alice00000000000000000000/org.example.forum/self")
            .unwrap();
    let alice_sk = P256SigningKey::generate();
    let bob_sk = P256SigningKey::generate();
    let bob_kem = Arc::new(P256SigningKey::generate());

    let resolver = Arc::new(SwarmResolver::new());
    resolver.register(&alice_did, "http://127.0.0.1:1", &alice_sk, &alice_sk);
    resolver.register(&bob_did, "http://127.0.0.1:1", &bob_sk, &bob_kem);

    let commit = SpaceCommit {
        ver: COMMIT_VERSION,
        repo: bob_did.clone(),
        space: space.clone(),
        rev: now_tid(),
        data: LtHash::new().digest(),
    };
    let signer = Arc::new(MacResponseSigner::new(Arc::clone(&bob_kem)));
    let server = {
        let commit = commit.clone();
        Server::new()
            .route("com.atproto.space.getLatestCommit")
            .auth(SpaceCredentialAuth::new(
                bob_did.clone(),
                Arc::clone(&resolver),
                Arc::new(RevocationSet::default()),
            ))
            .query_raw(move |ctx: RequestContext<SpaceCredentials>| {
                let signer = Arc::clone(&signer);
                let commit = commit.clone();
                async move { signer.attach_commit_mac(&ctx.headers, &commit, Output::empty()) }
            })
    };
    let addr = spawn_server(server).await;
    let url = format!("http://{addr}/xrpc/com.atproto.space.getLatestCommit");

    let cred_key = P256SigningKey::generate();
    let jwt = create_space_credential(
        &alice_did,
        &space,
        cred_key.p256_public_key(),
        &alice_sk,
        Some(300),
    )
    .unwrap();
    let http = reqwest::Client::new();

    // Returns a request whose PoP signature covers `scheme jwt` as sent.
    let request = |scheme: &str| {
        let auth = format!("{scheme} {jwt}");
        let pop = sign_credential_request(&auth, &bob_did, &cred_key).unwrap();
        http.get(&url)
            .header("authorization", pop.authorization)
            .header("atproto-space-audience", pop.atproto_space_audience)
            .header("signature-input", pop.signature_input)
            .header("signature", pop.signature)
    };

    // Scheme case.
    for scheme in [
        "Atproto-Space-Credential",
        "atproto-space-credential",
        "ATPROTO-SPACE-CREDENTIAL",
    ] {
        let resp = request(scheme).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{scheme}");
    }
    for scheme in ["Bearer", "Atproto-Space-CredentialX", "Atproto-Space"] {
        let resp = request(scheme).send().await.unwrap();
        assert_eq!(resp.status(), 401, "{scheme}");
    }

    // An unrelated signature on extra Signature-Input / Signature lines.
    let resp = request(CREDENTIAL_AUTH_SCHEME)
        .header(
            "signature-input",
            r#"other=("@method");tag="something-else""#,
        )
        .header("signature", "other=:AAAA:")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Our tag on two lines is still ambiguous and refused.
    let resp = request(CREDENTIAL_AUTH_SCHEME)
        .header(
            "signature-input",
            r#"sig2=("authorization" "atproto-space-audience");tag="atproto-space-credential""#,
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // A second Authorization line is never combined.
    let resp = request(CREDENTIAL_AUTH_SCHEME)
        .header("authorization", "Bearer extra")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    // Our MAC request on a second Accept-Signature line, after an unrelated one.
    let (key_share, secret) = encapsulate_mac_key(bob_kem.p256_public_key()).unwrap();
    let accept = format_mac_request(MacProfile::Commit, &key_share);
    let resp = request(CREDENTIAL_AUTH_SCHEME)
        .header(
            "accept-signature",
            r#"other=("@method");tag="something-else""#,
        )
        .header("accept-signature", &accept)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let header = |name: &str| resp.headers().get(name).unwrap().to_str().unwrap();
    verify_commit_mac(
        &commit,
        header(COMMIT_MAC_HEADER),
        header("signature-input"),
        header("signature"),
        &key_share,
        &secret,
    )
    .unwrap();

    // The same MAC tag twice across Accept-Signature lines is refused.
    let resp = request(CREDENTIAL_AUTH_SCHEME)
        .header("accept-signature", &accept)
        .header(
            "accept-signature",
            format!("dup={}", accept.split_once('=').unwrap().1),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Empty Accept-Signature lines are ignored: no MAC, no error.
    let resp = request(CREDENTIAL_AUTH_SCHEME)
        .header("accept-signature", "")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get(COMMIT_MAC_HEADER).is_none());
}
