//! High-level verified reader for ATProto Spaces (`SpaceReader`).
//!
//! Manages per-space singleflight credential caching (with fresh ephemeral
//! P-256 keys per `authorizeSpaceSync` and proactive renewal), SSRF-hardened
//! per-DID XRPC clients, RFC 9421 Proof-of-Possession signing, HPKE MAC
//! verification on responses, streaming STAR archive verification, raw blob
//! CID verification, and 72-hour cursor reset on `listWriters`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::api::com::atproto::{
    SpaceAuthorizeSpaceSyncInput, SpaceAuthorizeSpaceSyncNotify, SpaceAuthorizeSpaceSyncOutput,
    SpaceDefsCommit, SpaceGetBlobParams, SpaceGetLatestCommitOutput, SpaceGetLatestCommitParams,
    SpaceGetRecordOutput, SpaceGetRecordParams, SpaceGetRepoParams, SpaceListBlobsOutput,
    SpaceListBlobsParams, SpaceListRecordsOutput, SpaceListRecordsParams, SpaceListRepoOpsOpEntry,
    SpaceListRepoOpsOutput, SpaceListRepoOpsParams, SpaceListWritersOutput, SpaceListWritersParams,
};
use crate::cbor::{Cid, Codec};
use crate::crypto::{P256SigningKey, P256VerifyingKey, SigningKey};
use crate::identity::IdentityResolver;
use crate::outbound::{self, AddressPolicy};
use crate::space::SpaceError;
use crate::space::archive::{RepoStarRecord, read_repo_star};
use crate::space::credential::{create_client_attestation, now_sec, space_host_aud};
use crate::space::httpsig::{CREDENTIAL_AUTH_SCHEME, dictionary_header, sign_credential_request};
use crate::space::kem::encapsulate_mac_key;
use crate::space::mac::{
    COMMIT_MAC_HEADER, MacProfile, RECORD_MAC_HEADER, SpaceCommit, format_mac_request,
    verify_and_parse_commit_mac, verify_commit_mac, verify_record_mac_and_value,
};
use crate::syntax::{AtUri, Did, Nsid, RecordKey, SpaceRef, Tid};
use crate::xrpc::Client as XrpcClient;

/// Default maximum response size for `listRepoOps` JSON pages (64 MiB).
pub const LIST_REPO_OPS_MAX_BODY: usize = 64 * 1024 * 1024;
/// Default maximum blob download size (50 MiB).
pub const DEFAULT_MAX_BLOB_BYTES: usize = 50 * 1024 * 1024;
/// Default maximum STAR repo archive download size (128 MiB).
pub const DEFAULT_MAX_REPO_BYTES: usize = 128 * 1024 * 1024;
/// 72-hour writer-removal GC horizon (microseconds, matching TID timestamps).
const WRITER_CURSOR_MAX_AGE_MICROS: i64 = 72 * 60 * 60 * 1_000_000;

/// Source of `atproto-space-delegation+jwt` tokens (typically the user's own PDS
/// via `com.atproto.space.getDelegationToken`).
#[cfg_attr(
    all(target_family = "wasm", target_os = "unknown"),
    async_trait(?Send)
)]
#[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
pub trait DelegationSource: Send + Sync {
    async fn get_delegation_token(&self, space: &SpaceRef, aud: &str)
    -> Result<String, SpaceError>;
}

/// Source of `atproto-space-client-attestation+jwt` tokens for confidential clients.
#[cfg_attr(
    all(target_family = "wasm", target_os = "unknown"),
    async_trait(?Send)
)]
#[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
pub trait ClientAttestationSource: Send + Sync {
    async fn create_attestation(&self, aud: &str) -> Result<String, SpaceError>;
}

/// Built-in [`ClientAttestationSource`] backed by a static client ID and signing key.
pub struct StaticClientAttestation {
    pub client_id: String,
    pub signing_key: Arc<dyn SigningKey>,
    pub kid: Option<String>,
}

#[cfg_attr(
    all(target_family = "wasm", target_os = "unknown"),
    async_trait(?Send)
)]
#[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
impl ClientAttestationSource for StaticClientAttestation {
    async fn create_attestation(&self, aud: &str) -> Result<String, SpaceError> {
        create_client_attestation(
            &self.client_id,
            aud,
            self.kid.as_deref(),
            self.signing_key.as_ref(),
            None,
        )
    }
}

/// Notification endpoint registration passed to `authorizeSpaceSync`.
#[derive(Debug, Clone)]
pub struct NotifyRegistration {
    pub endpoint: String,
    pub token: String,
}

/// A cached Space Credential paired with its ephemeral P-256 PoP key.
#[derive(Clone)]
pub struct CachedCredential {
    pub credential: String,
    pub key: Arc<P256SigningKey>,
    pub expires_at_sec: i64,
    pub renew_at_sec: i64,
}

impl CachedCredential {
    fn is_fresh(&self, now: i64) -> bool {
        now < self.renew_at_sec
    }
}

/// A verified record returned by [`SpaceReader::get_record`].
#[derive(Debug, Clone)]
pub struct VerifiedSpaceRecord {
    pub uri: AtUri,
    pub cid: Cid,
    pub value: serde_json::Value,
    pub drisl: Vec<u8>,
}

/// A verified repo snapshot returned by [`SpaceReader::get_repo`].
#[derive(Debug, Clone)]
pub struct VerifiedRepoSnapshot {
    pub commit: SpaceCommit,
    pub records: Vec<RepoStarRecord>,
}

/// A verified page of repo operations returned by [`SpaceReader::list_repo_ops`].
#[derive(Debug, Clone)]
pub struct VerifiedRepoOpsPage {
    pub commit: SpaceCommit,
    pub cursor: Option<String>,
    pub ops: Vec<SpaceListRepoOpsOpEntry>,
}

#[derive(Clone)]
struct CachedHost {
    client: Arc<XrpcClient>,
    ops_client: Arc<XrpcClient>,
    kem_key: Option<P256VerifyingKey>,
}

enum CredSlot {
    Ready(Arc<CachedCredential>),
    InFlight(tokio::sync::watch::Receiver<Option<Result<Arc<CachedCredential>, String>>>),
}

/// Builder for [`SpaceReader`].
pub struct SpaceReaderBuilder<R: IdentityResolver> {
    resolver: Arc<R>,
    delegation_source: Option<Arc<dyn DelegationSource>>,
    client_attestation: Option<Arc<dyn ClientAttestationSource>>,
    notify: Option<NotifyRegistration>,
    address_policy: AddressPolicy,
    max_blob_bytes: usize,
    max_repo_bytes: usize,
}

impl<R: IdentityResolver> SpaceReaderBuilder<R> {
    pub fn delegation_source(mut self, source: Arc<dyn DelegationSource>) -> Self {
        self.delegation_source = Some(source);
        self
    }

    pub fn client_attestation(mut self, source: Arc<dyn ClientAttestationSource>) -> Self {
        self.client_attestation = Some(source);
        self
    }

    pub fn notify_registration(mut self, notify: NotifyRegistration) -> Self {
        self.notify = Some(notify);
        self
    }

    pub fn address_policy(mut self, policy: AddressPolicy) -> Self {
        self.address_policy = policy;
        self
    }

    pub fn max_blob_bytes(mut self, max_bytes: usize) -> Self {
        self.max_blob_bytes = max_bytes;
        self
    }

    pub fn max_repo_bytes(mut self, max_bytes: usize) -> Self {
        self.max_repo_bytes = max_bytes;
        self
    }

    pub fn build(self) -> SpaceReader<R> {
        let http = outbound::hardened_client(self.address_policy);
        SpaceReader {
            resolver: self.resolver,
            delegation_source: self.delegation_source,
            client_attestation: self.client_attestation,
            notify: self.notify,
            address_policy: self.address_policy,
            http,
            max_blob_bytes: self.max_blob_bytes,
            max_repo_bytes: self.max_repo_bytes,
            creds: Mutex::new(HashMap::new()),
            hosts: Mutex::new(HashMap::new()),
        }
    }
}

/// High-level verified reader for ATProto Spaces.
pub struct SpaceReader<R: IdentityResolver> {
    resolver: Arc<R>,
    delegation_source: Option<Arc<dyn DelegationSource>>,
    client_attestation: Option<Arc<dyn ClientAttestationSource>>,
    notify: Option<NotifyRegistration>,
    address_policy: AddressPolicy,
    http: reqwest::Client,
    max_blob_bytes: usize,
    max_repo_bytes: usize,
    creds: Mutex<HashMap<SpaceRef, CredSlot>>,
    hosts: Mutex<HashMap<Did, CachedHost>>,
}

impl<R: IdentityResolver> SpaceReader<R> {
    /// Start building a [`SpaceReader`] backed by `resolver`.
    pub fn builder(resolver: Arc<R>) -> SpaceReaderBuilder<R> {
        SpaceReaderBuilder {
            resolver,
            delegation_source: None,
            client_attestation: None,
            notify: None,
            address_policy: AddressPolicy::DenyLocal,
            max_blob_bytes: DEFAULT_MAX_BLOB_BYTES,
            max_repo_bytes: DEFAULT_MAX_REPO_BYTES,
        }
    }

    /// Resolve (or fetch from cache) the SSRF-checked XRPC host info and `#atproto_kem`
    /// public key for `did`.
    async fn resolve_host(&self, did: &Did, force_refresh: bool) -> Result<CachedHost, SpaceError> {
        if !force_refresh
            && let Ok(guard) = self.hosts.lock()
            && let Some(cached) = guard.get(did)
        {
            return Ok(cached.clone());
        }

        if force_refresh {
            self.resolver.purge(did).await;
            if let Ok(mut guard) = self.hosts.lock() {
                guard.remove(did);
            }
        }

        let id = self.resolver.lookup_did_doc(did).await?;
        let pds_url = id
            .pds_endpoint()
            .ok_or_else(|| {
                SpaceError::Identity(crate::identity::IdentityError::InvalidDocument(format!(
                    "DID {did} has no #atproto_pds service"
                )))
            })?
            .trim_end_matches('/')
            .to_owned();

        validate_pds_url(&pds_url, self.address_policy)?;

        let kem_key = id.kem_key().ok();
        let client = Arc::new(XrpcClient::with_http_client(&pds_url, self.http.clone()));
        let ops_client = Arc::new(
            XrpcClient::with_http_client(&pds_url, self.http.clone())
                .with_max_response_body(LIST_REPO_OPS_MAX_BODY),
        );
        let entry = CachedHost {
            client,
            ops_client,
            kem_key,
        };
        if let Ok(mut guard) = self.hosts.lock() {
            guard.insert(did.clone(), entry.clone());
        }
        Ok(entry)
    }

    /// Obtain a valid Space Credential for `space`, coalescing concurrent
    /// authorization requests per space via singleflight.
    ///
    /// Cancellation-safe: if the singleflight leader task is dropped/aborted
    /// mid-flight, its RAII guard cleans up the `InFlight` slot and waiting
    /// callers transparently retry as the new leader.
    pub async fn authorize_space(
        &self,
        space: &SpaceRef,
        force_refresh: bool,
    ) -> Result<Arc<CachedCredential>, SpaceError> {
        let mut force = force_refresh;
        loop {
            let now = now_sec();
            let waiter = {
                let guard = self.creds.lock().map_err(|_| {
                    SpaceError::InvalidToken("credential cache lock poisoned".into())
                })?;
                if !force && let Some(slot) = guard.get(space) {
                    match slot {
                        CredSlot::Ready(c) if c.is_fresh(now) => return Ok(Arc::clone(c)),
                        CredSlot::InFlight(rx) => Some(rx.clone()),
                        CredSlot::Ready(_) => None,
                    }
                } else {
                    None
                }
            };

            if let Some(mut rx) = waiter {
                if rx.wait_for(|v| v.is_some()).await.is_err() {
                    force = false;
                    continue;
                }
                let result = rx.borrow().clone();
                return match result {
                    Some(Ok(cred)) => Ok(cred),
                    Some(Err(msg)) => Err(SpaceError::InvalidToken(msg)),
                    None => {
                        force = false;
                        continue;
                    }
                };
            }

            let (tx, rx) = tokio::sync::watch::channel(None);
            {
                let mut guard = self.creds.lock().map_err(|_| {
                    SpaceError::InvalidToken("credential cache lock poisoned".into())
                })?;
                guard.insert(space.clone(), CredSlot::InFlight(rx.clone()));
            }
            struct LeaderGuard<'a> {
                creds: &'a Mutex<HashMap<SpaceRef, CredSlot>>,
                space: SpaceRef,
                rx: tokio::sync::watch::Receiver<Option<Result<Arc<CachedCredential>, String>>>,
                completed: bool,
            }
            impl Drop for LeaderGuard<'_> {
                fn drop(&mut self) {
                    if !self.completed
                        && let Ok(mut guard) = self.creds.lock()
                        && matches!(
                            guard.get(&self.space),
                            Some(CredSlot::InFlight(existing)) if existing.same_channel(&self.rx)
                        )
                    {
                        guard.remove(&self.space);
                    }
                }
            }
            let mut leader_guard = LeaderGuard {
                creds: &self.creds,
                space: space.clone(),
                rx,
                completed: false,
            };

            let res = self.fetch_new_credential(space).await;
            leader_guard.completed = true;
            match &res {
                Ok(cred) => {
                    if let Ok(mut guard) = self.creds.lock()
                        && matches!(
                            guard.get(space),
                            Some(CredSlot::InFlight(existing)) if existing.same_channel(&leader_guard.rx)
                        )
                    {
                        guard.insert(space.clone(), CredSlot::Ready(Arc::clone(cred)));
                    }
                    let _ = tx.send(Some(Ok(Arc::clone(cred))));
                }
                Err(e) => {
                    if let Ok(mut guard) = self.creds.lock()
                        && matches!(
                            guard.get(space),
                            Some(CredSlot::InFlight(existing)) if existing.same_channel(&leader_guard.rx)
                        )
                    {
                        guard.remove(space);
                    }
                    let _ = tx.send(Some(Err(e.to_string())));
                }
            }
            return res;
        }
    }

    async fn fetch_new_credential(
        &self,
        space: &SpaceRef,
    ) -> Result<Arc<CachedCredential>, SpaceError> {
        let space_did = Did::try_from(space.space_did())?;
        let host = self.resolve_host(&space_did, false).await?;
        let aud = space_host_aud(&space_did);

        let delegation_token = match &self.delegation_source {
            Some(src) => Some(src.get_delegation_token(space, &aud).await?),
            None => None,
        };
        let client_attestation = match &self.client_attestation {
            Some(src) => Some(src.create_attestation(&aud).await?),
            None => None,
        };

        // Fresh ephemeral P-256 key per authorizeSpaceSync.
        let cred_key = Arc::new(P256SigningKey::generate());
        let input = SpaceAuthorizeSpaceSyncInput {
            client_attestation,
            credential_key: cred_key.public_key().did_key(),
            delegation_token,
            notify: self.notify.as_ref().map(|n| SpaceAuthorizeSpaceSyncNotify {
                endpoint: n.endpoint.clone(),
                token: n.token.clone(),
                extra: HashMap::new(),
                extra_cbor: Vec::new(),
            }),
            space: space.clone(),
            extra: HashMap::new(),
        };

        let out: SpaceAuthorizeSpaceSyncOutput = host
            .client
            .procedure("com.atproto.space.authorizeSpaceSync", &input)
            .await?;

        let (iat, exp) = peek_jwt_timing(&out.credential)?;
        let ttl = exp.saturating_sub(iat).max(1);
        let renew_margin = (ttl / 2).min(60);
        let renew_at_sec = exp.saturating_sub(renew_margin);

        Ok(Arc::new(CachedCredential {
            credential: out.credential,
            key: cred_key,
            expires_at_sec: exp,
            renew_at_sec,
        }))
    }

    /// Build RFC 9421 Space Credential PoP headers (+ optional HPKE `Accept-Signature`).
    fn build_request_headers(
        cred: &CachedCredential,
        audience: &Did,
        accept_signature: Option<&str>,
    ) -> Result<HeaderMap, SpaceError> {
        let auth_val = format!("{CREDENTIAL_AUTH_SCHEME} {}", cred.credential);
        let pop = sign_credential_request(&auth_val, audience, &cred.key)?;

        let mut map = HeaderMap::new();
        map.insert(
            reqwest::header::AUTHORIZATION,
            HeaderValue::from_str(&pop.authorization)
                .map_err(|e| SpaceError::InvalidSignature(e.to_string()))?,
        );
        map.insert(
            HeaderName::from_static("atproto-space-audience"),
            HeaderValue::from_str(&pop.atproto_space_audience)
                .map_err(|e| SpaceError::InvalidSignature(e.to_string()))?,
        );
        map.insert(
            HeaderName::from_static("signature-input"),
            HeaderValue::from_str(&pop.signature_input)
                .map_err(|e| SpaceError::InvalidSignature(e.to_string()))?,
        );
        map.insert(
            HeaderName::from_static("signature"),
            HeaderValue::from_str(&pop.signature)
                .map_err(|e| SpaceError::InvalidSignature(e.to_string()))?,
        );
        if let Some(accept) = accept_signature {
            map.insert(
                HeaderName::from_static("accept-signature"),
                HeaderValue::from_str(accept).map_err(|e| SpaceError::InvalidMac(e.to_string()))?,
            );
        }
        Ok(map)
    }

    /// Verified `com.atproto.space.getRecord`: checks Record MAC + canonical DRISL CBOR CID.
    pub async fn get_record(
        &self,
        space: &SpaceRef,
        repo: &Did,
        collection: &Nsid,
        rkey: &RecordKey,
    ) -> Result<VerifiedSpaceRecord, SpaceError> {
        let expected_uri: AtUri = format!("{space}/{repo}/{collection}/{rkey}").parse()?;
        let params = SpaceGetRecordParams {
            collection: collection.as_str().to_owned(),
            repo: repo.as_str().to_owned(),
            rkey: rkey.as_str().to_owned(),
            space: space.as_str().to_owned(),
        };

        for auth_attempt in 0..2 {
            let cred = self.authorize_space(space, auth_attempt > 0).await?;
            for kem_attempt in 0..2 {
                let host = self.resolve_host(repo, kem_attempt > 0).await?;
                let kem_pk = host.kem_key.as_ref().ok_or_else(|| {
                    SpaceError::Identity(crate::identity::IdentityError::InvalidDocument(format!(
                        "DID {repo} has no #atproto_kem P-256 key"
                    )))
                })?;

                let last_mac: Mutex<Option<(String, zeroize::Zeroizing<[u8; 32]>)>> =
                    Mutex::new(None);
                let res: Result<(SpaceGetRecordOutput, HeaderMap), crate::xrpc::Error> = host
                    .client
                    .query_with_headers("com.atproto.space.getRecord", &params, || {
                        let (key_share, secret) =
                            encapsulate_mac_key(kem_pk).map_err(|e| xrpc_err(e.to_string()))?;
                        let accept = format_mac_request(MacProfile::Record, &key_share);
                        let hdrs = Self::build_request_headers(&cred, repo, Some(&accept))
                            .map_err(|e| xrpc_err(e.to_string()))?;
                        if let Ok(mut g) = last_mac.lock() {
                            *g = Some((key_share, secret));
                        }
                        Ok(hdrs)
                    })
                    .await;

                match res {
                    Ok((out, resp_headers)) => {
                        let (key_share, secret) =
                            last_mac.into_inner().ok().flatten().ok_or_else(|| {
                                SpaceError::InvalidMac("missing MAC state".into())
                            })?;
                        if out.uri != expected_uri {
                            return Err(SpaceError::ContentIntegrity(format!(
                                "record URI mismatch: expected {expected_uri}, got {}",
                                out.uri
                            )));
                        }
                        let cid: Cid = out.cid.parse().map_err(|e| {
                            SpaceError::ContentIntegrity(format!("invalid record CID: {e}"))
                        })?;
                        let covered = &get_dict_header(&resp_headers, RECORD_MAC_HEADER)?;
                        let sig_in = &get_dict_header(&resp_headers, "signature-input")?;
                        let sig = &get_dict_header(&resp_headers, "signature")?;

                        match verify_record_mac_and_value(
                            &expected_uri,
                            &cid,
                            &out.value,
                            covered,
                            sig_in,
                            sig,
                            &key_share,
                            &secret,
                        ) {
                            Ok(drisl) => {
                                return Ok(VerifiedSpaceRecord {
                                    uri: out.uri,
                                    cid,
                                    value: out.value,
                                    drisl,
                                });
                            }
                            Err(SpaceError::InvalidMac(_)) if kem_attempt == 0 => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) if is_auth_error(&e) && auth_attempt == 0 => break,
                    Err(e) => return Err(SpaceError::Xrpc(e)),
                }
            }
        }

        Err(SpaceError::InvalidToken(
            "failed to authenticate space getRecord after retry".into(),
        ))
    }

    /// Typed convenience wrapper around [`Self::get_record`].
    pub async fn get_record_as<T: DeserializeOwned>(
        &self,
        space: &SpaceRef,
        repo: &Did,
        collection: &Nsid,
        rkey: &RecordKey,
    ) -> Result<(VerifiedSpaceRecord, T), SpaceError> {
        let rec = self.get_record(space, repo, collection, rkey).await?;
        let typed: T = serde_json::from_value(rec.value.clone()).map_err(|e| {
            SpaceError::ContentIntegrity(format!("record deserialization failed: {e}"))
        })?;
        Ok((rec, typed))
    }

    /// `com.atproto.space.listRecords` with Space Credential PoP.
    pub async fn list_records(
        &self,
        space: &SpaceRef,
        repo: &Did,
        collection: Option<&Nsid>,
        limit: Option<i64>,
        cursor: Option<&str>,
        exclude_values: Option<bool>,
    ) -> Result<SpaceListRecordsOutput, SpaceError> {
        let params = SpaceListRecordsParams {
            collection: collection.map(|c| c.as_str().to_owned()),
            cursor: cursor.map(str::to_owned),
            exclude_values,
            limit,
            repo: repo.as_str().to_owned(),
            space: space.as_str().to_owned(),
        };
        let host = self.resolve_host(repo, false).await?;
        for auth_attempt in 0..2 {
            let cred = self.authorize_space(space, auth_attempt > 0).await?;
            let res: Result<(SpaceListRecordsOutput, HeaderMap), crate::xrpc::Error> = host
                .client
                .query_with_headers("com.atproto.space.listRecords", &params, || {
                    Self::build_request_headers(&cred, repo, None)
                        .map_err(|e| xrpc_err(e.to_string()))
                })
                .await;
            match res {
                Ok((out, _)) => return Ok(out),
                Err(e) if is_auth_error(&e) && auth_attempt == 0 => continue,
                Err(e) => return Err(SpaceError::Xrpc(e)),
            }
        }
        Err(SpaceError::InvalidToken(
            "failed to authenticate space listRecords".into(),
        ))
    }

    /// Verified `com.atproto.space.getLatestCommit`: checks Commit MAC + repo/space match.
    pub async fn get_latest_commit(
        &self,
        space: &SpaceRef,
        repo: &Did,
    ) -> Result<SpaceCommit, SpaceError> {
        let params = SpaceGetLatestCommitParams {
            repo: repo.as_str().to_owned(),
            space: space.as_str().to_owned(),
        };

        for auth_attempt in 0..2 {
            let cred = self.authorize_space(space, auth_attempt > 0).await?;
            for kem_attempt in 0..2 {
                let host = self.resolve_host(repo, kem_attempt > 0).await?;
                let kem_pk = host.kem_key.as_ref().ok_or_else(|| {
                    SpaceError::Identity(crate::identity::IdentityError::InvalidDocument(format!(
                        "DID {repo} has no #atproto_kem P-256 key"
                    )))
                })?;

                let last_mac: Mutex<Option<(String, zeroize::Zeroizing<[u8; 32]>)>> =
                    Mutex::new(None);
                let res: Result<(SpaceGetLatestCommitOutput, HeaderMap), crate::xrpc::Error> = host
                    .client
                    .query_with_headers("com.atproto.space.getLatestCommit", &params, || {
                        let (key_share, secret) =
                            encapsulate_mac_key(kem_pk).map_err(|e| xrpc_err(e.to_string()))?;
                        let accept = format_mac_request(MacProfile::Commit, &key_share);
                        let hdrs = Self::build_request_headers(&cred, repo, Some(&accept))
                            .map_err(|e| xrpc_err(e.to_string()))?;
                        if let Ok(mut g) = last_mac.lock() {
                            *g = Some((key_share, secret));
                        }
                        Ok(hdrs)
                    })
                    .await;

                match res {
                    Ok((out, resp_headers)) => {
                        let (key_share, secret) =
                            last_mac.into_inner().ok().flatten().ok_or_else(|| {
                                SpaceError::InvalidMac("missing MAC state".into())
                            })?;
                        let commit = convert_api_commit(&out.commit)?;
                        if &commit.repo != repo || &commit.space != space {
                            return Err(SpaceError::ContentIntegrity(format!(
                                "commit is for ({}, {}), expected ({repo}, {space})",
                                commit.repo, commit.space
                            )));
                        }
                        let covered = &get_dict_header(&resp_headers, COMMIT_MAC_HEADER)?;
                        let sig_in = &get_dict_header(&resp_headers, "signature-input")?;
                        let sig = &get_dict_header(&resp_headers, "signature")?;
                        match verify_commit_mac(&commit, covered, sig_in, sig, &key_share, &secret)
                        {
                            Ok(()) => return Ok(commit),
                            Err(SpaceError::InvalidMac(_)) if kem_attempt == 0 => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) if is_auth_error(&e) && auth_attempt == 0 => break,
                    Err(e) => return Err(SpaceError::Xrpc(e)),
                }
            }
        }
        Err(SpaceError::InvalidToken(
            "failed to authenticate space getLatestCommit".into(),
        ))
    }

    /// Verified `com.atproto.space.getRepo`: checks Commit MAC + STAR archive + LtHash.
    pub async fn get_repo(
        &self,
        space: &SpaceRef,
        repo: &Did,
    ) -> Result<VerifiedRepoSnapshot, SpaceError> {
        let params = SpaceGetRepoParams {
            repo: repo.as_str().to_owned(),
            space: space.as_str().to_owned(),
        };

        for auth_attempt in 0..2 {
            let cred = self.authorize_space(space, auth_attempt > 0).await?;
            for kem_attempt in 0..2 {
                let host = self.resolve_host(repo, kem_attempt > 0).await?;
                let kem_pk = host.kem_key.as_ref().ok_or_else(|| {
                    SpaceError::Identity(crate::identity::IdentityError::InvalidDocument(format!(
                        "DID {repo} has no #atproto_kem P-256 key"
                    )))
                })?;

                let last_mac: Mutex<Option<(String, zeroize::Zeroizing<[u8; 32]>)>> =
                    Mutex::new(None);
                let res = host
                    .client
                    .query_response_with_hook("com.atproto.space.getRepo", &params, || {
                        let (key_share, secret) =
                            encapsulate_mac_key(kem_pk).map_err(|e| xrpc_err(e.to_string()))?;
                        let accept = format_mac_request(MacProfile::Commit, &key_share);
                        let hdrs = Self::build_request_headers(&cred, repo, Some(&accept))
                            .map_err(|e| xrpc_err(e.to_string()))?;
                        if let Ok(mut g) = last_mac.lock() {
                            *g = Some((key_share, secret));
                        }
                        Ok(hdrs)
                    })
                    .await;

                match res {
                    Ok((resp, resp_headers)) => {
                        let (key_share, secret) =
                            last_mac.into_inner().ok().flatten().ok_or_else(|| {
                                SpaceError::InvalidMac("missing MAC state".into())
                            })?;
                        let covered = &get_dict_header(&resp_headers, COMMIT_MAC_HEADER)?;
                        let sig_in = &get_dict_header(&resp_headers, "signature-input")?;
                        let sig = &get_dict_header(&resp_headers, "signature")?;
                        let authed_commit = match verify_and_parse_commit_mac(
                            space, repo, covered, sig_in, sig, &key_share, &secret,
                        ) {
                            Ok(c) => c,
                            Err(SpaceError::InvalidMac(_)) if kem_attempt == 0 => continue,
                            Err(e) => return Err(e),
                        };

                        let bytes = outbound::read_capped(resp, self.max_repo_bytes)
                            .await
                            .map_err(crate::xrpc::Error::Network)?
                            .ok_or_else(|| {
                                SpaceError::InvalidArchive(format!(
                                    "STAR archive exceeded {} byte limit",
                                    self.max_repo_bytes
                                ))
                            })?;

                        let archive = read_repo_star(bytes.as_slice())?;
                        if archive.commit != authed_commit {
                            return Err(SpaceError::ContentIntegrity(
                                "STAR metadata commit does not match authenticated Commit MAC"
                                    .into(),
                            ));
                        }
                        return Ok(VerifiedRepoSnapshot {
                            commit: archive.commit,
                            records: archive.records,
                        });
                    }
                    Err(e) if is_auth_error(&e) && auth_attempt == 0 => break,
                    Err(e) => return Err(SpaceError::Xrpc(e)),
                }
            }
        }
        Err(SpaceError::InvalidToken(
            "failed to authenticate space getRepo".into(),
        ))
    }

    /// Verified `com.atproto.space.listRepoOps`: checks Commit MAC on every page.
    pub async fn list_repo_ops(
        &self,
        space: &SpaceRef,
        repo: &Did,
        since: Option<&Tid>,
        limit: Option<i64>,
        cursor: Option<&str>,
        exclude_values: Option<bool>,
    ) -> Result<VerifiedRepoOpsPage, SpaceError> {
        let params = SpaceListRepoOpsParams {
            cursor: cursor.map(str::to_owned),
            exclude_values,
            limit,
            repo: repo.as_str().to_owned(),
            since: since.map(|t| t.to_string()),
            space: space.as_str().to_owned(),
        };

        for auth_attempt in 0..2 {
            let cred = self.authorize_space(space, auth_attempt > 0).await?;
            for kem_attempt in 0..2 {
                let host = self.resolve_host(repo, kem_attempt > 0).await?;
                let kem_pk = host.kem_key.as_ref().ok_or_else(|| {
                    SpaceError::Identity(crate::identity::IdentityError::InvalidDocument(format!(
                        "DID {repo} has no #atproto_kem P-256 key"
                    )))
                })?;

                let last_mac: Mutex<Option<(String, zeroize::Zeroizing<[u8; 32]>)>> =
                    Mutex::new(None);
                let res: Result<(SpaceListRepoOpsOutput, HeaderMap), crate::xrpc::Error> = host
                    .ops_client
                    .query_with_headers("com.atproto.space.listRepoOps", &params, || {
                        let (key_share, secret) =
                            encapsulate_mac_key(kem_pk).map_err(|e| xrpc_err(e.to_string()))?;
                        let accept = format_mac_request(MacProfile::Commit, &key_share);
                        let hdrs = Self::build_request_headers(&cred, repo, Some(&accept))
                            .map_err(|e| xrpc_err(e.to_string()))?;
                        if let Ok(mut g) = last_mac.lock() {
                            *g = Some((key_share, secret));
                        }
                        Ok(hdrs)
                    })
                    .await;

                match res {
                    Ok((out, resp_headers)) => {
                        let (key_share, secret) =
                            last_mac.into_inner().ok().flatten().ok_or_else(|| {
                                SpaceError::InvalidMac("missing MAC state".into())
                            })?;
                        let commit = convert_api_commit(&out.commit)?;
                        if &commit.repo != repo || &commit.space != space {
                            return Err(SpaceError::ContentIntegrity(format!(
                                "listRepoOps commit is for ({}, {}), expected ({repo}, {space})",
                                commit.repo, commit.space
                            )));
                        }
                        let covered = &get_dict_header(&resp_headers, COMMIT_MAC_HEADER)?;
                        let sig_in = &get_dict_header(&resp_headers, "signature-input")?;
                        let sig = &get_dict_header(&resp_headers, "signature")?;
                        match verify_commit_mac(&commit, covered, sig_in, sig, &key_share, &secret)
                        {
                            Ok(()) => {
                                return Ok(VerifiedRepoOpsPage {
                                    commit,
                                    cursor: out.cursor,
                                    ops: out.ops,
                                });
                            }
                            Err(SpaceError::InvalidMac(_)) if kem_attempt == 0 => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    Err(e) if is_auth_error(&e) && auth_attempt == 0 => break,
                    Err(e) => return Err(SpaceError::Xrpc(e)),
                }
            }
        }
        Err(SpaceError::InvalidToken(
            "failed to authenticate space listRepoOps".into(),
        ))
    }

    /// Verified `com.atproto.space.getBlob`: checks that the downloaded bytes'
    /// raw CID (SHA-256) matches `cid`.
    pub async fn get_blob(
        &self,
        space: &SpaceRef,
        repo: &Did,
        cid: &Cid,
    ) -> Result<Vec<u8>, SpaceError> {
        let params = SpaceGetBlobParams {
            cid: cid.to_string(),
            repo: repo.as_str().to_owned(),
            space: space.as_str().to_owned(),
        };
        let host = self.resolve_host(repo, false).await?;
        for auth_attempt in 0..2 {
            let cred = self.authorize_space(space, auth_attempt > 0).await?;
            let res = host
                .client
                .query_response_with_hook("com.atproto.space.getBlob", &params, || {
                    Self::build_request_headers(&cred, repo, None)
                        .map_err(|e| xrpc_err(e.to_string()))
                })
                .await;
            match res {
                Ok((resp, _)) => {
                    let bytes = outbound::read_capped(resp, self.max_blob_bytes)
                        .await
                        .map_err(crate::xrpc::Error::Network)?
                        .ok_or_else(|| {
                            SpaceError::ContentIntegrity(format!(
                                "blob exceeded {} byte limit",
                                self.max_blob_bytes
                            ))
                        })?;
                    let expected = Cid::compute(Codec::Raw, &bytes);
                    // Also allow matching by SHA-256 digest if the CID uses another codec.
                    let digest: [u8; 32] = Sha256::digest(&bytes).into();
                    if &expected != cid && cid.hash() != digest.as_slice() {
                        return Err(SpaceError::ContentIntegrity(format!(
                            "blob CID mismatch: expected {cid}, got {expected}"
                        )));
                    }
                    return Ok(bytes);
                }
                Err(e) if is_auth_error(&e) && auth_attempt == 0 => continue,
                Err(e) => return Err(SpaceError::Xrpc(e)),
            }
        }
        Err(SpaceError::InvalidToken(
            "failed to authenticate space getBlob".into(),
        ))
    }

    /// `com.atproto.space.listBlobs` with Space Credential PoP.
    pub async fn list_blobs(
        &self,
        space: &SpaceRef,
        repo: &Did,
        limit: Option<i64>,
        cursor: Option<&str>,
    ) -> Result<SpaceListBlobsOutput, SpaceError> {
        let params = SpaceListBlobsParams {
            cursor: cursor.map(str::to_owned),
            limit,
            repo: repo.as_str().to_owned(),
            space: space.as_str().to_owned(),
        };
        let host = self.resolve_host(repo, false).await?;
        for auth_attempt in 0..2 {
            let cred = self.authorize_space(space, auth_attempt > 0).await?;
            let res: Result<(SpaceListBlobsOutput, HeaderMap), crate::xrpc::Error> = host
                .client
                .query_with_headers("com.atproto.space.listBlobs", &params, || {
                    Self::build_request_headers(&cred, repo, None)
                        .map_err(|e| xrpc_err(e.to_string()))
                })
                .await;
            match res {
                Ok((out, _)) => return Ok(out),
                Err(e) if is_auth_error(&e) && auth_attempt == 0 => continue,
                Err(e) => return Err(SpaceError::Xrpc(e)),
            }
        }
        Err(SpaceError::InvalidToken(
            "failed to authenticate space listBlobs".into(),
        ))
    }

    /// `com.atproto.space.listWriters` against the space host, enforcing the
    /// 72-hour cursor reset rule: if `cursor` is older than 72 hours, it is
    /// omitted so the full writer set is returned.
    pub async fn list_writers(
        &self,
        space: &SpaceRef,
        cursor: Option<&Tid>,
        limit: Option<i64>,
    ) -> Result<SpaceListWritersOutput, SpaceError> {
        let effective_cursor = cursor.and_then(|tid| {
            let now_micros = now_sec().saturating_mul(1_000_000);
            let tid_micros = tid.timestamp_micros() as i64;
            if now_micros.saturating_sub(tid_micros) > WRITER_CURSOR_MAX_AGE_MICROS {
                None
            } else {
                Some(tid.to_string())
            }
        });

        let params = SpaceListWritersParams {
            cursor: effective_cursor,
            limit,
            space: space.as_str().to_owned(),
        };
        let space_did = Did::try_from(space.space_did())?;
        let host = self.resolve_host(&space_did, false).await?;
        for auth_attempt in 0..2 {
            let cred = self.authorize_space(space, auth_attempt > 0).await?;
            let res: Result<(SpaceListWritersOutput, HeaderMap), crate::xrpc::Error> = host
                .client
                .query_with_headers("com.atproto.space.listWriters", &params, || {
                    Self::build_request_headers(&cred, &space_did, None)
                        .map_err(|e| xrpc_err(e.to_string()))
                })
                .await;
            match res {
                Ok((out, _)) => return Ok(out),
                Err(e) if is_auth_error(&e) && auth_attempt == 0 => continue,
                Err(e) => return Err(SpaceError::Xrpc(e)),
            }
        }
        Err(SpaceError::InvalidToken(
            "failed to authenticate space listWriters".into(),
        ))
    }
}

pub(crate) fn convert_api_commit(c: &SpaceDefsCommit) -> Result<SpaceCommit, SpaceError> {
    if c.data.0.len() != 32 {
        return Err(SpaceError::ContentIntegrity(format!(
            "commit.data must be 32 bytes, got {}",
            c.data.0.len()
        )));
    }
    let mut data = [0u8; 32];
    data.copy_from_slice(&c.data.0);
    Ok(SpaceCommit {
        ver: c.ver,
        repo: c.repo.clone(),
        space: c.space.clone(),
        rev: c.rev,
        data,
    })
}

fn validate_pds_url(pds_url: &str, policy: AddressPolicy) -> Result<(), SpaceError> {
    let parsed = url::Url::parse(pds_url).map_err(|e| {
        SpaceError::Identity(crate::identity::IdentityError::InvalidDocument(format!(
            "invalid PDS URL {pds_url:?}: {e}"
        )))
    })?;
    match parsed.scheme() {
        "https" => {}
        "http" if policy == AddressPolicy::AllowLocal => {}
        other => {
            return Err(SpaceError::Identity(
                crate::identity::IdentityError::InvalidDocument(format!(
                    "unsupported PDS URL scheme {other:?} under {policy:?}"
                )),
            ));
        }
    }
    if let Some(host) = parsed.host_str()
        && outbound::host_is_blocked_literal_ip(host, policy)
    {
        return Err(SpaceError::Identity(
            crate::identity::IdentityError::InvalidDocument(format!(
                "refusing to connect to local/private PDS host {host:?}"
            )),
        ));
    }
    Ok(())
}

fn peek_jwt_timing(jwt: &str) -> Result<(i64, i64), SpaceError> {
    let mut parts = jwt.split('.');
    let _hdr = parts.next();
    let payload_b64 = parts
        .next()
        .ok_or_else(|| SpaceError::InvalidToken("malformed credential JWT".into()))?;
    let bytes = data_encoding::BASE64URL_NOPAD
        .decode(payload_b64.as_bytes())
        .map_err(|e| SpaceError::InvalidToken(format!("invalid credential payload base64: {e}")))?;
    #[derive(serde::Deserialize)]
    struct Timing {
        iat: i64,
        exp: i64,
    }
    let t: Timing = serde_json::from_slice(&bytes)
        .map_err(|e| SpaceError::InvalidToken(format!("invalid credential timing claims: {e}")))?;
    Ok((t.iat, t.exp))
}

/// Read a Dictionary Structured Field response header (`Signature-Input`,
/// `Signature`, or a covered MAC header), joining split field lines.
fn get_dict_header(headers: &HeaderMap, name: &str) -> Result<String, SpaceError> {
    dictionary_header(headers, name)
        .map_err(|e| SpaceError::InvalidMac(format!("non-ASCII header {name:?}: {e}")))?
        .ok_or_else(|| SpaceError::InvalidMac(format!("missing response header {name:?}")))
}

fn is_auth_error(err: &crate::xrpc::Error) -> bool {
    matches!(err, crate::xrpc::Error::Xrpc { status: 401, .. })
}

fn xrpc_err(msg: String) -> crate::xrpc::Error {
    crate::xrpc::Error::Xrpc {
        status: 0,
        error: "SpaceHookError".into(),
        message: msg,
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
    use crate::space::COMMIT_VERSION;
    use crate::space::kem::decapsulate_mac_key;
    use crate::space::mac::{parse_mac_request, sign_commit_mac};

    // A Commit MAC response whose dictionary headers arrive split across
    // field lines (and with an intermediary's extra signature) still verifies.
    #[test]
    fn commit_mac_response_headers_across_field_lines() {
        let kem = P256SigningKey::generate();
        let (key_share, sender_secret) = encapsulate_mac_key(kem.p256_public_key()).unwrap();
        let accept = format_mac_request(MacProfile::Commit, &key_share);
        let req = parse_mac_request(&accept, MacProfile::Commit)
            .unwrap()
            .unwrap();
        let recip_secret = decapsulate_mac_key(&kem, &req.key_share).unwrap();
        let commit = SpaceCommit {
            ver: COMMIT_VERSION,
            repo: "did:plc:bob0000000000000000000000".parse().unwrap(),
            space: SpaceRef::parse(
                "at:space/did:plc:alice00000000000000000000/org.example.forum/self",
            )
            .unwrap(),
            rev: "3l7k2xyz56742".parse().unwrap(),
            data: [7; 32],
        };
        let hdrs = sign_commit_mac(&commit, &req, &recip_secret);

        let (first, rest) = hdrs.covered_header_value.split_once(", ").unwrap();
        let mut map = HeaderMap::new();
        for (name, value) in [
            (COMMIT_MAC_HEADER, first),
            (COMMIT_MAC_HEADER, rest),
            ("signature-input", hdrs.signature_input.as_str()),
            ("signature-input", r#"proxy=("@status");tag="proxy""#),
            ("signature", hdrs.signature.as_str()),
            ("signature", "proxy=:AAAA:"),
        ] {
            map.append(
                HeaderName::from_static(name),
                HeaderValue::from_str(value).unwrap(),
            );
        }

        let covered = get_dict_header(&map, COMMIT_MAC_HEADER).unwrap();
        assert_eq!(covered, hdrs.covered_header_value);
        let sig_in = get_dict_header(&map, "signature-input").unwrap();
        let sig = get_dict_header(&map, "signature").unwrap();
        verify_commit_mac(&commit, &covered, &sig_in, &sig, &key_share, &sender_secret).unwrap();

        assert!(matches!(
            get_dict_header(&map, RECORD_MAC_HEADER),
            Err(SpaceError::InvalidMac(_))
        ));
    }
}
