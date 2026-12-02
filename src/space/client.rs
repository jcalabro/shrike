//! High-level user-facing client (`SpaceClient`) that routes own-repo reads
//! and writes directly to the user's PDS and remote member reads through
//! [`SpaceReader`].

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;

use crate::api::com::atproto::{
    SpaceApplyWritesInput, SpaceApplyWritesInputWritesUnion, SpaceApplyWritesOutput,
    SpaceClearRecordsInput, SpaceClearRecordsOutput, SpaceCreateRecordInput,
    SpaceCreateRecordOutput, SpaceDeleteRecordInput, SpaceDeleteRecordOutput,
    SpaceGetDelegationTokenOutput, SpaceGetDelegationTokenParams, SpaceGetLatestCommitOutput,
    SpaceGetLatestCommitParams, SpaceGetRecordOutput, SpaceGetRecordParams, SpaceListRecordsOutput,
    SpaceListRecordsParams, SpacePutRecordInput, SpacePutRecordOutput, space_apply_writes,
    space_clear_records, space_create_record, space_delete_record, space_get_delegation_token,
    space_get_latest_commit, space_get_record, space_list_records, space_put_record,
};
use crate::cbor::json::{Integers, json_to_drisl};
use crate::cbor::{Cid, Codec};
use crate::identity::IdentityResolver;
use crate::oauth::AuthenticatedClient;
use crate::space::SpaceError;
use crate::space::mac::SpaceCommit;
use crate::space::reader::{
    DelegationSource, SpaceReader, VerifiedRepoSnapshot, VerifiedSpaceRecord, convert_api_commit,
};
use crate::space::sync::{SyncOutcome, SyncState};
use crate::syntax::{Did, Nsid, RecordKey, SpaceRef};
use crate::xrpc::Client as XrpcClient;

/// [`DelegationSource`] backed by an authenticated [`crate::xrpc::Client`]
/// pointing at the user's own PDS.
#[cfg_attr(
    all(target_family = "wasm", target_os = "unknown"),
    async_trait(?Send)
)]
#[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
impl DelegationSource for XrpcClient {
    async fn get_delegation_token(
        &self,
        space: &SpaceRef,
        _aud: &str,
    ) -> Result<String, SpaceError> {
        let out = space_get_delegation_token(
            self,
            &SpaceGetDelegationTokenParams {
                space: space.as_str().to_owned(),
            },
        )
        .await?;
        Ok(out.token)
    }
}

/// [`DelegationSource`] backed by an OAuth DPoP [`AuthenticatedClient`]
/// pointing at the user's own PDS.
#[cfg_attr(
    all(target_family = "wasm", target_os = "unknown"),
    async_trait(?Send)
)]
#[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
impl DelegationSource for AuthenticatedClient {
    async fn get_delegation_token(
        &self,
        space: &SpaceRef,
        _aud: &str,
    ) -> Result<String, SpaceError> {
        let out: SpaceGetDelegationTokenOutput = self
            .query(
                "com.atproto.space.getDelegationToken",
                &SpaceGetDelegationTokenParams {
                    space: space.as_str().to_owned(),
                },
            )
            .await
            .map_err(|e| SpaceError::InvalidToken(format!("getDelegationToken failed: {e}")))?;
        Ok(out.token)
    }
}

/// High-level client for reading and writing ATProto Space data on behalf of
/// an authenticated user (`did`).
///
/// - Operations targeting the user's own repository (`repo == self.did`) go
///   directly to the user's PDS with zero delegation/credential overhead.
/// - Read operations targeting any other member's repository (`repo != self.did`)
///   route transparently through [`SpaceReader`] with full Space Credential PoP
///   and HPKE MAC verification.
pub struct SpaceClient<R: IdentityResolver> {
    did: Did,
    own_pds: Arc<XrpcClient>,
    reader: Arc<SpaceReader<R>>,
}

impl<R: IdentityResolver> SpaceClient<R> {
    pub fn new(did: Did, own_pds: Arc<XrpcClient>, reader: Arc<SpaceReader<R>>) -> Self {
        Self {
            did,
            own_pds,
            reader,
        }
    }

    pub fn did(&self) -> &Did {
        &self.did
    }

    pub fn own_pds(&self) -> &Arc<XrpcClient> {
        &self.own_pds
    }

    pub fn reader(&self) -> &Arc<SpaceReader<R>> {
        &self.reader
    }

    /// Create a record in the user's own space repository.
    pub async fn create_record(
        &self,
        space: &SpaceRef,
        collection: &Nsid,
        rkey: Option<RecordKey>,
        record: serde_json::Value,
        validate: Option<bool>,
    ) -> Result<SpaceCreateRecordOutput, SpaceError> {
        let input = SpaceCreateRecordInput {
            collection: collection.clone(),
            record,
            repo: self.did.clone(),
            rkey,
            space: space.clone(),
            validate,
            extra: HashMap::new(),
        };
        Ok(space_create_record(&self.own_pds, &input).await?)
    }

    /// Put (create or update) a record in the user's own space repository.
    pub async fn put_record(
        &self,
        space: &SpaceRef,
        collection: &Nsid,
        rkey: &RecordKey,
        record: serde_json::Value,
        validate: Option<bool>,
    ) -> Result<SpacePutRecordOutput, SpaceError> {
        let input = SpacePutRecordInput {
            collection: collection.clone(),
            record,
            repo: self.did.clone(),
            rkey: rkey.clone(),
            space: space.clone(),
            validate,
            extra: HashMap::new(),
        };
        Ok(space_put_record(&self.own_pds, &input).await?)
    }

    /// Delete a record in the user's own space repository.
    pub async fn delete_record(
        &self,
        space: &SpaceRef,
        collection: &Nsid,
        rkey: &RecordKey,
    ) -> Result<SpaceDeleteRecordOutput, SpaceError> {
        let input = SpaceDeleteRecordInput {
            collection: collection.clone(),
            repo: self.did.clone(),
            rkey: rkey.clone(),
            space: space.clone(),
            extra: HashMap::new(),
        };
        Ok(space_delete_record(&self.own_pds, &input).await?)
    }

    /// Apply a batch of writes atomically in the user's own space repository.
    pub async fn apply_writes(
        &self,
        space: &SpaceRef,
        writes: Vec<SpaceApplyWritesInputWritesUnion>,
        validate: Option<bool>,
    ) -> Result<SpaceApplyWritesOutput, SpaceError> {
        let input = SpaceApplyWritesInput {
            repo: self.did.clone(),
            space: space.clone(),
            validate,
            writes,
            extra: HashMap::new(),
        };
        Ok(space_apply_writes(&self.own_pds, &input).await?)
    }

    /// Clear records in the user's own space repository.
    pub async fn clear_records(
        &self,
        space: &SpaceRef,
    ) -> Result<SpaceClearRecordsOutput, SpaceError> {
        let input = SpaceClearRecordsInput {
            repo: self.did.clone(),
            space: space.clone(),
            extra: HashMap::new(),
        };
        Ok(space_clear_records(&self.own_pds, &input).await?)
    }

    /// Read a record: routes directly to own PDS if `repo == self.did`, else
    /// through [`SpaceReader::get_record`] with Record MAC + CID verification.
    pub async fn get_record(
        &self,
        space: &SpaceRef,
        repo: &Did,
        collection: &Nsid,
        rkey: &RecordKey,
    ) -> Result<VerifiedSpaceRecord, SpaceError> {
        if repo == &self.did {
            let out: SpaceGetRecordOutput = space_get_record(
                &self.own_pds,
                &SpaceGetRecordParams {
                    collection: collection.as_str().to_owned(),
                    repo: repo.as_str().to_owned(),
                    rkey: rkey.as_str().to_owned(),
                    space: space.as_str().to_owned(),
                },
            )
            .await?;
            let cid: Cid = out.cid.parse().map_err(|e| {
                SpaceError::ContentIntegrity(format!("invalid own record CID: {e}"))
            })?;
            let drisl = json_to_drisl(&out.value, Integers::Safe)?;
            if Cid::compute(Codec::Drisl, &drisl) != cid {
                return Err(SpaceError::ContentIntegrity(
                    "own PDS record value does not match CID".into(),
                ));
            }
            return Ok(VerifiedSpaceRecord {
                uri: out.uri,
                cid,
                value: out.value,
                drisl,
            });
        }
        self.reader.get_record(space, repo, collection, rkey).await
    }

    /// List records: direct to own PDS if `repo == self.did`, else via [`SpaceReader`].
    pub async fn list_records(
        &self,
        space: &SpaceRef,
        repo: &Did,
        collection: Option<&Nsid>,
        limit: Option<i64>,
        cursor: Option<&str>,
        exclude_values: Option<bool>,
    ) -> Result<SpaceListRecordsOutput, SpaceError> {
        if repo == &self.did {
            return Ok(space_list_records(
                &self.own_pds,
                &SpaceListRecordsParams {
                    collection: collection.map(|c| c.as_str().to_owned()),
                    cursor: cursor.map(str::to_owned),
                    exclude_values,
                    limit,
                    repo: repo.as_str().to_owned(),
                    space: space.as_str().to_owned(),
                },
            )
            .await?);
        }
        self.reader
            .list_records(space, repo, collection, limit, cursor, exclude_values)
            .await
    }

    /// Get latest commit: direct to own PDS if `repo == self.did`, else verified via [`SpaceReader`].
    pub async fn get_latest_commit(
        &self,
        space: &SpaceRef,
        repo: &Did,
    ) -> Result<SpaceCommit, SpaceError> {
        if repo == &self.did {
            let out: SpaceGetLatestCommitOutput = space_get_latest_commit(
                &self.own_pds,
                &SpaceGetLatestCommitParams {
                    repo: repo.as_str().to_owned(),
                    space: space.as_str().to_owned(),
                },
            )
            .await?;
            return convert_api_commit(&out.commit);
        }
        self.reader.get_latest_commit(space, repo).await
    }

    /// Download and verify a full repo snapshot via [`SpaceReader::get_repo`].
    pub async fn get_repo(
        &self,
        space: &SpaceRef,
        repo: &Did,
    ) -> Result<VerifiedRepoSnapshot, SpaceError> {
        self.reader.get_repo(space, repo).await
    }

    /// Incrementally sync a member repository via [`SpaceReader::sync_repo`].
    pub async fn sync_repo(
        &self,
        space: &SpaceRef,
        repo: &Did,
        state: &mut SyncState,
    ) -> Result<SyncOutcome, SpaceError> {
        self.reader.sync_repo(space, repo, state).await
    }
}
