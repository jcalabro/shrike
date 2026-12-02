//! Typed space-management helpers (`SpaceManager`) for creating, updating,
//! deleting, and migrating spaces and managing memberships.

use std::collections::HashMap;
use std::sync::Arc;

use crate::api::com::atproto::{
    ManagedspacePolicy, MemberspaceDefsMember, MemberspaceListMembersOutput,
    MemberspaceListMembersParams, MemberspacePolicy, MemberspacePutMembersInput,
    MemberspaceRemoveMembersInput, SpaceCreateSpaceInput, SpaceCreateSpaceInputPolicyUnion,
    SpaceCreateSpaceOutput, SpaceDeleteSpaceInput, SpaceExportSpaceMetaParams, SpaceGetSpaceOutput,
    SpaceGetSpaceParams, SpaceListSpacesOutput, SpaceListSpacesParams, SpaceRemoveWriterInput,
    SpaceUpdateSpaceInput, SpaceUpdateSpaceInputPolicyUnion, memberspace_list_members,
    memberspace_put_members, memberspace_remove_members, space_create_space, space_delete_space,
    space_export_space_meta, space_get_space, space_import_repo, space_import_space_meta,
    space_list_spaces, space_remove_writer, space_update_space,
};
use crate::crypto::{P256SigningKey, SigningKey};
use crate::space::SpaceError;
use crate::syntax::{Did, Nsid, RecordKey, SpaceRef};
use crate::xrpc::Client as XrpcClient;

/// High-level manager for space lifecycle, policy, membership, and migration
/// procedures against the authority's PDS.
pub struct SpaceManager {
    client: Arc<XrpcClient>,
}

impl SpaceManager {
    pub fn new(client: Arc<XrpcClient>) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &Arc<XrpcClient> {
        &self.client
    }

    /// Create a personal space (`com.atproto.personalspace.policy`).
    pub async fn create_personal_space(
        &self,
        space_type: Nsid,
        skey: Option<RecordKey>,
    ) -> Result<SpaceCreateSpaceOutput, SpaceError> {
        let input = SpaceCreateSpaceInput {
            policy: SpaceCreateSpaceInputPolicyUnion::PersonalspacePolicy(Box::default()),
            skey,
            space_type,
            extra: HashMap::new(),
        };
        Ok(space_create_space(&self.client, &input).await?)
    }

    /// Create a member space (`com.atproto.memberspace.policy`).
    pub async fn create_member_space(
        &self,
        space_type: Nsid,
        skey: Option<RecordKey>,
        policy: MemberspacePolicy,
    ) -> Result<SpaceCreateSpaceOutput, SpaceError> {
        let input = SpaceCreateSpaceInput {
            policy: SpaceCreateSpaceInputPolicyUnion::MemberspacePolicy(Box::new(policy)),
            skey,
            space_type,
            extra: HashMap::new(),
        };
        Ok(space_create_space(&self.client, &input).await?)
    }

    /// Create a managed space (`com.atproto.managedspace.policy`).
    pub async fn create_managed_space(
        &self,
        space_type: Nsid,
        skey: Option<RecordKey>,
        policy: ManagedspacePolicy,
    ) -> Result<SpaceCreateSpaceOutput, SpaceError> {
        let input = SpaceCreateSpaceInput {
            policy: SpaceCreateSpaceInputPolicyUnion::ManagedspacePolicy(Box::new(policy)),
            skey,
            space_type,
            extra: HashMap::new(),
        };
        Ok(space_create_space(&self.client, &input).await?)
    }

    /// Fetch space metadata (`com.atproto.space.getSpace`).
    pub async fn get_space(&self, space: &SpaceRef) -> Result<SpaceGetSpaceOutput, SpaceError> {
        Ok(space_get_space(
            &self.client,
            &SpaceGetSpaceParams {
                space: space.as_str().to_owned(),
            },
        )
        .await?)
    }

    /// Update a space's policy (`com.atproto.space.updateSpace`).
    pub async fn update_space(
        &self,
        space: &SpaceRef,
        policy: SpaceUpdateSpaceInputPolicyUnion,
    ) -> Result<(), SpaceError> {
        let input = SpaceUpdateSpaceInput {
            policy,
            space: space.clone(),
            extra: HashMap::new(),
        };
        Ok(space_update_space(&self.client, &input).await?)
    }

    /// Delete a space (`com.atproto.space.deleteSpace`).
    pub async fn delete_space(&self, space: &SpaceRef) -> Result<(), SpaceError> {
        let input = SpaceDeleteSpaceInput {
            space: space.clone(),
            extra: HashMap::new(),
        };
        Ok(space_delete_space(&self.client, &input).await?)
    }

    /// List spaces hosted by the authority (`com.atproto.space.listSpaces`).
    pub async fn list_spaces(
        &self,
        space_did: Option<&Did>,
        space_type: Option<&Nsid>,
        limit: Option<i64>,
        cursor: Option<&str>,
    ) -> Result<SpaceListSpacesOutput, SpaceError> {
        Ok(space_list_spaces(
            &self.client,
            &SpaceListSpacesParams {
                cursor: cursor.map(str::to_owned),
                limit,
                space_did: space_did.map(|d| d.as_str().to_owned()),
                space_type: space_type.map(|t| t.as_str().to_owned()),
            },
        )
        .await?)
    }

    /// Add or update members of a member space (`com.atproto.memberspace.putMembers`).
    pub async fn put_members(
        &self,
        space: &SpaceRef,
        members: Vec<MemberspaceDefsMember>,
    ) -> Result<(), SpaceError> {
        let input = MemberspacePutMembersInput {
            members,
            space: space.clone(),
            extra: HashMap::new(),
        };
        Ok(memberspace_put_members(&self.client, &input).await?)
    }

    /// Remove members from a member space (`com.atproto.memberspace.removeMembers`).
    pub async fn remove_members(&self, space: &SpaceRef, dids: Vec<Did>) -> Result<(), SpaceError> {
        let input = MemberspaceRemoveMembersInput {
            dids,
            space: space.clone(),
            extra: HashMap::new(),
        };
        Ok(memberspace_remove_members(&self.client, &input).await?)
    }

    /// List members of a member space (`com.atproto.memberspace.listMembers`).
    pub async fn list_members(
        &self,
        space: &SpaceRef,
        limit: Option<i64>,
        cursor: Option<&str>,
    ) -> Result<MemberspaceListMembersOutput, SpaceError> {
        Ok(memberspace_list_members(
            &self.client,
            &MemberspaceListMembersParams {
                cursor: cursor.map(str::to_owned),
                limit,
                space: space.as_str().to_owned(),
            },
        )
        .await?)
    }

    /// Remove a writer from a space (`com.atproto.space.removeWriter`).
    pub async fn remove_writer(&self, space: &SpaceRef, repo: &Did) -> Result<(), SpaceError> {
        let input = SpaceRemoveWriterInput {
            repo: repo.clone(),
            space: space.clone(),
            extra: HashMap::new(),
        };
        Ok(space_remove_writer(&self.client, &input).await?)
    }

    /// Export space metadata as a STAR archive (`com.atproto.space.exportSpaceMeta`).
    pub async fn export_space_meta(&self, space: &SpaceRef) -> Result<Vec<u8>, SpaceError> {
        Ok(space_export_space_meta(
            &self.client,
            &SpaceExportSpaceMetaParams {
                space: space.as_str().to_owned(),
            },
        )
        .await?)
    }

    /// Import space metadata from a STAR archive (`com.atproto.space.importSpaceMeta`).
    pub async fn import_space_meta(&self, star_bytes: Vec<u8>) -> Result<(), SpaceError> {
        Ok(space_import_space_meta(&self.client, star_bytes, "application/octet-stream").await?)
    }

    /// Import a space repo from a STAR archive (`com.atproto.space.importRepo`).
    pub async fn import_repo(&self, star_bytes: Vec<u8>) -> Result<(), SpaceError> {
        Ok(space_import_repo(&self.client, star_bytes, "application/octet-stream").await?)
    }

    /// Generate a fresh P-256 KEM keypair and its `did:key` encoding for
    /// registration under `#atproto_kem` in a DID document.
    pub fn reserve_kem_key() -> (P256SigningKey, String) {
        let sk = P256SigningKey::generate();
        let did_key = sk.public_key().did_key();
        (sk, did_key)
    }
}
