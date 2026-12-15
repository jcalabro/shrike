//! ATProto Spaces (Proposal 0016 — Permissioned Data).
//!
//! Provides:
//! - [`lthash::LtHash`]: homomorphic set-hash digest over BLAKE3 XOF (`2048` bytes)
//! - [`kem`]: RFC 9180 §6.2 Base Mode Export-Only HPKE `DHKEM(P-256, HKDF-SHA256)` + HMAC-SHA256
//! - [`credential`]: Space Delegation, Space Credential, and Client Attestation JWTs
//! - [`sf`]: RFC 9651 Structured Field Values parser & canonical serializer
//! - [`httpsig`]: RFC 9421 Proof-of-Possession signatures for Space Credentials
//! - [`mac`]: Deniable RFC 9421 / RFC 9651 Commit and Record MACs
//! - [`archive`]: `atproto-space-repo` and `atproto-space-meta` STAR profiles
//! - [`didrkey`]: `did:web` port escaping for ATProto record keys

pub mod archive;
pub mod client;
pub mod credential;
pub mod didrkey;
pub mod error;
pub mod httpsig;
pub mod kem;
pub mod lthash;
pub mod mac;
pub mod manager;
pub mod reader;
#[cfg(feature = "xrpc-server")]
pub mod server;
pub mod sf;
pub mod sync;

pub use crate::outbound::AddressPolicy;
pub use archive::{
    PolicyStateEntry, RepoStarArchive, RepoStarRecord, SPACE_META_STAR_TYPE, SPACE_REPO_STAR_TYPE,
    SPACE_STAR_OPTIONS, SpaceMetaArchive, SpaceMetaWriter, parse_record_path, read_repo_star,
    read_space_meta_star, verify_repo_star_with, write_repo_star, write_space_meta_star,
};
pub use client::SpaceClient;
pub use credential::{
    CLIENT_ATTESTATION_MAX_AGE_SEC, CLIENT_ATTESTATION_TYP, CLOCK_SKEW_SEC, ClientJwksResolver,
    DELEGATION_MAX_AGE_SEC, DELEGATION_TOKEN_TYP, MemoryReplayStore, ReplayStore,
    SPACE_CREDENTIAL_DEFAULT_TTL_SEC, SPACE_CREDENTIAL_MAX_AGE_SEC, SPACE_CREDENTIAL_TYP,
    VerifiedClientAttestation, VerifiedDelegation, VerifiedSpaceCredential,
    create_client_attestation, create_delegation_token, create_space_credential, space_host_aud,
    verify_client_attestation, verify_delegation_token, verify_space_credential,
};
pub use didrkey::{did_to_record_key, record_key_to_did};
pub use error::SpaceError;
pub use httpsig::{
    CREDENTIAL_AUTH_SCHEME, CREDENTIAL_SIG_ALG, CREDENTIAL_SIG_LABEL, CREDENTIAL_SIG_TAG,
    CredentialSigHeaders, sign_credential_request, verify_credential_request,
};
pub use kem::{ct_eq, decapsulate_mac_key, encapsulate_mac_key, hmac_sha256};
pub use lthash::{LTHASH_STATE_SIZE, LtHash};
pub use mac::{
    COMMIT_MAC_HEADER, COMMIT_MAC_PROFILE, COMMIT_VERSION, MacProfile, MacRequest,
    MacResponseHeaders, RECORD_MAC_HEADER, RECORD_MAC_PROFILE, SpaceCommit, format_mac_request,
    parse_mac_request, sign_commit_mac, sign_record_mac, verify_and_parse_commit_mac,
    verify_commit_mac, verify_record_mac, verify_record_mac_and_value,
};
pub use manager::SpaceManager;
pub use reader::{
    CachedCredential, ClientAttestationSource, DelegationSource, NotifyRegistration, SpaceReader,
    SpaceReaderBuilder, StaticClientAttestation, VerifiedRepoOpsPage, VerifiedRepoSnapshot,
    VerifiedSpaceRecord,
};
#[cfg(feature = "xrpc-server")]
pub use server::{
    MacResponseSigner, NotifyHub, RevocationSet, SpaceCredentialAuth, SpaceCredentials,
    verify_managed_space_caller,
};
pub use sync::{SyncEvent, SyncOutcome, SyncState};
