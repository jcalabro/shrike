//! ATProto Space JWTs:
//! - Delegation Token (`atproto-space-delegation+jwt`)
//! - Space Credential (`atproto-space-credential+jwt`)
//! - Client Attestation (`atproto-client-attestation+jwt`)
//!
//! All three enforce strict low-S ECDSA (`VerifyingKey::verify`), curve-bound
//! `ES256`/`ES256K`, string-or-omitted `aud` (strictly omitted on Space
//! Credential), 5-second clock skew, bounded TTLs, single-use `jti` replay
//! protection, and single-retry key-rotation resolution.

use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::crypto::{P256VerifyingKey, Signature, SigningKey, VerifyingKey, parse_p256_did_key};
use crate::identity::IdentityResolver;
use crate::space::SpaceError;
use crate::syntax::{Did, SpaceRef};

pub const DELEGATION_TOKEN_TYP: &str = "atproto-space-delegation+jwt";
pub const SPACE_CREDENTIAL_TYP: &str = "atproto-space-credential+jwt";
pub const CLIENT_ATTESTATION_TYP: &str = "atproto-client-attestation+jwt";

pub const CLOCK_SKEW_SEC: i64 = 5;
pub const DELEGATION_MAX_AGE_SEC: i64 = 60;
pub const CLIENT_ATTESTATION_MAX_AGE_SEC: i64 = 60;
pub const SPACE_CREDENTIAL_DEFAULT_TTL_SEC: i64 = 600;
pub const SPACE_CREDENTIAL_MAX_AGE_SEC: i64 = 3600;

/// Format the Space Host service audience (`"{space_did}#atproto_pds"`).
pub fn space_host_aud(space_did: &Did) -> String {
    format!("{space_did}#atproto_pds")
}

/// Fail-closed replay store for single-use JWT `jti` values.
pub trait ReplayStore: Send + Sync {
    /// Record `(scope, jti)` as used until `expires_at_sec` (Unix seconds).
    /// Returns `Ok(true)` if newly recorded, `Ok(false)` if already seen (replay).
    fn check_and_record(
        &self,
        scope: &str,
        jti: &str,
        expires_at_sec: i64,
    ) -> Result<bool, SpaceError>;
}

/// Bounded in-memory [`ReplayStore`] with TTL cleanup and max-entry eviction.
pub struct MemoryReplayStore {
    max_entries: usize,
    entries: Mutex<HashMap<(String, String), i64>>,
}

impl MemoryReplayStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for MemoryReplayStore {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl ReplayStore for MemoryReplayStore {
    fn check_and_record(
        &self,
        scope: &str,
        jti: &str,
        expires_at_sec: i64,
    ) -> Result<bool, SpaceError> {
        let now = now_sec();
        let mut map = self
            .entries
            .lock()
            .map_err(|_| SpaceError::InvalidToken("replay store lock poisoned".into()))?;
        let key = (scope.to_owned(), jti.to_owned());
        if let Some(&exp) = map.get(&key)
            && exp > now
        {
            return Ok(false);
        }
        if map.len() >= self.max_entries {
            map.retain(|_, exp| *exp > now);
            if map.len() >= self.max_entries {
                // Fail-closed: never evict live entries when saturated.
                return Ok(false);
            }
        }
        map.insert(key, expires_at_sec);
        Ok(true)
    }
}

/// Resolver for OAuth confidential client JWKS (used by [`verify_client_attestation`]).
#[cfg_attr(
    all(target_family = "wasm", target_os = "unknown"),
    async_trait(?Send)
)]
#[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
pub trait ClientJwksResolver: Send + Sync {
    async fn resolve_key(
        &self,
        client_id: &str,
        kid: Option<&str>,
        force_refresh: bool,
    ) -> Result<Box<dyn VerifyingKey>, SpaceError>;
}

/// Verified Delegation Token claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDelegation {
    pub iss: Did,
    pub sub: SpaceRef,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

/// Verified Space Credential claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSpaceCredential {
    pub iss: Did,
    pub sub: SpaceRef,
    pub credential_key: P256VerifyingKey,
    pub credential_key_did_key: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

/// Verified Client Attestation claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClientAttestation {
    pub client_id: String,
    pub aud: String,
    pub kid: Option<String>,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CnfClaim {
    kid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct JwtPayload {
    iss: String,
    sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    aud: Option<serde_json::Value>,
    iat: i64,
    exp: i64,
    jti: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cnf: Option<CnfClaim>,
}

/// Create a signed `atproto-space-delegation+jwt`.
pub fn create_delegation_token(
    iss: &Did,
    sub: &SpaceRef,
    aud: &str,
    signing_key: &dyn SigningKey,
    ttl_sec: Option<i64>,
) -> Result<String, SpaceError> {
    let ttl = ttl_sec.unwrap_or(DELEGATION_MAX_AGE_SEC);
    if ttl <= 0 || ttl > DELEGATION_MAX_AGE_SEC {
        return Err(SpaceError::InvalidToken(format!(
            "invalid delegation token TTL: {ttl}s"
        )));
    }
    let iat = now_sec();
    let header = JwtHeader {
        alg: signing_key.public_key().jwt_alg().to_owned(),
        typ: DELEGATION_TOKEN_TYP.to_owned(),
        kid: Some("#atproto".to_owned()),
    };
    let payload = JwtPayload {
        iss: iss.as_str().to_owned(),
        sub: sub.as_str().to_owned(),
        aud: Some(serde_json::Value::String(aud.to_owned())),
        iat,
        exp: iat + ttl,
        jti: random_jti(),
        cnf: None,
    };
    sign_jwt(&header, &payload, signing_key)
}

/// Create a signed `atproto-space-credential+jwt` (omits `aud`, binds `cnf.kid`).
pub fn create_space_credential(
    iss: &Did,
    sub: &SpaceRef,
    credential_key: &P256VerifyingKey,
    signing_key: &dyn SigningKey,
    ttl_sec: Option<i64>,
) -> Result<String, SpaceError> {
    if iss.as_str() != sub.space_did() {
        return Err(SpaceError::InvalidToken(
            "space credential iss must equal sub.space_did()".into(),
        ));
    }
    let ttl = ttl_sec.unwrap_or(SPACE_CREDENTIAL_DEFAULT_TTL_SEC);
    if ttl <= 0 || ttl > SPACE_CREDENTIAL_MAX_AGE_SEC {
        return Err(SpaceError::InvalidToken(format!(
            "invalid space credential TTL: {ttl}s"
        )));
    }
    let iat = now_sec();
    let header = JwtHeader {
        alg: signing_key.public_key().jwt_alg().to_owned(),
        typ: SPACE_CREDENTIAL_TYP.to_owned(),
        kid: Some("#atproto".to_owned()),
    };
    let payload = JwtPayload {
        iss: iss.as_str().to_owned(),
        sub: sub.as_str().to_owned(),
        aud: None,
        iat,
        exp: iat + ttl,
        jti: random_jti(),
        cnf: Some(CnfClaim {
            kid: credential_key.did_key(),
        }),
    };
    sign_jwt(&header, &payload, signing_key)
}

/// Create a signed `atproto-client-attestation+jwt`.
pub fn create_client_attestation(
    client_id: &str,
    aud: &str,
    kid: Option<&str>,
    signing_key: &dyn SigningKey,
    ttl_sec: Option<i64>,
) -> Result<String, SpaceError> {
    validate_client_id_url(client_id)?;
    let ttl = ttl_sec.unwrap_or(CLIENT_ATTESTATION_MAX_AGE_SEC);
    if ttl <= 0 || ttl > CLIENT_ATTESTATION_MAX_AGE_SEC {
        return Err(SpaceError::InvalidToken(format!(
            "invalid client attestation TTL: {ttl}s"
        )));
    }
    let iat = now_sec();
    let header = JwtHeader {
        alg: signing_key.public_key().jwt_alg().to_owned(),
        typ: CLIENT_ATTESTATION_TYP.to_owned(),
        kid: kid.map(str::to_owned),
    };
    let payload = JwtPayload {
        iss: client_id.to_owned(),
        sub: client_id.to_owned(),
        aud: Some(serde_json::Value::String(aud.to_owned())),
        iat,
        exp: iat + ttl,
        jti: random_jti(),
        cnf: None,
    };
    sign_jwt(&header, &payload, signing_key)
}

/// Verify an `atproto-space-delegation+jwt`.
pub async fn verify_delegation_token<R: IdentityResolver + ?Sized>(
    jwt: &str,
    expected_aud: &str,
    expected_sub: Option<&SpaceRef>,
    resolver: &R,
    replay_store: Option<&dyn ReplayStore>,
) -> Result<VerifiedDelegation, SpaceError> {
    let parsed = parse_jwt(jwt)?;
    if parsed.header.typ != DELEGATION_TOKEN_TYP {
        return Err(SpaceError::InvalidToken(format!(
            "wrong typ: expected {DELEGATION_TOKEN_TYP:?}, got {:?}",
            parsed.header.typ
        )));
    }
    if parsed.header.kid.as_deref() != Some("#atproto") {
        return Err(SpaceError::InvalidToken(
            "delegation token kid must be \"#atproto\"".into(),
        ));
    }
    check_alg_supported(&parsed.header.alg)?;
    check_timing(
        parsed.payload.iat,
        parsed.payload.exp,
        DELEGATION_MAX_AGE_SEC,
    )?;

    let iss = Did::try_from(parsed.payload.iss.as_str())
        .map_err(|e| SpaceError::InvalidToken(format!("invalid iss DID: {e}")))?;
    let sub = SpaceRef::parse(&parsed.payload.sub)
        .map_err(|e| SpaceError::InvalidToken(format!("invalid sub SpaceRef: {e}")))?;
    if let Some(exp_sub) = expected_sub
        && &sub != exp_sub
    {
        return Err(SpaceError::InvalidToken(
            "delegation token sub does not match requested space".into(),
        ));
    }
    let aud = require_string_aud(parsed.payload.aud.as_ref())?;
    if aud != expected_aud {
        return Err(SpaceError::InvalidToken(
            "delegation token aud mismatch".into(),
        ));
    }
    if parsed.payload.jti.is_empty() {
        return Err(SpaceError::InvalidToken("missing jti".into()));
    }

    verify_did_jwt_signature(
        &iss,
        &parsed.header.alg,
        &parsed.signing_input,
        &parsed.sig,
        resolver,
    )
    .await?;

    if let Some(store) = replay_store {
        let scope = format!("{DELEGATION_TOKEN_TYP}:{iss}");
        let fresh = store.check_and_record(
            &scope,
            &parsed.payload.jti,
            parsed.payload.exp.saturating_add(CLOCK_SKEW_SEC),
        )?;
        if !fresh {
            return Err(SpaceError::TokenReplayed);
        }
    }

    Ok(VerifiedDelegation {
        iss,
        sub,
        aud,
        iat: parsed.payload.iat,
        exp: parsed.payload.exp,
        jti: parsed.payload.jti,
    })
}

/// Verify an `atproto-space-credential+jwt`.
///
/// Strictly rejects any present `aud` claim, enforces `iss == sub.space_did()`,
/// enforces P-256 `cnf.kid`, strict low-S signature, and single-retry key rotation.
pub async fn verify_space_credential<R: IdentityResolver + ?Sized>(
    jwt: &str,
    expected_sub: Option<&SpaceRef>,
    resolver: &R,
) -> Result<VerifiedSpaceCredential, SpaceError> {
    let parsed = parse_jwt(jwt)?;
    if parsed.header.typ != SPACE_CREDENTIAL_TYP {
        return Err(SpaceError::InvalidToken(format!(
            "wrong typ: expected {SPACE_CREDENTIAL_TYP:?}, got {:?}",
            parsed.header.typ
        )));
    }
    if parsed.header.kid.as_deref() != Some("#atproto") {
        return Err(SpaceError::InvalidToken(
            "space credential kid must be \"#atproto\"".into(),
        ));
    }
    check_alg_supported(&parsed.header.alg)?;
    check_timing(
        parsed.payload.iat,
        parsed.payload.exp,
        SPACE_CREDENTIAL_MAX_AGE_SEC,
    )?;

    if parsed.payload.aud.is_some() {
        return Err(SpaceError::InvalidToken(
            "space credential must not contain an aud claim".into(),
        ));
    }

    let iss = Did::try_from(parsed.payload.iss.as_str())
        .map_err(|e| SpaceError::InvalidToken(format!("invalid iss DID: {e}")))?;
    let sub = SpaceRef::parse(&parsed.payload.sub)
        .map_err(|e| SpaceError::InvalidToken(format!("invalid sub SpaceRef: {e}")))?;
    if iss.as_str() != sub.space_did() {
        return Err(SpaceError::InvalidToken(
            "space credential iss must equal sub.space_did()".into(),
        ));
    }
    if let Some(exp_sub) = expected_sub
        && &sub != exp_sub
    {
        return Err(SpaceError::InvalidToken(
            "space credential sub does not match requested space".into(),
        ));
    }
    if parsed.payload.jti.is_empty() {
        return Err(SpaceError::InvalidToken("missing jti".into()));
    }

    let cnf_kid = parsed
        .payload
        .cnf
        .as_ref()
        .map(|c| c.kid.as_str())
        .ok_or_else(|| SpaceError::InvalidToken("missing cnf.kid".into()))?;
    let credential_key = parse_p256_did_key(cnf_kid)
        .map_err(|e| SpaceError::InvalidToken(format!("cnf.kid must be a P-256 did:key: {e}")))?;

    verify_did_jwt_signature(
        &iss,
        &parsed.header.alg,
        &parsed.signing_input,
        &parsed.sig,
        resolver,
    )
    .await?;

    Ok(VerifiedSpaceCredential {
        iss,
        sub,
        credential_key,
        credential_key_did_key: cnf_kid.to_owned(),
        iat: parsed.payload.iat,
        exp: parsed.payload.exp,
        jti: parsed.payload.jti,
    })
}

/// Verify an `atproto-client-attestation+jwt` against the OAuth client's JWKS.
pub async fn verify_client_attestation<J: ClientJwksResolver + ?Sized>(
    jwt: &str,
    expected_aud: &str,
    jwks_resolver: &J,
    replay_store: Option<&dyn ReplayStore>,
) -> Result<VerifiedClientAttestation, SpaceError> {
    let parsed = parse_jwt(jwt)?;
    if parsed.header.typ != CLIENT_ATTESTATION_TYP {
        return Err(SpaceError::InvalidToken(format!(
            "wrong typ: expected {CLIENT_ATTESTATION_TYP:?}, got {:?}",
            parsed.header.typ
        )));
    }
    check_alg_supported(&parsed.header.alg)?;
    check_timing(
        parsed.payload.iat,
        parsed.payload.exp,
        CLIENT_ATTESTATION_MAX_AGE_SEC,
    )?;

    if parsed.payload.iss != parsed.payload.sub {
        return Err(SpaceError::InvalidToken(
            "client attestation iss and sub must both be client_id".into(),
        ));
    }
    validate_client_id_url(&parsed.payload.iss)?;
    let aud = require_string_aud(parsed.payload.aud.as_ref())?;
    if aud != expected_aud {
        return Err(SpaceError::InvalidToken(
            "client attestation aud mismatch".into(),
        ));
    }
    if parsed.payload.jti.is_empty() {
        return Err(SpaceError::InvalidToken("missing jti".into()));
    }

    let key = jwks_resolver
        .resolve_key(&parsed.payload.iss, parsed.header.kid.as_deref(), false)
        .await?;
    let verified = verify_key_bound_low_s(
        key.as_ref(),
        &parsed.header.alg,
        &parsed.signing_input,
        &parsed.sig,
    );
    if verified.is_err() {
        let fresh = jwks_resolver
            .resolve_key(&parsed.payload.iss, parsed.header.kid.as_deref(), true)
            .await?;
        verify_key_bound_low_s(
            fresh.as_ref(),
            &parsed.header.alg,
            &parsed.signing_input,
            &parsed.sig,
        )?;
    }

    if let Some(store) = replay_store {
        let scope = format!("{CLIENT_ATTESTATION_TYP}:{}", parsed.payload.iss);
        let fresh = store.check_and_record(
            &scope,
            &parsed.payload.jti,
            parsed.payload.exp.saturating_add(CLOCK_SKEW_SEC),
        )?;
        if !fresh {
            return Err(SpaceError::TokenReplayed);
        }
    }

    Ok(VerifiedClientAttestation {
        client_id: parsed.payload.iss,
        aud,
        kid: parsed.header.kid,
        iat: parsed.payload.iat,
        exp: parsed.payload.exp,
        jti: parsed.payload.jti,
    })
}

struct ParsedJwt {
    header: JwtHeader,
    payload: JwtPayload,
    signing_input: Vec<u8>,
    sig: Signature,
}

fn parse_jwt(jwt: &str) -> Result<ParsedJwt, SpaceError> {
    let mut parts = jwt.split('.');
    let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(SpaceError::InvalidToken(
            "malformed JWT: expected 3 dot-separated parts".into(),
        ));
    };

    let h_bytes = data_encoding::BASE64URL_NOPAD
        .decode(h_b64.as_bytes())
        .map_err(|e| SpaceError::InvalidToken(format!("invalid header base64url: {e}")))?;
    let p_bytes = data_encoding::BASE64URL_NOPAD
        .decode(p_b64.as_bytes())
        .map_err(|e| SpaceError::InvalidToken(format!("invalid payload base64url: {e}")))?;
    let s_bytes = data_encoding::BASE64URL_NOPAD
        .decode(s_b64.as_bytes())
        .map_err(|e| SpaceError::InvalidToken(format!("invalid signature base64url: {e}")))?;

    if s_bytes.len() != 64 {
        return Err(SpaceError::InvalidToken(format!(
            "expected 64-byte compact signature, got {}",
            s_bytes.len()
        )));
    }
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&s_bytes);

    let header: JwtHeader = serde_json::from_slice(&h_bytes)
        .map_err(|e| SpaceError::InvalidToken(format!("invalid header JSON: {e}")))?;
    let payload: JwtPayload = serde_json::from_slice(&p_bytes)
        .map_err(|e| SpaceError::InvalidToken(format!("invalid payload JSON: {e}")))?;

    let mut signing_input = Vec::with_capacity(h_b64.len() + 1 + p_b64.len());
    signing_input.extend_from_slice(h_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(p_b64.as_bytes());

    Ok(ParsedJwt {
        header,
        payload,
        signing_input,
        sig: Signature::from_bytes(sig_arr),
    })
}

fn sign_jwt(
    header: &JwtHeader,
    payload: &JwtPayload,
    signing_key: &dyn SigningKey,
) -> Result<String, SpaceError> {
    let h_json = serde_json::to_vec(header)
        .map_err(|e| SpaceError::InvalidToken(format!("header serialize: {e}")))?;
    let p_json = serde_json::to_vec(payload)
        .map_err(|e| SpaceError::InvalidToken(format!("payload serialize: {e}")))?;
    let h_b64 = data_encoding::BASE64URL_NOPAD.encode(&h_json);
    let p_b64 = data_encoding::BASE64URL_NOPAD.encode(&p_json);
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = signing_key.sign(signing_input.as_bytes())?;
    let s_b64 = data_encoding::BASE64URL_NOPAD.encode(sig.as_bytes());
    Ok(format!("{signing_input}.{s_b64}"))
}

fn check_alg_supported(alg: &str) -> Result<(), SpaceError> {
    if alg == "ES256" || alg == "ES256K" {
        Ok(())
    } else {
        Err(SpaceError::InvalidToken(format!(
            "unsupported JWT alg: {alg:?} (expected ES256 or ES256K)"
        )))
    }
}

fn check_timing(iat: i64, exp: i64, max_ttl: i64) -> Result<(), SpaceError> {
    if iat < 0 || exp <= iat {
        return Err(SpaceError::InvalidToken(
            "token exp must be greater than non-negative iat".into(),
        ));
    }
    let lifetime = exp
        .checked_sub(iat)
        .ok_or_else(|| SpaceError::InvalidToken("token lifetime overflow".into()))?;
    if lifetime > max_ttl {
        return Err(SpaceError::InvalidToken(format!(
            "token lifetime {lifetime}s exceeds maximum {max_ttl}s"
        )));
    }
    let now = now_sec();
    let max_iat = now.saturating_add(CLOCK_SKEW_SEC);
    if iat > max_iat {
        return Err(SpaceError::InvalidToken(
            "token iat is in the future".into(),
        ));
    }
    let min_exp = now.saturating_sub(CLOCK_SKEW_SEC);
    if min_exp >= exp {
        return Err(SpaceError::TokenExpired);
    }
    Ok(())
}

fn require_string_aud(aud: Option<&serde_json::Value>) -> Result<String, SpaceError> {
    match aud {
        Some(serde_json::Value::String(s)) if !s.is_empty() => Ok(s.clone()),
        _ => Err(SpaceError::InvalidToken(
            "token aud must be a non-empty JSON string".into(),
        )),
    }
}

fn validate_client_id_url(client_id: &str) -> Result<(), SpaceError> {
    let parsed = url::Url::parse(client_id)
        .map_err(|e| SpaceError::InvalidToken(format!("invalid client_id URL: {e}")))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(SpaceError::InvalidToken(
            "client_id must be an http(s) URL".into(),
        ));
    }
    Ok(())
}

async fn verify_did_jwt_signature<R: IdentityResolver + ?Sized>(
    iss: &Did,
    alg: &str,
    signing_input: &[u8],
    sig: &Signature,
    resolver: &R,
) -> Result<(), SpaceError> {
    let id = resolver.lookup_did_doc(iss).await?;
    let first_key = id
        .signing_key()
        .ok_or_else(|| SpaceError::InvalidToken(format!("no #atproto signing key for {iss}")))?;
    let first_did_key = first_key.did_key();
    if verify_key_bound_low_s(first_key, alg, signing_input, sig).is_ok() {
        return Ok(());
    }

    // Single retry after purging cache in case the signing key rotated.
    resolver.purge(iss).await;
    let fresh_id = resolver.lookup_did_doc(iss).await?;
    let fresh_key = fresh_id
        .signing_key()
        .ok_or_else(|| SpaceError::InvalidToken(format!("no #atproto signing key for {iss}")))?;
    if fresh_key.did_key() != first_did_key {
        verify_key_bound_low_s(fresh_key, alg, signing_input, sig)?;
        return Ok(());
    }

    Err(SpaceError::InvalidToken("invalid JWT signature".into()))
}

fn verify_key_bound_low_s(
    key: &dyn VerifyingKey,
    alg: &str,
    signing_input: &[u8],
    sig: &Signature,
) -> Result<(), SpaceError> {
    if key.jwt_alg() != alg {
        return Err(SpaceError::InvalidToken(format!(
            "JWT alg {alg:?} does not match key curve {}",
            key.jwt_alg()
        )));
    }
    key.verify(signing_input, sig)
        .map_err(|e| SpaceError::InvalidToken(format!("signature verification failed: {e}")))
}

pub(crate) fn now_sec() -> i64 {
    (crate::platform::unix_time_millis() / 1000) as i64
}

fn random_jti() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    data_encoding::HEXLOWER.encode(&bytes)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;
    use crate::crypto::{K256SigningKey, P256SigningKey};
    use crate::identity::{Identity, IdentityError};

    struct MockResolver {
        docs: Mutex<HashMap<Did, Arc<Identity>>>,
        rotated: Mutex<HashMap<Did, Arc<Identity>>>,
    }

    impl MockResolver {
        fn new() -> Self {
            Self {
                docs: Mutex::new(HashMap::new()),
                rotated: Mutex::new(HashMap::new()),
            }
        }
        fn insert_key(&self, did: &Did, key: &dyn VerifyingKey) {
            let mut keys: HashMap<String, Box<dyn VerifyingKey>> = HashMap::new();
            keys.insert(
                "#atproto".into(),
                crate::crypto::parse_did_key(&key.did_key()).unwrap(),
            );
            let id = Arc::new(Identity {
                did: did.clone(),
                handle: None,
                keys,
                services: HashMap::new(),
            });
            self.docs.lock().unwrap().insert(did.clone(), id);
        }
        fn set_rotated_key(&self, did: &Did, key: &dyn VerifyingKey) {
            let mut keys: HashMap<String, Box<dyn VerifyingKey>> = HashMap::new();
            keys.insert(
                "#atproto".into(),
                crate::crypto::parse_did_key(&key.did_key()).unwrap(),
            );
            let id = Arc::new(Identity {
                did: did.clone(),
                handle: None,
                keys,
                services: HashMap::new(),
            });
            self.rotated.lock().unwrap().insert(did.clone(), id);
        }
    }

    #[cfg_attr(
        all(target_family = "wasm", target_os = "unknown"),
        async_trait(?Send)
    )]
    #[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
    impl IdentityResolver for MockResolver {
        async fn lookup_did_doc(&self, did: &Did) -> Result<Arc<Identity>, IdentityError> {
            self.docs
                .lock()
                .unwrap()
                .get(did)
                .cloned()
                .ok_or_else(|| IdentityError::NotFound(did.to_string()))
        }
        async fn purge(&self, did: &Did) {
            if let Some(new_id) = self.rotated.lock().unwrap().get(did).cloned() {
                self.docs.lock().unwrap().insert(did.clone(), new_id);
            }
        }
    }

    struct MockJwks {
        key_did: String,
    }

    #[cfg_attr(
        all(target_family = "wasm", target_os = "unknown"),
        async_trait(?Send)
    )]
    #[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
    impl ClientJwksResolver for MockJwks {
        async fn resolve_key(
            &self,
            _client_id: &str,
            _kid: Option<&str>,
            _force_refresh: bool,
        ) -> Result<Box<dyn VerifyingKey>, SpaceError> {
            Ok(crate::crypto::parse_did_key(&self.key_did)?)
        }
    }

    #[tokio::test]
    async fn delegation_credential_and_attestation_roundtrips() {
        let alice: Did = "did:plc:alice00000000000000000000".parse().unwrap();
        let bob: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
        let space =
            SpaceRef::parse("at:space/did:plc:alice00000000000000000000/org.example.forum/self")
                .unwrap();
        let aud = space_host_aud(&alice);

        let alice_sk = K256SigningKey::generate();
        let bob_sk = P256SigningKey::generate();
        let cred_key = P256SigningKey::generate();
        let app_sk = P256SigningKey::generate();

        let resolver = MockResolver::new();
        resolver.insert_key(&alice, alice_sk.public_key());
        resolver.insert_key(&bob, bob_sk.public_key());

        let replay = MemoryReplayStore::default();

        // Delegation token
        let del = create_delegation_token(&bob, &space, &aud, &bob_sk, None).unwrap();
        let v_del = verify_delegation_token(&del, &aud, Some(&space), &resolver, Some(&replay))
            .await
            .unwrap();
        assert_eq!(v_del.iss, bob);
        assert_eq!(v_del.sub, space);

        // Replay rejected
        assert!(matches!(
            verify_delegation_token(&del, &aud, Some(&space), &resolver, Some(&replay)).await,
            Err(SpaceError::TokenReplayed)
        ));

        // Space credential
        let cred =
            create_space_credential(&alice, &space, cred_key.p256_public_key(), &alice_sk, None)
                .unwrap();
        let v_cred = verify_space_credential(&cred, Some(&space), &resolver)
            .await
            .unwrap();
        assert_eq!(v_cred.iss, alice);
        assert_eq!(&v_cred.credential_key, cred_key.p256_public_key());

        // Client attestation
        let jwks = MockJwks {
            key_did: app_sk.public_key().did_key(),
        };
        let att = create_client_attestation(
            "https://app.example.com/client-metadata.json",
            &aud,
            Some("k1"),
            &app_sk,
            None,
        )
        .unwrap();
        let v_att = verify_client_attestation(&att, &aud, &jwks, Some(&replay))
            .await
            .unwrap();
        assert_eq!(
            v_att.client_id,
            "https://app.example.com/client-metadata.json"
        );
        assert_eq!(v_att.kid.as_deref(), Some("k1"));
        assert!(matches!(
            verify_client_attestation(&att, &aud, &jwks, Some(&replay)).await,
            Err(SpaceError::TokenReplayed)
        ));
    }

    #[tokio::test]
    async fn rejects_high_s_present_aud_on_credential_and_rotates_on_purge() {
        let alice: Did = "did:plc:alice00000000000000000000".parse().unwrap();
        let space =
            SpaceRef::parse("at:space/did:plc:alice00000000000000000000/org.example.forum/self")
                .unwrap();
        let old_sk = P256SigningKey::generate();
        let new_sk = P256SigningKey::generate();
        let cred_key = P256SigningKey::generate();

        let resolver = MockResolver::new();
        resolver.insert_key(&alice, old_sk.public_key());
        resolver.set_rotated_key(&alice, new_sk.public_key());

        // Token signed with rotated key succeeds via single purge retry.
        let cred =
            create_space_credential(&alice, &space, cred_key.p256_public_key(), &new_sk, None)
                .unwrap();
        verify_space_credential(&cred, Some(&space), &resolver)
            .await
            .unwrap();

        // High-S signature on Space Credential MUST be rejected.
        let parts: Vec<&str> = cred.split('.').collect();
        let low_bytes = data_encoding::BASE64URL_NOPAD
            .decode(parts[2].as_bytes())
            .unwrap();
        let low = p256::ecdsa::Signature::from_bytes(low_bytes.as_slice().into()).unwrap();
        let high = p256::ecdsa::Signature::from_scalars(low.r().to_bytes(), (-*low.s()).to_bytes())
            .unwrap();
        let high_jwt = format!(
            "{}.{}.{}",
            parts[0],
            parts[1],
            data_encoding::BASE64URL_NOPAD.encode(&high.to_bytes())
        );
        assert!(
            verify_space_credential(&high_jwt, Some(&space), &resolver)
                .await
                .is_err()
        );

        // Space credential with `aud` present MUST be rejected.
        let iat = now_sec();
        let bad_payload = JwtPayload {
            iss: alice.as_str().to_owned(),
            sub: space.as_str().to_owned(),
            aud: Some(serde_json::Value::String("did:plc:bob#atproto_pds".into())),
            iat,
            exp: iat + 60,
            jti: random_jti(),
            cnf: Some(CnfClaim {
                kid: cred_key.public_key().did_key(),
            }),
        };
        let header = JwtHeader {
            alg: "ES256".into(),
            typ: SPACE_CREDENTIAL_TYP.into(),
            kid: Some("#atproto".into()),
        };
        let bad_cred = sign_jwt(&header, &bad_payload, &new_sk).unwrap();
        assert!(
            verify_space_credential(&bad_cred, Some(&space), &resolver)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejects_timing_overflow_wrong_typ_kid_curve_aud_and_full_replay_store() {
        // Timing overflow & boundary checks (no panic in debug, no wrap in release).
        assert!(check_timing(i64::MIN, i64::MAX, 60).is_err());
        assert!(check_timing(-10, 10, 60).is_err());
        let now = now_sec();
        assert!(check_timing(now + CLOCK_SKEW_SEC + 10, now + CLOCK_SKEW_SEC + 20, 60).is_err());
        assert!(matches!(
            check_timing(now - 60, now - CLOCK_SKEW_SEC - 1, 60),
            Err(SpaceError::TokenExpired)
        ));
        assert!(check_timing(now, now + 61, 60).is_err());

        // Full replay store fails closed rather than evicting live entries.
        let store = MemoryReplayStore::new(1);
        assert!(store.check_and_record("scope:a", "jti1", now + 60).unwrap());
        assert!(!store.check_and_record("scope:a", "jti2", now + 60).unwrap());
        // Live entry jti1 must still be blocked.
        assert!(!store.check_and_record("scope:a", "jti1", now + 60).unwrap());

        // Cross-issuer jti isolation in replay store.
        let store2 = MemoryReplayStore::new(10);
        assert!(
            store2
                .check_and_record("typ:did:plc:a", "same-jti", now + 60)
                .unwrap()
        );
        assert!(
            store2
                .check_and_record("typ:did:plc:b", "same-jti", now + 60)
                .unwrap()
        );

        // Wrong typ, wrong kid, non-string aud, and ES256K vs P-256 curve mismatch.
        let alice = Did::try_from("did:plc:ewvi7nxzyoun6zhxrhs64oiz").unwrap();
        let space = SpaceRef::parse(
            "at:space/did:plc:ewvi7nxzyoun6zhxrhs64oiz/app.bsky.space.personal/self",
        )
        .unwrap();
        let sk_p256 = P256SigningKey::generate();
        let sk_k256 = crate::crypto::K256SigningKey::generate();
        let resolver = MockResolver::new();
        resolver.insert_key(&alice, sk_p256.public_key());

        let base_payload = JwtPayload {
            iss: alice.as_str().to_owned(),
            sub: space.as_str().to_owned(),
            aud: Some(serde_json::Value::String("did:plc:host#atproto_pds".into())),
            iat: now,
            exp: now + 30,
            jti: random_jti(),
            cnf: None,
        };

        // Wrong typ
        let wrong_typ = sign_jwt(
            &JwtHeader {
                alg: "ES256".into(),
                typ: "JWT".into(),
                kid: Some("#atproto".into()),
            },
            &base_payload,
            &sk_p256,
        )
        .unwrap();
        assert!(
            verify_delegation_token(
                &wrong_typ,
                "did:plc:host#atproto_pds",
                None,
                &resolver,
                None
            )
            .await
            .is_err()
        );

        // Wrong kid
        let wrong_kid = sign_jwt(
            &JwtHeader {
                alg: "ES256".into(),
                typ: DELEGATION_TOKEN_TYP.into(),
                kid: Some("#other".into()),
            },
            &base_payload,
            &sk_p256,
        )
        .unwrap();
        assert!(
            verify_delegation_token(
                &wrong_kid,
                "did:plc:host#atproto_pds",
                None,
                &resolver,
                None
            )
            .await
            .is_err()
        );

        // Non-string aud (array)
        let mut array_aud_payload = base_payload.clone();
        array_aud_payload.aud = Some(serde_json::json!(["did:plc:host#atproto_pds"]));
        let array_aud = sign_jwt(
            &JwtHeader {
                alg: "ES256".into(),
                typ: DELEGATION_TOKEN_TYP.into(),
                kid: Some("#atproto".into()),
            },
            &array_aud_payload,
            &sk_p256,
        )
        .unwrap();
        assert!(
            verify_delegation_token(
                &array_aud,
                "did:plc:host#atproto_pds",
                None,
                &resolver,
                None
            )
            .await
            .is_err()
        );

        // ES256K token checked against P-256 DID doc key
        let wrong_curve = sign_jwt(
            &JwtHeader {
                alg: "ES256K".into(),
                typ: DELEGATION_TOKEN_TYP.into(),
                kid: Some("#atproto".into()),
            },
            &base_payload,
            &sk_k256,
        )
        .unwrap();
        assert!(
            verify_delegation_token(
                &wrong_curve,
                "did:plc:host#atproto_pds",
                None,
                &resolver,
                None,
            )
            .await
            .is_err()
        );
    }
}
