//! Axum / `xrpc_server` helpers for ATProto Spaces hosts and subscribers.
//!
//! Provides:
//! - [`SpaceCredentialAuth`]: implements [`AuthVerifier`] to verify
//!   `Authorization: Atproto-Space-Credential <jwt>` + RFC 9421 PoP +
//!   bounded [`RevocationSet`].
//! - [`MacResponseSigner`]: parses `Accept-Signature`, decapsulates HPKE with
//!   the author's `#atproto_kem` key, and attaches `Atproto-Space-Commit` /
//!   `Atproto-Space-Record`, `Signature-Input`, `Signature`, `Vary`, and
//!   `Access-Control-Expose-Headers` to an [`Output`].
//! - [`NotifyHub`]: tracks notification registrations and validates incoming
//!   `confirmRegistration` / `notifySpaceUpdate` requests using constant-time
//!   token comparison.
//! - [`verify_managed_space_caller`]: verifies that a `ServiceAuth` caller on
//!   `com.atproto.managedspace.checkAccess` is the space's authority DID.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use http::header::{ACCESS_CONTROL_EXPOSE_HEADERS, HeaderName, HeaderValue, VARY};
use http::{HeaderMap, header::AUTHORIZATION};

use crate::api::com::atproto::{SpaceConfirmRegistrationInput, SpaceNotifySpaceUpdateInput};
use crate::cbor::Cid;
use crate::crypto::P256SigningKey;
use crate::identity::IdentityResolver;
use crate::service_auth::{BoxFuture, ServiceJwtClaims};
use crate::space::credential::{now_sec, verify_space_credential};
use crate::space::httpsig::{
    dictionary_header, strip_credential_scheme, verify_credential_request,
};
use crate::space::kem::{ct_eq, decapsulate_mac_key};
use crate::space::mac::{
    MacProfile, MacResponseHeaders, SpaceCommit, parse_mac_request, sign_commit_mac,
    sign_record_mac,
};
use crate::syntax::{AtUri, Did, SpaceRef};
use crate::xrpc_server::{AuthContext, AuthVerifier, Output, ServerError};

/// Verified Space Credential identity exposed in [`RequestContext::auth`].
///
/// For GET endpoints carrying `?space=`, [`SpaceCredentialAuth`] automatically
/// verifies that the credential matches the query parameter. For POST
/// procedures carrying `space` in the JSON body, handlers MUST call
/// [`SpaceCredentials::require_space`] on the parsed body's `space` field.
#[derive(Debug, Clone)]
pub struct SpaceCredentials {
    pub space: SpaceRef,
    pub jti: String,
    pub credential_key: String,
    pub expires_at_sec: i64,
}

impl SpaceCredentials {
    /// Enforce that this credential was issued for `expected` space.
    pub fn require_space(&self, expected: &SpaceRef) -> Result<(), ServerError> {
        if &self.space != expected {
            return Err(
                ServerError::forbidden("space credential does not match requested space")
                    .with_name("InvalidToken"),
            );
        }
        Ok(())
    }
}

/// Bounded, thread-safe revocation set for Space Credential `jti`s.
#[derive(Debug)]
pub struct RevocationSet {
    max_entries: usize,
    entries: Mutex<HashMap<String, i64>>,
}

impl Default for RevocationSet {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl RevocationSet {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Record a revoked `jti` until `expires_at_sec` (Unix seconds).
    ///
    /// Returns `true` if recorded, or `false` if the set is saturated with
    /// unexpired entries (never silently evicts live revocations).
    #[must_use]
    pub fn revoke(&self, jti: impl Into<String>, expires_at_sec: i64) -> bool {
        let now = now_sec();
        let Ok(mut map) = self.entries.lock() else {
            return false;
        };
        if map.len() >= self.max_entries {
            map.retain(|_, exp| *exp > now);
        }
        if map.len() < self.max_entries {
            map.insert(jti.into(), expires_at_sec);
            true
        } else {
            false
        }
    }

    /// Returns `true` if `jti` is currently revoked.
    pub fn is_revoked(&self, jti: &str) -> bool {
        let now = now_sec();
        match self.entries.lock() {
            Ok(map) => map.get(jti).is_some_and(|&exp| exp > now),
            // Fail closed if poisoned.
            Err(_) => true,
        }
    }
}

/// [`AuthVerifier`] that authenticates requests carrying an
/// `Authorization: Atproto-Space-Credential <jwt>` header and an RFC 9421
/// Proof-of-Possession signature bound to `server_did`.
pub struct SpaceCredentialAuth<R: IdentityResolver + 'static> {
    server_did: Did,
    resolver: Arc<R>,
    revocations: Arc<RevocationSet>,
}

impl<R: IdentityResolver + 'static> SpaceCredentialAuth<R> {
    pub fn new(server_did: Did, resolver: Arc<R>, revocations: Arc<RevocationSet>) -> Self {
        Self {
            server_did,
            resolver,
            revocations,
        }
    }
}

impl<R: IdentityResolver + 'static> AuthVerifier for SpaceCredentialAuth<R> {
    type Credentials = SpaceCredentials;

    fn verify<'a>(
        &'a self,
        ctx: &'a AuthContext,
    ) -> BoxFuture<'a, Result<SpaceCredentials, ServerError>> {
        Box::pin(async move {
            let auth = single_header(&ctx.headers, AUTHORIZATION.as_str()).ok_or_else(|| {
                ServerError::auth_required("missing Authorization header")
                    .with_name("AuthenticationRequired")
            })?;
            let jwt = strip_credential_scheme(auth).ok_or_else(|| {
                ServerError::auth_required("expected Atproto-Space-Credential auth scheme")
                    .with_name("InvalidToken")
            })?;

            let audience =
                single_header(&ctx.headers, "atproto-space-audience").ok_or_else(|| {
                    ServerError::auth_required("missing Atproto-Space-Audience header")
                        .with_name("InvalidToken")
                })?;
            let sig_input = required_dictionary_header(&ctx.headers, "Signature-Input")?;
            let sig = required_dictionary_header(&ctx.headers, "Signature")?;

            // Validate `?space=` strictly when present (reject duplicate or malformed values).
            let space_params = ctx.params.get_all("space");
            let expected_space = match space_params {
                [] => None,
                [single] => Some(SpaceRef::parse(single).map_err(|e| {
                    ServerError::invalid_request(format!("invalid space parameter: {e}"))
                })?),
                _ => {
                    return Err(ServerError::invalid_request(
                        "duplicate space query parameter",
                    ));
                }
            };

            let verified =
                verify_space_credential(jwt, expected_space.as_ref(), self.resolver.as_ref())
                    .await
                    .map_err(|e| {
                        ServerError::auth_required(e.to_string()).with_name("InvalidToken")
                    })?;

            if self.revocations.is_revoked(&verified.jti) {
                return Err(ServerError::auth_required("space credential revoked")
                    .with_name("RevokedToken"));
            }

            verify_credential_request(
                auth,
                audience,
                &self.server_did,
                &sig_input,
                &sig,
                &verified.credential_key_did_key,
            )
            .map_err(|e| ServerError::auth_required(e.to_string()).with_name("InvalidSignature"))?;

            Ok(SpaceCredentials {
                space: verified.sub,
                jti: verified.jti,
                credential_key: verified.credential_key_did_key,
                expires_at_sec: verified.exp,
            })
        })
    }
}

/// Signs ATProto Space Commit and Record MAC response headers when a client
/// sends an `Accept-Signature` HPKE challenge.
pub struct MacResponseSigner {
    kem_key: Arc<P256SigningKey>,
}

impl MacResponseSigner {
    pub fn new(kem_key: Arc<P256SigningKey>) -> Self {
        Self { kem_key }
    }

    /// Attach Commit MAC headers (plus `Vary: Accept-Signature` and
    /// `Access-Control-Expose-Headers`) if `Accept-Signature` requests one.
    pub fn attach_commit_mac(
        &self,
        req_headers: &HeaderMap,
        commit: &SpaceCommit,
        output: Output,
    ) -> Result<Output, ServerError> {
        let Some(accept) = accept_signature(req_headers)? else {
            return Ok(output.with_header(VARY, HeaderValue::from_static("Accept-Signature")));
        };
        let Some(req) = parse_mac_request(&accept, MacProfile::Commit)
            .map_err(|e| ServerError::invalid_request(e.to_string()))?
        else {
            return Ok(output.with_header(VARY, HeaderValue::from_static("Accept-Signature")));
        };
        let secret = decapsulate_mac_key(&self.kem_key, &req.key_share)
            .map_err(|e| ServerError::invalid_request(e.to_string()))?;
        let mac_hdrs = sign_commit_mac(commit, &req, &secret);
        apply_mac_headers(output, &mac_hdrs)
    }

    /// Attach Record MAC headers (plus `Vary: Accept-Signature` and
    /// `Access-Control-Expose-Headers`) if `Accept-Signature` requests one.
    pub fn attach_record_mac(
        &self,
        req_headers: &HeaderMap,
        uri: &AtUri,
        cid: &Cid,
        output: Output,
    ) -> Result<Output, ServerError> {
        let Some(accept) = accept_signature(req_headers)? else {
            return Ok(output.with_header(VARY, HeaderValue::from_static("Accept-Signature")));
        };
        let Some(req) = parse_mac_request(&accept, MacProfile::Record)
            .map_err(|e| ServerError::invalid_request(e.to_string()))?
        else {
            return Ok(output.with_header(VARY, HeaderValue::from_static("Accept-Signature")));
        };
        let secret = decapsulate_mac_key(&self.kem_key, &req.key_share)
            .map_err(|e| ServerError::invalid_request(e.to_string()))?;
        let mac_hdrs = sign_record_mac(uri, cid, &req, &secret);
        apply_mac_headers(output, &mac_hdrs)
    }
}

fn apply_mac_headers(output: Output, hdrs: &MacResponseHeaders) -> Result<Output, ServerError> {
    let covered_name = HeaderName::from_bytes(hdrs.covered_header_name.as_bytes())
        .map_err(|e| ServerError::internal(e.to_string()))?;
    let covered_val = HeaderValue::from_str(&hdrs.covered_header_value)
        .map_err(|e| ServerError::internal(e.to_string()))?;
    let sig_in_val = HeaderValue::from_str(&hdrs.signature_input)
        .map_err(|e| ServerError::internal(e.to_string()))?;
    let sig_val =
        HeaderValue::from_str(&hdrs.signature).map_err(|e| ServerError::internal(e.to_string()))?;
    let expose = format!("{}, Signature-Input, Signature", hdrs.covered_header_name);
    let expose_val =
        HeaderValue::from_str(&expose).map_err(|e| ServerError::internal(e.to_string()))?;

    Ok(output
        .with_header(covered_name, covered_val)
        .with_header(HeaderName::from_static("signature-input"), sig_in_val)
        .with_header(HeaderName::from_static("signature"), sig_val)
        .with_header(VARY, HeaderValue::from_static("Accept-Signature"))
        .with_header(ACCESS_CONTROL_EXPOSE_HEADERS, expose_val))
}

/// Subscriber-side hub that tracks registered space notification tokens and
/// validates incoming `confirmRegistration` and `notifySpaceUpdate` calls.
#[derive(Debug, Default)]
pub struct NotifyHub {
    tokens: Mutex<HashMap<SpaceRef, String>>,
}

impl NotifyHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register the expected non-empty opaque notification `token` for `space`.
    /// Returns `false` if `token` is empty.
    pub fn register(&self, space: SpaceRef, token: String) -> bool {
        if token.is_empty() {
            return false;
        }
        if let Ok(mut map) = self.tokens.lock() {
            map.insert(space, token);
            true
        } else {
            false
        }
    }

    /// Remove a notification registration for `space`.
    pub fn unregister(&self, space: &SpaceRef) {
        if let Ok(mut map) = self.tokens.lock() {
            map.remove(space);
        }
    }

    /// Validate `com.atproto.space.confirmRegistration` using constant-time
    /// token comparison.
    pub fn verify_confirm(&self, input: &SpaceConfirmRegistrationInput) -> Result<(), ServerError> {
        self.verify_token(&input.space, &input.token)
    }

    /// Validate `com.atproto.space.notifySpaceUpdate` using constant-time
    /// token comparison.
    pub fn verify_notify(&self, input: &SpaceNotifySpaceUpdateInput) -> Result<(), ServerError> {
        self.verify_token(&input.space, &input.token)
    }

    fn verify_token(&self, space: &SpaceRef, provided: &str) -> Result<(), ServerError> {
        let guard = self
            .tokens
            .lock()
            .map_err(|_| ServerError::internal("notify hub lock poisoned"))?;
        let Some(expected) = guard.get(space) else {
            return Err(
                ServerError::forbidden("unknown space notification registration")
                    .with_name("UnknownRegistration"),
            );
        };
        if !ct_eq(expected.as_bytes(), provided.as_bytes()) {
            return Err(
                ServerError::forbidden("invalid notification token").with_name("InvalidToken")
            );
        }
        Ok(())
    }
}

/// Verify that a `ServiceAuth` caller invoking `com.atproto.managedspace.checkAccess`
/// is the authority DID of `space` and that the JWT is bound to that method.
pub fn verify_managed_space_caller(
    claims: &ServiceJwtClaims,
    space: &SpaceRef,
) -> Result<(), ServerError> {
    let iss_did = claims.iss.split('#').next().unwrap_or(&claims.iss);
    if iss_did != space.space_did() {
        return Err(ServerError::forbidden(
            "service auth issuer does not match space authority DID",
        ));
    }
    if claims.lxm.as_deref() != Some("com.atproto.managedspace.checkAccess") {
        return Err(ServerError::forbidden(
            "service auth lxm must be com.atproto.managedspace.checkAccess",
        ));
    }
    Ok(())
}

fn required_dictionary_header(headers: &HeaderMap, name: &str) -> Result<String, ServerError> {
    dictionary_header(headers, name)
        .map_err(|e| {
            ServerError::auth_required(format!("invalid {name} header: {e}"))
                .with_name("InvalidToken")
        })?
        .ok_or_else(|| {
            ServerError::auth_required(format!("missing {name} header")).with_name("InvalidToken")
        })
}

fn accept_signature(headers: &HeaderMap) -> Result<Option<String>, ServerError> {
    dictionary_header(headers, "accept-signature")
        .map_err(|e| ServerError::invalid_request(format!("invalid Accept-Signature header: {e}")))
}

fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = headers.get_all(name).iter();
    let first = all.next()?;
    if all.next().is_some() {
        return None;
    }
    first.to_str().ok()
}
