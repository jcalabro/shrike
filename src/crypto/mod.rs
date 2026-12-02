//! P-256 and secp256k1 signing and verification for AT Protocol.
//!
//! Supports two elliptic curve families: P-256 (NIST P-256) and secp256k1
//! (Bitcoin curve). Both implement SigningKey and VerifyingKey traits.
//! Use parse_did_key to extract keys from did:key identifiers.

pub mod did_key;
pub mod k256_impl;
pub mod p256_impl;
pub mod signature;

pub use did_key::{parse_did_key, parse_multibase_key, parse_p256_did_key};
pub use k256_impl::{K256SigningKey, K256VerifyingKey};
pub use p256_impl::{P256SigningKey, P256VerifyingKey};
pub use signature::Signature;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("invalid signature: {0}")]
    InvalidSignature(String),
    #[error("signing failed: {0}")]
    SigningFailed(String),
}

/// Check that `bytes` carries a SEC1 compressed point's tag (0x02 or 0x03).
///
/// The `sec1` decoders behind both curves also take the 0x05 "compact" tag,
/// reading the x-coordinate as the even-y point: a second encoding of every
/// even-y key, and a different key for odd-y ones. The reference
/// implementation rejects it, as must we.
pub(crate) fn require_compressed(bytes: &[u8; 33]) -> Result<(), CryptoError> {
    match bytes[0] {
        0x02 | 0x03 => Ok(()),
        _ => Err(CryptoError::InvalidKey(
            "not a compressed SEC1 point".into(),
        )),
    }
}

/// Signing key for producing ECDSA signatures over arbitrary content.
pub trait SigningKey: Send + Sync {
    /// Return the corresponding public verification key.
    fn public_key(&self) -> &dyn VerifyingKey;
    /// Sign the given content and return a compact 64-byte ECDSA signature.
    fn sign(&self, content: &[u8]) -> Result<Signature, CryptoError>;
}

/// Verification key for checking ECDSA signatures.
pub trait VerifyingKey: Send + Sync {
    /// Serialize as a 33-byte SEC1 compressed point.
    fn to_bytes(&self) -> [u8; 33];
    /// Verify a signature over the given content. Returns an error if invalid.
    fn verify(&self, content: &[u8], sig: &Signature) -> Result<(), CryptoError>;
    /// Verify a signature, also accepting its high-S form.
    ///
    /// Only for formats that tolerate malleable signatures, such as service-auth
    /// JWTs (the reference verifies them with `allowMalleableSig`, since
    /// WebCrypto and JOSE libraries do not normalize S). Records and commits
    /// require low-S; use [`VerifyingKey::verify`] for those.
    fn verify_malleable(&self, content: &[u8], sig: &Signature) -> Result<(), CryptoError>;
    /// The JWS `alg` for this key type: `ES256` (P-256) or `ES256K` (secp256k1).
    fn jwt_alg(&self) -> &'static str;
    /// Return the `did:key:z...` identifier for this public key.
    fn did_key(&self) -> String;
    /// Return the z-prefixed base58btc multibase encoding of this public key.
    fn multibase(&self) -> String;
}
