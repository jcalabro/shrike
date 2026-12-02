use thiserror::Error;

/// Errors produced by ATProto Space cryptographic, credential, MAC, archive,
/// sync, and client operations.
#[derive(Debug, Error)]
pub enum SpaceError {
    /// LtHash state had an invalid byte length (expected 2048 bytes).
    #[error("invalid LtHash state length: expected 2048 bytes, got {0}")]
    InvalidLtHashState(usize),

    /// HPKE KEM encapsulation or decapsulation error.
    #[error("KEM error: {0}")]
    Kem(String),

    /// Space JWT structure, claims, or signature verification failed.
    #[error("invalid space token: {0}")]
    InvalidToken(String),

    /// Space JWT is expired.
    #[error("space token expired")]
    TokenExpired,

    /// Single-use space JWT `jti` was already consumed (replay detected).
    #[error("space token replay detected (jti already used)")]
    TokenReplayed,

    /// RFC 9421 HTTP message signature (PoP) creation or verification failed.
    #[error("invalid HTTP message signature: {0}")]
    InvalidSignature(String),

    /// RFC 9421 / RFC 9651 deniable response MAC request or verification failed.
    #[error("invalid space MAC: {0}")]
    InvalidMac(String),

    /// Response payload did not match its authenticated MAC, CID, or LtHash digest.
    #[error("content integrity mismatch: {0}")]
    ContentIntegrity(String),

    /// STAR space repo or space meta archive violated profile rules.
    #[error("invalid space archive: {0}")]
    InvalidArchive(String),

    /// Underlying STAR framing error.
    #[error("STAR error: {0}")]
    Star(#[from] crate::star::StarError),

    /// Underlying CBOR error.
    #[error("CBOR error: {0}")]
    Cbor(#[from] crate::cbor::CborError),

    /// Underlying cryptographic error.
    #[error("crypto error: {0}")]
    Crypto(#[from] crate::crypto::CryptoError),

    /// Underlying syntax error.
    #[error("syntax error: {0}")]
    Syntax(#[from] crate::syntax::SyntaxError),

    /// Underlying identity resolution error.
    #[error("identity error: {0}")]
    Identity(#[from] crate::identity::IdentityError),

    /// Underlying XRPC error.
    #[error("XRPC error: {0}")]
    Xrpc(#[from] crate::xrpc::Error),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
