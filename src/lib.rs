//! # shrike
//!
//! A comprehensive AT Protocol library for Rust. This library provides everything needed to interact with
//! AT Protocol networks like Bluesky, including identifier types, cryptographic operations, repository
//! management, XRPC client and server implementations, identity resolution, firehose streaming, and more.
//!
//! All identifier types in shrike validate on construction using the newtype pattern with private inner
//! fields. This means invalid identifiers like malformed DIDs or handles cannot be represented at all,
//! eliminating a large class of runtime errors.
//!
//! ## Where to start
//!
//! What you need depends on what you are building:
//!
//! - Bot or client app: Start with `xrpc::Client` and the `api` module to make authenticated requests
//!   to Bluesky or other AT Protocol services.
//! - Feed generator: Use `streaming::Client` to consume the firehose and `xrpc::Client` to serve your
//!   custom feed.
//! - Labeler: Combine `streaming::Client` for processing records, `labeling` for creating and signing
//!   labels, and `xrpc_server::Server` to host your labeler service.
//! - Full relay or PDS: You will need `repo`, `sync`, `identity`, and most other modules to handle
//!   repository storage, commit verification, identity resolution, and federation.
//!
//! ## Feature flags
//!
//! The default feature set enables `syntax`, `cbor`, `crypto`, `mst`, `repo`, and `car`.
//! Enable `full` for everything, or disable defaults and pick only what you need:
//!
//! | Feature | Description |
//! |---------|-------------|
//! | `syntax` | Core identifier types ([`Did`], [`Handle`], [`Nsid`], [`AtUri`], [`Tid`], [`RecordKey`]) |
//! | `cbor` | DAG-CBOR encoding, decoding, and content-addressed hashing ([`cbor::Cid`]) |
//! | `crypto` | P-256 and secp256k1 signing and verification |
//! | `secp256k1` | Faster secp256k1 verification with libsecp256k1 (C) instead of the pure-Rust `k256`, and hardware SHA-256 for signing on aarch64; native only |
//! | `mst` | Merkle Search Tree for record storage |
//! | `repo` | In-memory AT Protocol repository with signed commits and record proofs |
//! | `car` | Content Addressable aRchive (CAR v1) reading and writing |
//! | `star` | Streaming Archive (STAR, `application/vnd.dasl.star`) reading and writing |
//! | `lexicon` | Lexicon schema loading and record validation |
//! | `lexicon-resolver` | Network Lexicon resolution (DNS → DID → verified record); native only |
//! | `xrpc` | XRPC HTTP/2 client with retry, rate limiting, and auth |
//! | `xrpc-server` | Axum-based XRPC server framework |
//! | `service-auth` | Inter-service auth JWT creation and verification |
//! | `identity` | DID resolution and handle verification |
//! | `streaming` | Firehose and Jetstream WebSocket consumers with reconnection |
//! | `sync` | Repository sync and commit verification |
//! | `backfill` | Fleet-wide concurrent repository enumeration and direct-PDS bulk downloading |
//! | `labeling` | Label creation, signing, and verification |
//! | `oauth` | OAuth2 authorization client (DPoP, PKCE, session management) and permission scopes |
//! | `api` | Generated types for all Bluesky and AT Protocol lexicons |
//! | `wasm` | Browser-safe client subset (excludes server, sync, and backfill) |
//! | `full` | Everything above |
//!
//! ## Quick start
//!
//! ```rust,no_run
//! # #[cfg(all(feature = "xrpc", feature = "api"))]
//! # async fn example() -> Result<(), shrike::xrpc::Error> {
//! use shrike::api::app::bsky;
//! use shrike::xrpc::Client;
//!
//! // Create a client and make a query
//! let client = Client::new("https://bsky.social");
//! let params = bsky::ActorGetProfileParams {
//!     actor: "alice.bsky.social".into(),
//!     ..Default::default()
//! };
//! let _profile = bsky::actor_get_profile(&client, &params).await?;
//! # Ok(())
//! # }
//! ```

/// Default User-Agent sent by Shrike outbound HTTP and WebSocket clients.
pub const USER_AGENT: &str = concat!("shrike/", env!("CARGO_PKG_VERSION"));

mod platform;

#[cfg(any(feature = "cbor", feature = "lexicon"))]
mod base64;

#[cfg(any(
    feature = "xrpc",
    feature = "identity",
    feature = "oauth",
    feature = "space"
))]
mod outbound;

#[cfg(feature = "syntax")]
pub mod syntax;

#[cfg(feature = "cbor")]
pub mod cbor;

#[cfg(feature = "crypto")]
pub mod crypto;

#[cfg(feature = "mst")]
pub mod mst;

#[cfg(feature = "repo")]
pub mod repo;

#[cfg(feature = "car")]
pub mod car;

#[cfg(feature = "star")]
pub mod star;

#[cfg(feature = "lexicon")]
pub mod lexicon;

#[cfg(feature = "service-auth")]
pub mod service_auth;

#[cfg(feature = "xrpc")]
pub mod xrpc;

#[cfg(feature = "xrpc-server")]
#[path = "xrpc_server/mod.rs"]
pub mod xrpc_server;

#[cfg(feature = "identity")]
pub mod identity;

#[cfg(feature = "streaming")]
pub mod streaming;

#[cfg(feature = "sync")]
pub mod sync;

#[cfg(feature = "backfill")]
pub mod backfill;

#[cfg(feature = "labeling")]
pub mod labeling;

#[cfg(feature = "oauth")]
pub mod oauth;

#[cfg(feature = "api")]
pub mod api;

#[cfg(feature = "jetstream")]
pub mod jetstream;

#[cfg(feature = "space")]
pub mod space;

// Re-export common types at root for convenience
#[cfg(feature = "cbor")]
pub use crate::cbor::Cid;
#[cfg(feature = "syntax")]
pub use crate::syntax::{
    AtIdentifier, AtUri, Datetime, Did, Handle, Language, Nsid, RecordKey, SpaceRef, Tid, TidClock,
};

#[cfg(test)]
mod tests {
    #[test]
    fn user_agent_includes_crate_version() {
        assert_eq!(
            crate::USER_AGENT,
            concat!("shrike/", env!("CARGO_PKG_VERSION"))
        );
    }
}
