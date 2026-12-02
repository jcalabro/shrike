use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::syntax::{Did, Handle};
use tokio::sync::Mutex;

use async_trait::async_trait;

use crate::identity::Identity;
use crate::identity::IdentityError;
use crate::identity::did_web::resolve_did_web;
use crate::identity::handle::resolve_handle;
use crate::identity::plc::PlcClient;
use crate::outbound::AddressPolicy;

const DEFAULT_TTL: Duration = Duration::from_secs(300);
const DEFAULT_CAPACITY: usize = 1024;

struct CacheEntry {
    identity: Arc<Identity>,
    expires_at_millis: u64,
}

/// Abstraction over DID document resolution and cache invalidation.
///
/// Implemented for [`Directory`] and `Arc<T>` (where `T: IdentityResolver`),
/// allowing Space clients, verifiers, and servers to be tested cleanly with
/// in-memory mock resolvers.
#[cfg_attr(
    all(target_family = "wasm", target_os = "unknown"),
    async_trait(?Send)
)]
#[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
pub trait IdentityResolver: Send + Sync {
    /// Resolve a DID to its parsed DID document [`Identity`] without blocking
    /// on bidirectional handle DNS/HTTPS verification.
    async fn lookup_did_doc(&self, did: &Did) -> Result<Arc<Identity>, IdentityError>;

    /// Evict any cached entry for `did`, forcing the next lookup to re-fetch.
    async fn purge(&self, did: &Did);
}

#[cfg_attr(
    all(target_family = "wasm", target_os = "unknown"),
    async_trait(?Send)
)]
#[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
impl IdentityResolver for Directory {
    async fn lookup_did_doc(&self, did: &Did) -> Result<Arc<Identity>, IdentityError> {
        Directory::lookup_did_doc(self, did).await
    }

    async fn purge(&self, did: &Did) {
        Directory::purge(self, did).await
    }
}

#[cfg_attr(
    all(target_family = "wasm", target_os = "unknown"),
    async_trait(?Send)
)]
#[cfg_attr(not(all(target_family = "wasm", target_os = "unknown")), async_trait)]
impl<T: IdentityResolver + ?Sized> IdentityResolver for Arc<T> {
    async fn lookup_did_doc(&self, did: &Did) -> Result<Arc<Identity>, IdentityError> {
        (**self).lookup_did_doc(did).await
    }

    async fn purge(&self, did: &Did) {
        (**self).purge(did).await
    }
}

/// A caching identity resolver that supports `did:plc` and `did:web`, plus
/// handle resolution (DNS `_atproto` TXT and HTTPS `.well-known/atproto-did`)
/// with bidirectional handle/DID verification.
pub struct Directory {
    plc: PlcClient,
    http: reqwest::Client,
    address_policy: AddressPolicy,
    cache: Mutex<HashMap<Did, CacheEntry>>,
    doc_cache: Mutex<HashMap<Did, CacheEntry>>,
    generation: AtomicU64,
    ttl: Duration,
    capacity: usize,
}

impl Directory {
    /// Create a Directory using the production PLC endpoint
    /// (`https://plc.directory`) and the default [`AddressPolicy::DenyLocal`]
    /// SSRF guard on `did:web`/handle resolution.
    pub fn new() -> Self {
        Self::with_plc_url("https://plc.directory")
    }

    /// Create a Directory with a custom PLC directory URL and the default
    /// [`AddressPolicy::DenyLocal`] guard.
    pub fn with_plc_url(plc_url: &str) -> Self {
        Self::with_plc_url_and_policy(plc_url, AddressPolicy::default())
    }

    /// Create a Directory with the production PLC endpoint and an explicit
    /// [`AddressPolicy`]. Pass [`AddressPolicy::AllowLocal`] to permit
    /// `did:web`/handle resolution against localhost or private networks (local
    /// dev, self-hosted infrastructure); otherwise such targets are refused as
    /// an SSRF guard.
    pub fn with_address_policy(policy: AddressPolicy) -> Self {
        Self::with_plc_url_and_policy("https://plc.directory", policy)
    }

    /// Create a Directory with a custom PLC directory URL and an explicit
    /// [`AddressPolicy`] for `did:web`/handle resolution.
    ///
    /// The PLC client is unaffected by `policy`: its endpoint is
    /// operator-configured and treated as trusted.
    pub fn with_plc_url_and_policy(plc_url: &str, policy: AddressPolicy) -> Self {
        Directory {
            plc: PlcClient::new(plc_url),
            http: crate::outbound::hardened_client(policy),
            address_policy: policy,
            cache: Mutex::new(HashMap::new()),
            doc_cache: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
            ttl: DEFAULT_TTL,
            capacity: DEFAULT_CAPACITY,
        }
    }

    /// Resolve a handle to a DID (forward direction only — **no** bidirectional
    /// verification). DNS `_atproto.<handle>` TXT is tried first, then the
    /// HTTPS `https://<handle>/.well-known/atproto-did` fallback.
    ///
    /// The returned DID is *claimed* by the handle's operator; it is only
    /// trustworthy once cross-checked against the DID document (use
    /// [`Directory::lookup_handle`], which does this).
    pub async fn resolve_handle(&self, handle: &Handle) -> Result<Did, IdentityError> {
        resolve_handle(handle, &self.http).await
    }

    /// Resolve a handle to a fully-verified [`Identity`].
    ///
    /// Resolves the handle to a DID, fetches that DID's document, and then
    /// requires the document to declare the same handle (bidirectional
    /// verification). Returns [`IdentityError::HandleMismatch`] if the DID
    /// document does not claim the handle back. The returned identity's
    /// `handle` field is the verified handle.
    pub async fn lookup_handle(&self, handle: &Handle) -> Result<Arc<Identity>, IdentityError> {
        let did = self.resolve_handle(handle).await?;
        let identity = self.lookup_did(&did).await?;
        match &identity.handle {
            Some(h) if h == handle => Ok(identity),
            _ => Err(IdentityError::HandleMismatch(format!(
                "handle {handle} resolved to {did}, but that DID document does not declare {handle}"
            ))),
        }
    }

    /// Resolve a DID to an `Arc<Identity>`, using the cache when possible.
    ///
    /// The identity's `handle` is bidirectionally verified: the DID document's
    /// declared handle is resolved back to a DID, and `handle` is set only if
    /// it round-trips to this same DID; otherwise it is `None` (the declared
    /// handle is untrusted).
    pub async fn lookup_did(&self, did: &Did) -> Result<Arc<Identity>, IdentityError> {
        let generation = self.generation.load(Ordering::Acquire);

        // Check cache first.
        {
            let cache = self.cache.lock().await;
            if let Some(entry) = cache.get(did)
                && entry.expires_at_millis > crate::platform::unix_time_millis()
            {
                return Ok(Arc::clone(&entry.identity));
            }
        }

        // Resolve via the appropriate method.
        let doc = self.resolve_did_document(did).await?;

        let mut identity = Identity::from_document(doc)?;

        // Bidirectionally verify the declared handle: resolve it back to a DID
        // and keep it only if it matches this DID. A declared handle that does
        // not resolve (or resolves elsewhere) is untrusted → clear to None.
        identity.handle = match identity.declared_handle() {
            Some(declared) => {
                let resolved = self.resolve_handle(&declared).await;
                verify_declared_handle(declared, resolved.as_ref().ok(), did)
            }
            None => None,
        };

        let identity = Arc::new(identity);
        self.insert_cache(&self.cache, did, &identity, generation)
            .await;

        Ok(identity)
    }

    /// Resolve a DID to its parsed DID document [`Identity`] without blocking
    /// on DNS/HTTPS bidirectional handle verification.
    ///
    /// Uses the verified `lookup_did` cache if a fresh entry is already present,
    /// otherwise uses a separate document-only cache (with `handle: None`) so
    /// unverified handles can never poison [`Directory::lookup_did`].
    pub async fn lookup_did_doc(&self, did: &Did) -> Result<Arc<Identity>, IdentityError> {
        let generation = self.generation.load(Ordering::Acquire);
        let now = crate::platform::unix_time_millis();

        // Reuse a fresh verified entry if one is already cached.
        {
            let cache = self.cache.lock().await;
            if let Some(entry) = cache.get(did)
                && entry.expires_at_millis > now
            {
                return Ok(Arc::clone(&entry.identity));
            }
        }

        // Check doc-only cache.
        {
            let cache = self.doc_cache.lock().await;
            if let Some(entry) = cache.get(did)
                && entry.expires_at_millis > now
            {
                return Ok(Arc::clone(&entry.identity));
            }
        }

        let doc = self.resolve_did_document(did).await?;
        let mut identity = Identity::from_document(doc)?;
        // Handle was not bidirectionally verified; clear to None so callers
        // cannot mistake an unverified claim for a verified handle.
        identity.handle = None;
        let identity = Arc::new(identity);

        self.insert_cache(&self.doc_cache, did, &identity, generation)
            .await;

        Ok(identity)
    }

    async fn resolve_did_document(
        &self,
        did: &Did,
    ) -> Result<crate::identity::DidDocument, IdentityError> {
        match did.method() {
            "plc" => self.plc.resolve(did).await,
            "web" => resolve_did_web(did, &self.http, self.address_policy).await,
            method => Err(IdentityError::NotFound(format!(
                "unsupported DID method: {method}"
            ))),
        }
    }

    async fn insert_cache(
        &self,
        mutex: &Mutex<HashMap<Did, CacheEntry>>,
        did: &Did,
        identity: &Arc<Identity>,
        generation: u64,
    ) {
        let mut cache = mutex.lock().await;
        if self.generation.load(Ordering::Acquire) != generation {
            return;
        }
        if cache.len() >= self.capacity && !cache.contains_key(did) {
            let now = crate::platform::unix_time_millis();
            let expired_key = cache
                .iter()
                .find(|(_, e)| e.expires_at_millis <= now)
                .map(|(k, _)| k.clone());
            if let Some(k) = expired_key {
                cache.remove(&k);
            } else if let Some(k) = cache.keys().next().cloned() {
                cache.remove(&k);
            }
        }
        cache.insert(
            did.clone(),
            CacheEntry {
                identity: Arc::clone(identity),
                expires_at_millis: crate::platform::unix_time_millis()
                    .saturating_add(u64::try_from(self.ttl.as_millis()).unwrap_or(u64::MAX)),
            },
        );
    }

    /// Remove a cached DID entry, forcing the next lookup to resolve it again.
    pub async fn purge(&self, did: &Did) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.cache.lock().await.remove(did);
        self.doc_cache.lock().await.remove(did);
    }
}

impl Default for Directory {
    fn default() -> Self {
        Self::new()
    }
}

/// Decide whether a DID document's declared handle is bidirectionally verified.
///
/// Returns `Some(declared)` only if resolving the declared handle yielded
/// exactly the DID whose document declared it; otherwise `None` (the handle is
/// untrusted — it didn't resolve, or resolved to a different DID, i.e. an
/// impersonation attempt). Factored out so this security decision is unit-tested
/// independently of live DNS/HTTPS resolution.
fn verify_declared_handle(declared: Handle, resolved: Option<&Did>, did: &Did) -> Option<Handle> {
    match resolved {
        Some(resolved) if resolved == did => Some(declared),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn did(s: &str) -> Did {
        Did::try_from(s).unwrap()
    }

    #[test]
    fn verify_handle_matches() {
        let d = did("did:plc:z72i7hdynmk6r22z27h6tvur");
        let h = Handle::try_from("alice.bsky.social").unwrap();
        // Declared handle resolves back to the same DID → verified.
        assert_eq!(verify_declared_handle(h.clone(), Some(&d), &d), Some(h));
    }

    #[test]
    fn verify_handle_resolves_to_different_did() {
        // Declared handle resolves to a DIFFERENT DID → impersonation → None.
        let doc_did = did("did:plc:z72i7hdynmk6r22z27h6tvur");
        let other = did("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa");
        let h = Handle::try_from("attacker.bsky.social").unwrap();
        assert_eq!(verify_declared_handle(h, Some(&other), &doc_did), None);
    }

    #[test]
    fn verify_handle_unresolvable() {
        // Declared handle does not resolve at all → untrusted → None.
        let d = did("did:plc:z72i7hdynmk6r22z27h6tvur");
        let h = Handle::try_from("ghost.bsky.social").unwrap();
        assert_eq!(verify_declared_handle(h, None, &d), None);
    }

    #[tokio::test]
    async fn lookup_did_doc_skips_handle_verification_and_caches() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = Arc::clone(&hits);
        let target_did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                hits_task.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = format!(
                    r##"{{"id":"{target_did}","alsoKnownAs":["at://nonexistent.invalid"],"verificationMethod":[],"service":[{{"id":"#atproto_pds","type":"AtprotoPersonalDataServer","serviceEndpoint":"https://pds.example.com"}}]}}"##
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let dir = Arc::new(Directory::with_plc_url(&format!("http://{addr}")));
        let d = did(target_did);

        // First call resolves from PLC without attempting DNS for nonexistent.invalid.
        let id1 = IdentityResolver::lookup_did_doc(&dir, &d).await.unwrap();
        assert_eq!(id1.pds_endpoint(), Some("https://pds.example.com"));
        assert!(id1.handle.is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Must populate doc_cache only, leaving the verified-handle cache empty.
        assert!(dir.cache.lock().await.is_empty());
        assert!(dir.doc_cache.lock().await.contains_key(&d));

        // Second call hits doc_cache.
        let id2 = dir.lookup_did_doc(&d).await.unwrap();
        assert_eq!(id2.pds_endpoint(), Some("https://pds.example.com"));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Purging an unrelated DID must NOT evict `d`.
        let other = did("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa");
        IdentityResolver::purge(&dir, &other).await;
        let _id_still_cached = dir.lookup_did_doc(&d).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Purging `d` forces re-fetch.
        IdentityResolver::purge(&dir, &d).await;
        let _id3 = dir.lookup_did_doc(&d).await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
