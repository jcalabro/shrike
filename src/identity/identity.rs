use std::collections::HashMap;

use crate::crypto::{K256VerifyingKey, P256VerifyingKey, VerifyingKey, parse_multibase_key};
use crate::syntax::{Did, Handle};
use serde::Deserialize;

use crate::identity::IdentityError;

/// Resolved identity — the result of looking up a DID.
pub struct Identity {
    /// The resolved DID.
    pub did: Did,
    /// Handle for this identity.
    ///
    /// When produced by [`Identity::from_document`] this is the *declared*
    /// handle from `alsoKnownAs` and is **not** verified — a DID document can
    /// claim any handle. The [`Directory`](crate::identity::Directory)
    /// lookups (`lookup_did` / `lookup_handle`) set this to `Some` only after
    /// bidirectional verification, and to `None` when verification fails. Treat
    /// `None` as "handle unknown / unverified".
    pub handle: Option<Handle>,
    /// Verification keys from the DID document, keyed by method ID (e.g., "#atproto").
    pub keys: HashMap<String, Box<dyn VerifyingKey>>,
    /// Service endpoints from the DID document, keyed by service ID (e.g., "#atproto_pds").
    pub services: HashMap<String, ServiceEndpoint>,
}

/// A service endpoint extracted from a DID document.
#[derive(Debug, Clone)]
pub struct ServiceEndpoint {
    /// Service ID (e.g., "#atproto_pds").
    pub id: String,
    /// Service type (e.g., "AtprotoPersonalDataServer").
    pub r#type: String,
    /// URL of the service endpoint.
    pub endpoint: String,
}

impl Identity {
    /// Get the PDS endpoint URL.
    pub fn pds_endpoint(&self) -> Option<&str> {
        self.service_endpoint("#atproto_pds")
    }

    /// Get a service endpoint URL by fragment id (accepts both `"#atproto_pds"`
    /// and `"atproto_pds"`, or custom `"#serviceId"` / `"serviceId"`).
    pub fn service_endpoint(&self, fragment: &str) -> Option<&str> {
        if fragment.starts_with('#') {
            self.services.get(fragment).map(|s| s.endpoint.as_str())
        } else {
            let key = format!("#{fragment}");
            self.services.get(&key).map(|s| s.endpoint.as_str())
        }
    }

    /// Get the atproto signing key.
    pub fn signing_key(&self) -> Option<&dyn VerifyingKey> {
        self.keys.get("#atproto").map(|k| k.as_ref())
    }

    /// Get the P-256 KEM public key from `#atproto_kem`, rejecting missing or non-P-256 keys.
    pub fn kem_key(&self) -> Result<P256VerifyingKey, IdentityError> {
        let key = self.keys.get("#atproto_kem").ok_or_else(|| {
            IdentityError::InvalidDocument(format!("missing #atproto_kem key for {}", self.did))
        })?;
        if key.jwt_alg() != "ES256" {
            return Err(IdentityError::InvalidDocument(format!(
                "#atproto_kem key for {} must be P-256 (got {})",
                self.did,
                key.jwt_alg()
            )));
        }
        P256VerifyingKey::from_bytes(&key.to_bytes())
            .map_err(|e| IdentityError::InvalidDocument(format!("invalid #atproto_kem key: {e}")))
    }

    /// The handle *declared* in the DID document's `alsoKnownAs`, if any.
    ///
    /// This is the unverified claim; bidirectional verification is the
    /// caller's (or the [`Directory`](crate::identity::Directory)'s)
    /// responsibility. Returns the first valid `at://<handle>` entry.
    pub fn declared_handle(&self) -> Option<Handle> {
        self.handle.clone()
    }

    /// Build an Identity from a parsed DID document.
    pub fn from_document(doc: DidDocument) -> Result<Self, IdentityError> {
        let did = Did::try_from(doc.id.as_str())
            .map_err(|e| IdentityError::InvalidDocument(format!("invalid DID: {e}")))?;

        // Extract handle from alsoKnownAs (at:// URIs).
        let handle = doc
            .also_known_as
            .iter()
            .filter_map(|uri| uri.strip_prefix("at://"))
            .filter_map(|h| Handle::try_from(h).ok())
            .next();

        // Extract verification keys, normalizing the method id to a canonical
        // relative fragment ("#atproto"). Enforce controller matching and
        // strict first-match precedence per fragment (if the first matching
        // entry for a fragment is invalid or has an unknown type, later
        // duplicates do not override it).
        let mut keys: HashMap<String, Box<dyn VerifyingKey>> = HashMap::new();
        let mut seen_key_fragments = std::collections::HashSet::new();
        for vm in &doc.verification_method {
            if !controller_matches(vm.controller.as_ref(), &doc.id) {
                continue;
            }
            let Some(fragment) = normalize_fragment(&vm.id, &doc.id) else {
                continue;
            };
            if !seen_key_fragments.insert(fragment.clone()) {
                continue;
            }
            if let Some(ref multibase) = vm.public_key_multibase
                && let Ok(key) = decode_verification_method_key(&vm.r#type, multibase)
            {
                keys.insert(fragment, key);
            }
        }

        // Extract services, normalizing the service id and keeping first-match per fragment.
        let mut services = HashMap::new();
        for svc in &doc.service {
            if let Some(fragment) = normalize_fragment(&svc.id, &doc.id) {
                services
                    .entry(fragment.clone())
                    .or_insert_with(|| ServiceEndpoint {
                        id: fragment,
                        r#type: svc.r#type.clone(),
                        endpoint: svc.service_endpoint.clone(),
                    });
            }
        }

        Ok(Identity {
            did,
            handle,
            keys,
            services,
        })
    }
}

/// Normalize a verificationMethod/service `id` to its canonical relative
/// fragment form (e.g. `"#atproto"`), accepting either the relative form
/// (`"#atproto"`) or the fully-qualified form (`"did:plc:xxx#atproto"`).
///
/// Returns `None` for ids that match neither form (no fragment, or a
/// fully-qualified id whose DID prefix does not match the document id), which
/// the caller skips. Mirrors atproto common-web `findItemById` and atmos
/// `fragmentFromID`.
fn normalize_fragment(id: &str, doc_id: &str) -> Option<String> {
    if let Some(rest) = id.strip_prefix('#') {
        // Relative form: must be a non-empty fragment.
        if rest.is_empty() {
            return None;
        }
        return Some(id.to_owned());
    }
    // Fully-qualified form: must be "<doc_id>#<fragment>".
    let frag = id.strip_prefix(doc_id)?;
    if frag.starts_with('#') && frag.len() > 1 {
        Some(frag.to_owned())
    } else {
        None
    }
}

/// DID Document JSON structure.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DidDocument {
    pub id: String,
    #[serde(default)]
    pub also_known_as: Vec<String>,
    #[serde(default)]
    pub verification_method: Vec<VerificationMethod>,
    #[serde(default)]
    pub service: Vec<Service>,
}

/// Check whether a verification method's optional `controller` authorizes `doc_id`.
///
/// Accepts absent/`null`, a single matching string, or an array of strings
/// containing `doc_id` (per W3C DID Core). Any other shape returns `false`
/// without failing deserialization of the rest of the DID document.
fn controller_matches(controller: Option<&serde_json::Value>, doc_id: &str) -> bool {
    match controller {
        None | Some(serde_json::Value::Null) => true,
        Some(serde_json::Value::String(s)) => s == doc_id,
        Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(doc_id)),
        _ => false,
    }
}

/// Decode a verification method's `publicKeyMultibase` according to its `type`.
///
/// Supports `Multikey` (multicodec-prefixed), legacy
/// `EcdsaSecp256r1VerificationKey2019` (bare 33B compressed or 65B uncompressed
/// SEC1 P-256), and legacy `EcdsaSecp256k1VerificationKey2019` (bare 33B/65B
/// SEC1 K-256). Unknown verification method types are rejected.
fn decode_verification_method_key(
    vm_type: &str,
    multibase: &str,
) -> Result<Box<dyn VerifyingKey>, crate::crypto::CryptoError> {
    let decode_raw_z = |mb: &str| -> Result<Vec<u8>, crate::crypto::CryptoError> {
        let rest = mb.strip_prefix('z').ok_or_else(|| {
            crate::crypto::CryptoError::InvalidKey("multibase key must start with 'z'".into())
        })?;
        bs58::decode(rest)
            .into_vec()
            .map_err(|e| crate::crypto::CryptoError::InvalidKey(format!("base58 decode: {e}")))
    };

    match vm_type {
        "Multikey" => parse_multibase_key(multibase),
        "EcdsaSecp256r1VerificationKey2019" => {
            let raw = decode_raw_z(multibase)?;
            Ok(Box::new(P256VerifyingKey::from_sec1_bytes(&raw)?))
        }
        "EcdsaSecp256k1VerificationKey2019" => {
            let raw = decode_raw_z(multibase)?;
            Ok(Box::new(K256VerifyingKey::from_sec1_bytes(&raw)?))
        }
        other => Err(crate::crypto::CryptoError::InvalidKey(format!(
            "unsupported verificationMethod type: {other}"
        ))),
    }
}

/// A verification method entry in a DID document.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationMethod {
    pub id: String,
    pub r#type: String,
    #[serde(default)]
    pub controller: Option<serde_json::Value>,
    #[serde(default)]
    pub public_key_multibase: Option<String>,
}

/// A service entry in a DID document.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Service {
    pub id: String,
    pub r#type: String,
    pub service_endpoint: String,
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

    #[test]
    fn parse_did_document() {
        let json = r##"{
            "id": "did:plc:z72i7hdynmk6r22z27h6tvur",
            "alsoKnownAs": ["at://bsky.app"],
            "verificationMethod": [],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://bsky.social"
            }]
        }"##;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert_eq!(identity.did.as_str(), "did:plc:z72i7hdynmk6r22z27h6tvur");
        assert_eq!(identity.pds_endpoint(), Some("https://bsky.social"));
    }

    #[test]
    fn extract_handle_from_also_known_as() {
        let doc: DidDocument = serde_json::from_str(
            r#"{
            "id": "did:plc:test123456789abcdefghij",
            "alsoKnownAs": ["at://alice.bsky.social"],
            "verificationMethod": [],
            "service": []
        }"#,
        )
        .unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert_eq!(
            identity.handle.as_ref().unwrap().as_str(),
            "alice.bsky.social"
        );
    }

    #[test]
    fn pds_endpoint_missing() {
        let doc: DidDocument = serde_json::from_str(
            r#"{
            "id": "did:plc:test123456789abcdefghij",
            "alsoKnownAs": [],
            "verificationMethod": [],
            "service": []
        }"#,
        )
        .unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert_eq!(identity.pds_endpoint(), None);
    }

    #[test]
    fn signing_key_found_with_fully_qualified_vm_id() {
        // Real did:plc documents use the fully-qualified verificationMethod id
        // form ("did:plc:xxx#atproto"), NOT the bare fragment. signing_key()
        // must still find the key. Regression test for the lookup-by-"#atproto"
        // vs stored-by-full-id mismatch.
        use crate::crypto::SigningKey;
        let sk = crate::crypto::K256SigningKey::generate();
        let multibase = sk.public_key().multibase();
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        let json = format!(
            r#"{{
            "id": "{did}",
            "verificationMethod": [{{
                "id": "{did}#atproto",
                "type": "Multikey",
                "publicKeyMultibase": "{multibase}"
            }}],
            "service": [{{
                "id": "{did}#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://pds.example.com"
            }}]
        }}"#
        );
        let doc: DidDocument = serde_json::from_str(&json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert!(
            identity.signing_key().is_some(),
            "signing key must resolve from a fully-qualified verificationMethod id"
        );
        assert_eq!(identity.pds_endpoint(), Some("https://pds.example.com"));
    }

    #[test]
    fn compact_tagged_multikey_is_not_a_signing_key() {
        // Regression: a multikey whose SEC1 tag was 0x05 ("compact") parsed,
        // as the even-y point.
        use crate::crypto::{K256SigningKey, P256SigningKey, SigningKey};
        for seed in 1..=4 {
            let keys: [Box<dyn SigningKey>; 2] = [
                Box::new(P256SigningKey::from_bytes(&[seed; 32]).unwrap()),
                Box::new(K256SigningKey::from_bytes(&[seed; 32]).unwrap()),
            ];
            for sk in keys {
                let multibase = sk.public_key().multibase();
                let mut multikey = bs58::decode(&multibase[1..]).into_vec().unwrap();
                multikey[2] = 0x05;
                let compact = format!("z{}", bs58::encode(multikey).into_string());
                for (multibase, found) in [(multibase, true), (compact, false)] {
                    let json = format!(
                        r##"{{
                        "id": "did:plc:z72i7hdynmk6r22z27h6tvur",
                        "verificationMethod": [{{
                            "id": "#atproto",
                            "type": "Multikey",
                            "publicKeyMultibase": "{multibase}"
                        }}]
                    }}"##
                    );
                    let doc: DidDocument = serde_json::from_str(&json).unwrap();
                    let identity = Identity::from_document(doc).unwrap();
                    assert_eq!(identity.signing_key().is_some(), found, "{multibase}");
                }
            }
        }
    }

    #[test]
    fn signing_key_found_with_relative_vm_id() {
        // The relative fragment form must also work.
        use crate::crypto::SigningKey;
        let sk = crate::crypto::P256SigningKey::generate();
        let multibase = sk.public_key().multibase();
        let json = format!(
            r##"{{
            "id": "did:plc:z72i7hdynmk6r22z27h6tvur",
            "verificationMethod": [{{
                "id": "#atproto",
                "type": "Multikey",
                "publicKeyMultibase": "{multibase}"
            }}],
            "service": []
        }}"##
        );
        let doc: DidDocument = serde_json::from_str(&json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert!(identity.signing_key().is_some());
    }

    #[test]
    fn normalize_fragment_handles_both_forms() {
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        assert_eq!(
            normalize_fragment("#atproto", did).as_deref(),
            Some("#atproto")
        );
        assert_eq!(
            normalize_fragment(&format!("{did}#atproto"), did).as_deref(),
            Some("#atproto")
        );
        // Fully-qualified id for a DIFFERENT did must not match.
        assert_eq!(normalize_fragment("did:plc:other#atproto", did), None);
        // No fragment.
        assert_eq!(normalize_fragment(did, did), None);
        assert_eq!(normalize_fragment("#", did), None);
    }

    #[test]
    fn signing_key_none_when_no_verification_methods() {
        let doc: DidDocument = serde_json::from_str(
            r#"{
            "id": "did:plc:test123456789abcdefghij",
            "verificationMethod": [],
            "service": []
        }"#,
        )
        .unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert!(identity.signing_key().is_none());
    }

    // --- DID document parsing edge cases ---

    #[test]
    fn did_document_missing_optional_fields_uses_defaults() {
        // alsoKnownAs, verificationMethod, and service all have #[serde(default)]
        let json = r#"{"id": "did:plc:test123456789abcdefghij"}"#;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        assert!(doc.also_known_as.is_empty());
        assert!(doc.verification_method.is_empty());
        assert!(doc.service.is_empty());
        let identity = Identity::from_document(doc).unwrap();
        assert_eq!(identity.did.as_str(), "did:plc:test123456789abcdefghij");
        assert!(identity.handle.is_none());
    }

    #[test]
    fn did_document_extra_fields_are_ignored() {
        let json = r#"{
            "id": "did:plc:test123456789abcdefghij",
            "unknownField": "should be ignored",
            "anotherExtra": 42,
            "verificationMethod": [],
            "service": []
        }"#;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert_eq!(identity.did.as_str(), "did:plc:test123456789abcdefghij");
    }

    #[test]
    fn did_document_multiple_verification_methods() {
        let json = r##"{
            "id": "did:plc:test123456789abcdefghij",
            "verificationMethod": [
                {
                    "id": "#atproto",
                    "type": "Multikey",
                    "publicKeyMultibase": null
                },
                {
                    "id": "#atproto2",
                    "type": "Multikey",
                    "publicKeyMultibase": null
                }
            ],
            "service": []
        }"##;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        assert_eq!(doc.verification_method.len(), 2);
        assert_eq!(doc.verification_method[0].id, "#atproto");
        assert_eq!(doc.verification_method[1].id, "#atproto2");
    }

    #[test]
    fn did_document_multiple_services() {
        let json = r##"{
            "id": "did:plc:test123456789abcdefghij",
            "verificationMethod": [],
            "service": [
                {
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://bsky.social"
                },
                {
                    "id": "#atproto_notif",
                    "type": "BskyNotificationService",
                    "serviceEndpoint": "https://notif.bsky.app"
                }
            ]
        }"##;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert_eq!(identity.services.len(), 2);
        assert_eq!(identity.pds_endpoint(), Some("https://bsky.social"));
        let notif = identity.services.get("#atproto_notif").unwrap();
        assert_eq!(notif.endpoint, "https://notif.bsky.app");
    }

    // --- Handle extraction edge cases ---

    #[test]
    fn handle_extraction_uses_first_at_uri() {
        let json = r#"{
            "id": "did:plc:test123456789abcdefghij",
            "alsoKnownAs": [
                "at://alice.bsky.social",
                "at://alice-backup.bsky.social"
            ],
            "verificationMethod": [],
            "service": []
        }"#;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        // Only the first at:// URI should be used.
        assert_eq!(
            identity.handle.as_ref().unwrap().as_str(),
            "alice.bsky.social"
        );
    }

    #[test]
    fn handle_extraction_ignores_non_at_uris() {
        let json = r#"{
            "id": "did:plc:test123456789abcdefghij",
            "alsoKnownAs": [
                "https://alice.example.com",
                "ftp://other.example.com"
            ],
            "verificationMethod": [],
            "service": []
        }"#;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert!(
            identity.handle.is_none(),
            "non-at:// URIs should be ignored"
        );
    }

    #[test]
    fn handle_extraction_skips_invalid_handles() {
        let json = r#"{
            "id": "did:plc:test123456789abcdefghij",
            "alsoKnownAs": [
                "at://not_a_valid_handle!!!"
            ],
            "verificationMethod": [],
            "service": []
        }"#;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        // Invalid handle syntax — should be silently skipped, not error.
        assert!(identity.handle.is_none());
    }

    #[test]
    fn handle_extraction_non_at_before_at_still_finds_at() {
        let json = r#"{
            "id": "did:plc:test123456789abcdefghij",
            "alsoKnownAs": [
                "https://skip.me",
                "at://bob.bsky.social"
            ],
            "verificationMethod": [],
            "service": []
        }"#;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert_eq!(
            identity.handle.as_ref().unwrap().as_str(),
            "bob.bsky.social"
        );
    }

    // --- Service endpoint extraction ---

    #[test]
    fn service_endpoint_find_pds() {
        let json = r##"{
            "id": "did:plc:test123456789abcdefghij",
            "verificationMethod": [],
            "service": [
                {
                    "id": "#other_service",
                    "type": "SomeType",
                    "serviceEndpoint": "https://other.example.com"
                },
                {
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://my-pds.example.com"
                }
            ]
        }"##;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        assert_eq!(identity.pds_endpoint(), Some("https://my-pds.example.com"));
    }

    #[test]
    fn service_endpoint_type_and_id_accessible() {
        let json = r##"{
            "id": "did:plc:test123456789abcdefghij",
            "verificationMethod": [],
            "service": [
                {
                    "id": "#atproto_pds",
                    "type": "AtprotoPersonalDataServer",
                    "serviceEndpoint": "https://pds.example.com"
                }
            ]
        }"##;
        let doc: DidDocument = serde_json::from_str(json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        let svc = identity.services.get("#atproto_pds").unwrap();
        assert_eq!(svc.id, "#atproto_pds");
        assert_eq!(svc.r#type, "AtprotoPersonalDataServer");
        assert_eq!(svc.endpoint, "https://pds.example.com");
    }

    // --- Verification method with valid multibase key ---

    #[test]
    fn verification_method_with_valid_multibase_key() {
        use crate::crypto::{P256SigningKey, SigningKey};

        // Generate a real P-256 key and get its multibase representation.
        let sk = P256SigningKey::generate();
        let multibase = sk.public_key().multibase();

        let json = format!(
            r##"{{
                "id": "did:plc:test123456789abcdefghij",
                "verificationMethod": [
                    {{
                        "id": "#atproto",
                        "type": "Multikey",
                        "publicKeyMultibase": "{multibase}"
                    }}
                ],
                "service": []
            }}"##
        );

        let doc: DidDocument = serde_json::from_str(&json).unwrap();
        let identity = Identity::from_document(doc).unwrap();
        // The key should be parsed and stored.
        assert!(identity.signing_key().is_some());
        // The stored key bytes should match the original.
        let stored_bytes = identity.signing_key().unwrap().to_bytes();
        assert_eq!(stored_bytes, sk.public_key().to_bytes());
    }

    // --- Directory construction ---

    #[test]
    fn directory_default_construction() {
        let dir = crate::identity::Directory::new();
        let _ = dir;
    }

    #[test]
    fn directory_with_custom_plc_url() {
        let dir = crate::identity::Directory::with_plc_url("https://custom-plc.example.com");
        let _ = dir;
    }

    #[test]
    fn directory_default_trait() {
        let dir = crate::identity::Directory::default();
        let _ = dir;
    }

    #[test]
    fn kem_key_multikey_and_legacy_sec1_formats() {
        use crate::crypto::{K256SigningKey, P256SigningKey, SigningKey};

        let sk = P256SigningKey::generate();
        let multikey = sk.public_key().multibase();
        let legacy_comp = format!(
            "z{}",
            bs58::encode(sk.public_key().to_bytes()).into_string()
        );
        let legacy_uncomp = format!(
            "z{}",
            bs58::encode(sk.p256_public_key().to_uncompressed_bytes()).into_string()
        );

        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";
        for (vm_type, mb) in [
            ("Multikey", multikey),
            ("EcdsaSecp256r1VerificationKey2019", legacy_comp),
            ("EcdsaSecp256r1VerificationKey2019", legacy_uncomp),
        ] {
            let json = format!(
                r#"{{
                    "id": "{did}",
                    "verificationMethod": [{{
                        "id": "{did}#atproto_kem",
                        "type": "{vm_type}",
                        "controller": "{did}",
                        "publicKeyMultibase": "{mb}"
                    }}]
                }}"#
            );
            let doc: DidDocument = serde_json::from_str(&json).unwrap();
            let id = Identity::from_document(doc).unwrap();
            let kem = id.kem_key().unwrap();
            assert_eq!(&kem, sk.p256_public_key(), "failed for {vm_type}");
        }

        // K-256 key at #atproto_kem must be rejected.
        let k256 = K256SigningKey::generate();
        let json = format!(
            r#"{{
                "id": "{did}",
                "verificationMethod": [{{
                    "id": "{did}#atproto_kem",
                    "type": "Multikey",
                    "controller": "{did}",
                    "publicKeyMultibase": "{}"
                }}]
            }}"#,
            k256.public_key().multibase()
        );
        let doc: DidDocument = serde_json::from_str(&json).unwrap();
        let id = Identity::from_document(doc).unwrap();
        assert!(matches!(
            id.kem_key(),
            Err(IdentityError::InvalidDocument(_))
        ));
    }

    #[test]
    fn foreign_controller_rejected_and_first_match_precedence() {
        use crate::crypto::{P256SigningKey, SigningKey};

        let first = P256SigningKey::generate();
        let second = P256SigningKey::generate();
        let foreign = P256SigningKey::generate();
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";

        let json = format!(
            r##"{{
                "id": "{did}",
                "verificationMethod": [
                    {{
                        "id": "#atproto_kem",
                        "type": "Multikey",
                        "controller": "did:plc:attacker0000000000000000",
                        "publicKeyMultibase": "{}"
                    }},
                    {{
                        "id": "{did}#atproto_kem",
                        "type": "Multikey",
                        "controller": "{did}",
                        "publicKeyMultibase": "{}"
                    }},
                    {{
                        "id": "#atproto_kem",
                        "type": "Multikey",
                        "controller": "{did}",
                        "publicKeyMultibase": "{}"
                    }}
                ],
                "service": [
                    {{
                        "id": "#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": "https://first.example.com"
                    }},
                    {{
                        "id": "{did}#atproto_pds",
                        "type": "AtprotoPersonalDataServer",
                        "serviceEndpoint": "https://second.example.com"
                    }}
                ]
            }}"##,
            foreign.public_key().multibase(),
            first.public_key().multibase(),
            second.public_key().multibase(),
        );
        let doc: DidDocument = serde_json::from_str(&json).unwrap();
        let id = Identity::from_document(doc).unwrap();
        // Foreign controller skipped; first valid entry wins over second.
        assert_eq!(&id.kem_key().unwrap(), first.p256_public_key());
        assert_eq!(
            id.service_endpoint("atproto_pds"),
            Some("https://first.example.com")
        );
        assert_eq!(
            id.service_endpoint("#atproto_pds"),
            Some("https://first.example.com")
        );
    }

    #[test]
    fn legacy_k256_did_document_interop() {
        // From @atproto/identity tests/did-document.test.ts
        let doc_json = r##"{
            "id": "did:plc:yk4dd2qkboz2yv6tpubpc6co",
            "alsoKnownAs": ["at://dholms.xyz"],
            "verificationMethod": [{
                "id": "#atproto",
                "type": "EcdsaSecp256k1VerificationKey2019",
                "controller": "did:plc:yk4dd2qkboz2yv6tpubpc6co",
                "publicKeyMultibase": "zQYEBzXeuTM9UR3rfvNag6L3RNAs5pQZyYPsomTsgQhsxLdEgCrPTLgFna8yqCnxPpNT7DBk6Ym3dgPKNu86vt9GR"
            }],
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": "https://bsky.social"
            }]
        }"##;
        let doc: DidDocument = serde_json::from_str(doc_json).unwrap();
        let id = Identity::from_document(doc).unwrap();
        assert_eq!(
            id.signing_key().unwrap().did_key(),
            "did:key:zQ3shXjHeiBuRCKmM36cuYnm7YEMzhGnCmCyW92sRJ9pribSF"
        );
    }

    #[test]
    fn controller_array_and_bad_first_key_shadowing() {
        use crate::crypto::{P256SigningKey, SigningKey};

        let sk = P256SigningKey::generate();
        let mb = sk.public_key().multibase();
        let did = "did:plc:z72i7hdynmk6r22z27h6tvur";

        let json = format!(
            r##"{{
                "id": "{did}",
                "verificationMethod": [
                    {{
                        "id": "#atproto",
                        "type": "Multikey",
                        "controller": ["did:plc:other0000000000000000000"],
                        "publicKeyMultibase": "{mb}"
                    }},
                    {{
                        "id": "#atproto_kem",
                        "type": "Multikey",
                        "controller": ["did:plc:other0000000000000000000", "{did}"],
                        "publicKeyMultibase": "{mb}"
                    }}
                ]
            }}"##
        );
        let doc: DidDocument = serde_json::from_str(&json).unwrap();
        let id = Identity::from_document(doc).unwrap();
        assert!(id.signing_key().is_none());
        assert_eq!(&id.kem_key().unwrap(), sk.p256_public_key());

        let json_shadow = format!(
            r##"{{
                "id": "{did}",
                "verificationMethod": [
                    {{
                        "id": "#atproto",
                        "type": "UnknownKeyType2099",
                        "controller": "{did}",
                        "publicKeyMultibase": "{mb}"
                    }},
                    {{
                        "id": "#atproto",
                        "type": "Multikey",
                        "controller": "{did}",
                        "publicKeyMultibase": "{mb}"
                    }}
                ]
            }}"##
        );
        let doc: DidDocument = serde_json::from_str(&json_shadow).unwrap();
        let id = Identity::from_document(doc).unwrap();
        assert!(id.signing_key().is_none());
        assert!(matches!(
            id.kem_key(),
            Err(IdentityError::InvalidDocument(_))
        ));
    }
}
