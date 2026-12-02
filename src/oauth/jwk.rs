use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{AffinePoint, EncodedPoint};

use crate::crypto::{K256VerifyingKey, P256VerifyingKey, VerifyingKey};
use crate::oauth::OAuthError;
use crate::oauth::pkce::{base64url_decode, base64url_encode};

/// A public EC key (`P-256` or `secp256k1`) used in a confidential client's JWKS.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EcPublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
    #[serde(rename = "kid", skip_serializing_if = "String::is_empty", default)]
    pub key_id: String,
}

/// Public keys advertised by a confidential OAuth client.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct JwkSet {
    pub keys: Vec<EcPublicJwk>,
}

impl EcPublicJwk {
    pub(crate) fn from_compressed(
        compressed_bytes: &[u8; 33],
        key_id: &str,
    ) -> Result<Self, OAuthError> {
        let value = p256_public_jwk(compressed_bytes)?;
        let mut key: Self = serde_json::from_value(value)?;
        key.key_id = key_id.to_string();
        Ok(key)
    }

    pub(crate) fn validate(&self) -> Result<(), OAuthError> {
        let invalid =
            |reason: &str| OAuthError::InvalidMetadata(format!("public JWK in jwks {reason}"));
        if self.key_id.is_empty() {
            return Err(invalid("requires kid"));
        }
        if self.kty != "EC" || self.crv != "P-256" {
            return Err(invalid("must be an EC P-256 key"));
        }
        let x = base64url_decode(&self.x).map_err(|_| invalid("has invalid x coordinate"))?;
        let y = base64url_decode(&self.y).map_err(|_| invalid("has invalid y coordinate"))?;
        if x.len() != 32 {
            return Err(invalid("has invalid x coordinate"));
        }
        if y.len() != 32 {
            return Err(invalid("has invalid y coordinate"));
        }
        let mut point = Vec::with_capacity(65);
        point.push(4);
        point.extend_from_slice(&x);
        point.extend_from_slice(&y);
        let encoded =
            EncodedPoint::from_bytes(&point).map_err(|_| invalid("is not a P-256 point"))?;
        let valid: Option<AffinePoint> = AffinePoint::from_encoded_point(&encoded).into();
        if valid.is_none() {
            return Err(invalid("is not a P-256 point"));
        }
        Ok(())
    }

    /// Parse this public EC JWK (`P-256` or `secp256k1`) into a verifying key.
    pub fn to_verifying_key(&self) -> Result<Box<dyn VerifyingKey>, OAuthError> {
        if self.kty != "EC" {
            return Err(OAuthError::Crypto(format!(
                "unsupported JWK kty: {:?} (expected \"EC\")",
                self.kty
            )));
        }
        let x = base64url_decode(&self.x)
            .map_err(|e| OAuthError::Crypto(format!("invalid JWK x coordinate: {e}")))?;
        let y = base64url_decode(&self.y)
            .map_err(|e| OAuthError::Crypto(format!("invalid JWK y coordinate: {e}")))?;
        if x.len() != 32 || y.len() != 32 {
            return Err(OAuthError::Crypto(
                "JWK x and y coordinates must each be 32 bytes".to_string(),
            ));
        }
        let mut uncompressed = [0u8; 65];
        uncompressed[0] = 0x04;
        uncompressed[1..33].copy_from_slice(&x);
        uncompressed[33..65].copy_from_slice(&y);

        match self.crv.as_str() {
            "P-256" => {
                let vk = P256VerifyingKey::from_uncompressed_bytes(&uncompressed)
                    .map_err(|e| OAuthError::Crypto(format!("invalid P-256 JWK point: {e}")))?;
                Ok(Box::new(vk))
            }
            "secp256k1" => {
                let vk = K256VerifyingKey::from_sec1_bytes(&uncompressed)
                    .map_err(|e| OAuthError::Crypto(format!("invalid secp256k1 JWK point: {e}")))?;
                Ok(Box::new(vk))
            }
            other => Err(OAuthError::Crypto(format!(
                "unsupported EC JWK curve: {other:?}"
            ))),
        }
    }
}

impl JwkSet {
    /// Select a key from the JWKS by optional `kid` and decode it into a verifying key.
    ///
    /// - When `kid` is `Some(k)`, matches the unique key with `key_id == k`.
    /// - When `kid` is `None`, succeeds only if the JWKS contains exactly one key.
    pub fn select_key(&self, kid: Option<&str>) -> Result<Box<dyn VerifyingKey>, OAuthError> {
        let jwk = match kid {
            Some("") => {
                return Err(OAuthError::Crypto("JWK kid must not be empty".to_string()));
            }
            Some(k) => {
                let mut matches = self.keys.iter().filter(|j| j.key_id == k);
                let first = matches
                    .next()
                    .ok_or_else(|| OAuthError::Crypto(format!("no JWK found with kid {k:?}")))?;
                if matches.next().is_some() {
                    return Err(OAuthError::Crypto(format!(
                        "multiple JWKs found with duplicate kid {k:?}"
                    )));
                }
                first
            }
            None => {
                if self.keys.len() != 1 {
                    return Err(OAuthError::Crypto(format!(
                        "kid omitted but JWKS has {} keys (expected 1)",
                        self.keys.len()
                    )));
                }
                &self.keys[0]
            }
        };
        jwk.to_verifying_key()
    }
}

/// Converts a SEC1-compressed P-256 public key (33 bytes) to a JWK JSON object.
///
/// The returned value has `kty`, `crv`, `x`, and `y` fields suitable for
/// use in DPoP headers and client metadata.
pub fn p256_public_jwk(compressed_bytes: &[u8; 33]) -> Result<serde_json::Value, OAuthError> {
    crate::crypto::require_compressed(compressed_bytes)
        .map_err(|e| OAuthError::Crypto(format!("invalid SEC1 point: {e}")))?;
    let encoded = EncodedPoint::from_bytes(compressed_bytes)
        .map_err(|e| OAuthError::Crypto(format!("invalid SEC1 point: {e}")))?;

    let point: AffinePoint = Option::from(AffinePoint::from_encoded_point(&encoded))
        .ok_or_else(|| OAuthError::Crypto("failed to decompress P-256 point".to_string()))?;

    let uncompressed = point.to_encoded_point(false);
    let x_bytes = uncompressed
        .x()
        .ok_or_else(|| OAuthError::Crypto("missing x coordinate".to_string()))?;
    let y_bytes = uncompressed
        .y()
        .ok_or_else(|| OAuthError::Crypto("missing y coordinate".to_string()))?;

    Ok(serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": base64url_encode(x_bytes),
        "y": base64url_encode(y_bytes),
    }))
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
    use crate::crypto::{P256SigningKey, SigningKey};
    use crate::oauth::pkce::base64url_decode;

    #[test]
    fn jwk_has_correct_fields() {
        let sk = P256SigningKey::generate();
        let pub_bytes = sk.public_key().to_bytes();
        let jwk = p256_public_jwk(&pub_bytes).unwrap();

        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");

        let x = jwk["x"].as_str().unwrap();
        let y = jwk["y"].as_str().unwrap();

        // 32 bytes base64url-encoded = 43 characters
        assert_eq!(x.len(), 43);
        assert_eq!(y.len(), 43);
    }

    #[test]
    fn jwk_rejects_keys_without_a_compressed_tag() {
        // Regression: 0x05 ("compact") was read as the even-y point.
        let mut bytes = P256SigningKey::generate().public_key().to_bytes();
        for tag in [0x00, 0x04, 0x05, 0xff] {
            bytes[0] = tag;
            assert!(p256_public_jwk(&bytes).is_err(), "tag {tag:#04x}");
        }
    }

    #[test]
    fn jwk_coordinates_roundtrip() {
        let sk = P256SigningKey::generate();
        let pub_bytes = sk.public_key().to_bytes();
        let jwk = p256_public_jwk(&pub_bytes).unwrap();

        let x_bytes = base64url_decode(jwk["x"].as_str().unwrap()).unwrap();
        let y_bytes = base64url_decode(jwk["y"].as_str().unwrap()).unwrap();

        // Reconstruct the uncompressed point: 0x04 || x || y
        let mut uncompressed = vec![0x04u8];
        uncompressed.extend_from_slice(&x_bytes);
        uncompressed.extend_from_slice(&y_bytes);

        let point = EncodedPoint::from_bytes(&uncompressed).unwrap();
        let compressed = point.compress();
        let mut result = [0u8; 33];
        result.copy_from_slice(compressed.as_bytes());

        assert_eq!(result, pub_bytes);
    }

    #[test]
    fn client_jwk_rejects_malformed_and_off_curve_points() {
        let key = P256SigningKey::generate();
        let other = P256SigningKey::generate();
        let jwk = EcPublicJwk::from_compressed(&key.public_key().to_bytes(), "key-1").unwrap();
        assert!(jwk.validate().is_ok());
        let no_kid = EcPublicJwk {
            key_id: String::new(),
            ..jwk.clone()
        };
        assert!(no_kid.validate().is_err());
        let malformed = EcPublicJwk {
            x: "not-base64".into(),
            ..jwk.clone()
        };
        assert!(malformed.validate().is_err());
        let other_jwk =
            EcPublicJwk::from_compressed(&other.public_key().to_bytes(), "key-2").unwrap();
        let off_curve = EcPublicJwk {
            y: other_jwk.y,
            ..jwk
        };
        assert!(off_curve.validate().is_err());
    }

    #[test]
    fn jwk_to_verifying_key_p256_and_k256_and_select_key() {
        use crate::crypto::K256SigningKey;
        use k256::elliptic_curve::sec1::ToEncodedPoint as _;

        let p256_sk = P256SigningKey::generate();
        let p256_jwk =
            EcPublicJwk::from_compressed(&p256_sk.public_key().to_bytes(), "p256-1").unwrap();

        let k256_sk = K256SigningKey::generate();
        let k256_compressed = k256_sk.public_key().to_bytes();
        let k256_ep = k256::EncodedPoint::from_bytes(k256_compressed).unwrap();
        let k256_pk = k256::PublicKey::from_sec1_bytes(k256_ep.as_bytes()).unwrap();
        let k256_uncomp = k256_pk.to_encoded_point(false);
        let k256_jwk = EcPublicJwk {
            kty: "EC".into(),
            crv: "secp256k1".into(),
            x: base64url_encode(k256_uncomp.x().unwrap()),
            y: base64url_encode(k256_uncomp.y().unwrap()),
            key_id: "k256-1".into(),
        };

        let vk_p = p256_jwk.to_verifying_key().unwrap();
        assert_eq!(vk_p.did_key(), p256_sk.public_key().did_key());
        let vk_k = k256_jwk.to_verifying_key().unwrap();
        assert_eq!(vk_k.did_key(), k256_sk.public_key().did_key());

        let set = JwkSet {
            keys: vec![p256_jwk.clone(), k256_jwk],
        };
        assert_eq!(
            set.select_key(Some("p256-1")).unwrap().did_key(),
            p256_sk.public_key().did_key()
        );
        assert_eq!(
            set.select_key(Some("k256-1")).unwrap().did_key(),
            k256_sk.public_key().did_key()
        );
        // Omitted kid on multi-key set fails; succeeds on 1-key set.
        assert!(set.select_key(None).is_err());
        assert!(set.select_key(Some("")).is_err());
        assert!(set.select_key(Some("missing")).is_err());

        // Duplicate kid and empty set are rejected.
        let dup_set = JwkSet {
            keys: vec![p256_jwk.clone(), p256_jwk.clone()],
        };
        assert!(dup_set.select_key(Some("p256-1")).is_err());
        assert!(JwkSet::default().select_key(None).is_err());

        // Unknown kty, unknown crv, wrong coordinate length, and off-curve point rejected.
        assert!(
            EcPublicJwk {
                kty: "RSA".into(),
                ..p256_jwk.clone()
            }
            .to_verifying_key()
            .is_err()
        );
        assert!(
            EcPublicJwk {
                crv: "P-384".into(),
                ..p256_jwk.clone()
            }
            .to_verifying_key()
            .is_err()
        );
        assert!(
            EcPublicJwk {
                x: base64url_encode(&[0u8; 16]),
                ..p256_jwk.clone()
            }
            .to_verifying_key()
            .is_err()
        );
        assert!(
            EcPublicJwk {
                x: base64url_encode(&[0u8; 32]),
                y: base64url_encode(&[0u8; 32]),
                ..p256_jwk.clone()
            }
            .to_verifying_key()
            .is_err()
        );

        let single = JwkSet {
            keys: vec![p256_jwk],
        };
        assert_eq!(
            single.select_key(None).unwrap().did_key(),
            p256_sk.public_key().did_key()
        );
    }
}
