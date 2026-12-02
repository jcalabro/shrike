use crate::crypto::{
    CryptoError, VerifyingKey, k256_impl::K256VerifyingKey, p256_impl::P256VerifyingKey,
};

/// Parse a `did:key:z...` string and return the appropriate [`VerifyingKey`]
/// based on the multicodec prefix.
///
/// Supports P-256 (`0x1200`, varint `[0x80, 0x24]`) and K-256/secp256k1
/// (`0xe7`, varint `[0xe7, 0x01]`).
pub fn parse_did_key(s: &str) -> Result<Box<dyn VerifyingKey>, CryptoError> {
    let rest = s
        .strip_prefix("did:key:")
        .ok_or_else(|| CryptoError::InvalidKey("not a did:key".into()))?;
    parse_multibase_key(rest)
}

/// Parse a `z`-prefixed base58btc multibase public key (with multicodec prefix)
/// into a [`VerifyingKey`].
pub fn parse_multibase_key(multibase: &str) -> Result<Box<dyn VerifyingKey>, CryptoError> {
    let rest = multibase
        .strip_prefix('z')
        .ok_or_else(|| CryptoError::InvalidKey("multibase key must start with 'z'".into()))?;

    let bytes = bs58::decode(rest)
        .into_vec()
        .map_err(|e| CryptoError::InvalidKey(format!("base58 decode: {e}")))?;

    if bytes.len() < 2 {
        return Err(CryptoError::InvalidKey("too short".into()));
    }

    // P-256: multicodec prefix [0x80, 0x24]
    if bytes.starts_with(&[0x80, 0x24]) {
        let key_bytes = &bytes[2..];
        if key_bytes.len() != 33 {
            return Err(CryptoError::InvalidKey("wrong key length".into()));
        }
        let mut arr = [0u8; 33];
        arr.copy_from_slice(key_bytes);
        Ok(Box::new(P256VerifyingKey::from_bytes(&arr)?))
    }
    // K-256: multicodec prefix [0xe7, 0x01]
    else if bytes.starts_with(&[0xe7, 0x01]) {
        let key_bytes = &bytes[2..];
        if key_bytes.len() != 33 {
            return Err(CryptoError::InvalidKey("wrong key length".into()));
        }
        let mut arr = [0u8; 33];
        arr.copy_from_slice(key_bytes);
        Ok(Box::new(K256VerifyingKey::from_bytes(&arr)?))
    } else {
        Err(CryptoError::InvalidKey("unsupported multicodec".into()))
    }
}

/// Parse a P-256 `did:key:z...` string into a [`P256VerifyingKey`].
///
/// Rejects K-256 and any other key types.
pub fn parse_p256_did_key(did_key: &str) -> Result<P256VerifyingKey, CryptoError> {
    let rest = did_key
        .strip_prefix("did:key:z")
        .ok_or_else(|| CryptoError::InvalidKey("not a did:key".into()))?;

    let bytes = bs58::decode(rest)
        .into_vec()
        .map_err(|e| CryptoError::InvalidKey(format!("base58 decode: {e}")))?;

    if bytes.len() != 35 || !bytes.starts_with(&[0x80, 0x24]) {
        return Err(CryptoError::InvalidKey(
            "expected P-256 did:key (multicodec 0x1200 + 33-byte compressed key)".into(),
        ));
    }

    let mut arr = [0u8; 33];
    arr.copy_from_slice(&bytes[2..]);
    P256VerifyingKey::from_bytes(&arr)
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
    use crate::crypto::{SigningKey, k256_impl::K256SigningKey, p256_impl::P256SigningKey};

    #[test]
    fn k256_generate_sign_verify() {
        let sk = K256SigningKey::generate();
        let sig = sk.sign(b"test").unwrap();
        sk.public_key().verify(b"test", &sig).unwrap();
    }

    #[test]
    fn k256_did_key_roundtrip() {
        let sk = K256SigningKey::generate();
        let did_key_str = sk.public_key().did_key();
        assert!(did_key_str.starts_with("did:key:z"));
        let parsed = parse_did_key(&did_key_str).unwrap();
        assert_eq!(sk.public_key().to_bytes(), parsed.to_bytes());
    }

    #[test]
    fn p256_did_key_roundtrip_via_parse() {
        let sk = P256SigningKey::generate();
        let did_key_str = sk.public_key().did_key();
        let parsed = parse_did_key(&did_key_str).unwrap();
        assert_eq!(sk.public_key().to_bytes(), parsed.to_bytes());
        // Verify signature still works through parsed key
        let sig = sk.sign(b"roundtrip").unwrap();
        parsed.verify(b"roundtrip", &sig).unwrap();
    }

    #[test]
    fn cross_curve_cannot_verify() {
        let p256 = P256SigningKey::generate();
        let k256 = K256SigningKey::generate();
        let sig = p256.sign(b"test").unwrap();
        assert!(k256.public_key().verify(b"test", &sig).is_err());
    }

    #[test]
    fn parse_did_key_detects_curve() {
        let p = P256SigningKey::generate();
        let k = K256SigningKey::generate();
        let p_parsed = parse_did_key(&p.public_key().did_key()).unwrap();
        let k_parsed = parse_did_key(&k.public_key().did_key()).unwrap();
        let sig_p = p.sign(b"test").unwrap();
        let sig_k = k.sign(b"test").unwrap();
        p_parsed.verify(b"test", &sig_p).unwrap();
        k_parsed.verify(b"test", &sig_k).unwrap();
    }

    /// Regression: the `sec1` decoders also take the 0x05 "compact" tag, which
    /// gave every even-y key a second did:key and decoded odd-y keys as a
    /// different key. Only 0x02 and 0x03 are compressed points.
    #[test]
    fn rejects_keys_without_a_compressed_tag() {
        let mut parities = std::collections::HashSet::new();
        for seed in 1..=8 {
            let keys: [Box<dyn SigningKey>; 2] = [
                Box::new(P256SigningKey::from_bytes(&[seed; 32]).unwrap()),
                Box::new(K256SigningKey::from_bytes(&[seed; 32]).unwrap()),
            ];
            for sk in keys {
                let pk = sk.public_key();
                let canonical = pk.to_bytes();
                parities.insert((pk.jwt_alg(), canonical[0]));
                let multikey = bs58::decode(&pk.multibase()[1..]).into_vec().unwrap();
                for tag in (0..=255).filter(|t| !matches!(t, 0x02 | 0x03)) {
                    let mut bytes = canonical;
                    bytes[0] = tag;
                    let parsed = match pk.jwt_alg() {
                        "ES256" => P256VerifyingKey::from_bytes(&bytes).map(drop),
                        _ => K256VerifyingKey::from_bytes(&bytes).map(drop),
                    };
                    assert!(
                        matches!(parsed, Err(CryptoError::InvalidKey(_))),
                        "{} tag {tag:#04x}",
                        pk.jwt_alg()
                    );
                    let did = [&multikey[..2], &bytes].concat();
                    let did = format!("did:key:z{}", bs58::encode(did).into_string());
                    assert!(parse_did_key(&did).is_err(), "{did}");
                }
                let sig = sk.sign(b"tag").unwrap();
                parse_did_key(&pk.did_key())
                    .unwrap()
                    .verify(b"tag", &sig)
                    .unwrap();
            }
        }
        assert_eq!(
            parities.len(),
            4,
            "both parities on both curves: {parities:?}"
        );
    }

    #[test]
    fn parse_did_key_invalid_prefix() {
        assert!(parse_did_key("did:key:invalid").is_err());
        assert!(parse_did_key("not-a-did-key").is_err());
    }

    #[test]
    fn parse_did_key_wrong_multicodec() {
        // Valid base58 but wrong multicodec prefix
        assert!(parse_did_key("did:key:z111111111").is_err());
    }

    #[test]
    fn parse_did_key_empty_after_prefix() {
        assert!(parse_did_key("did:key:z").is_err());
    }

    #[test]
    fn parse_did_key_truncated_key_bytes() {
        // Valid multicodec prefix but truncated key material
        let sk = P256SigningKey::generate();
        let full_did = sk.public_key().did_key();
        // Truncate: take first 20 chars (not enough for full key)
        let truncated = &full_did[..20];
        assert!(parse_did_key(truncated).is_err());
    }

    #[test]
    fn parse_did_key_rejects_lowercase_prefix() {
        // "did:KEY:z..." should fail (case-sensitive prefix)
        assert!(parse_did_key("did:KEY:z111111111").is_err());
    }

    #[test]
    fn sign_verify_empty_message() {
        // Edge case: signing an empty message
        let sk = P256SigningKey::generate();
        let sig = sk.sign(b"").unwrap();
        sk.public_key().verify(b"", &sig).unwrap();

        let sk2 = K256SigningKey::generate();
        let sig2 = sk2.sign(b"").unwrap();
        sk2.public_key().verify(b"", &sig2).unwrap();
    }

    #[test]
    fn sign_verify_large_message() {
        // Edge case: 1MB message
        let data = vec![0xABu8; 1_048_576];
        let sk = P256SigningKey::generate();
        let sig = sk.sign(&data).unwrap();
        sk.public_key().verify(&data, &sig).unwrap();
    }

    #[test]
    fn debug_does_not_leak_private_key() {
        let sk = P256SigningKey::generate();
        let debug_str = format!("{sk:?}");
        // Debug should identify the type
        assert!(
            debug_str.contains("P256SigningKey"),
            "Debug should identify the type: {debug_str}"
        );
        // Debug should use finish_non_exhaustive (..) to indicate hidden fields
        assert!(
            debug_str.contains(".."),
            "Debug should use finish_non_exhaustive to hide private key: {debug_str}"
        );
        // The inner p256 SigningKey uses "SecretKey" or "SigningKey" — neither should appear
        assert!(
            !debug_str.contains("SecretKey"),
            "Debug must not expose secret key: {debug_str}"
        );
    }

    #[test]
    fn signature_debug_does_not_leak_bytes() {
        let sk = P256SigningKey::generate();
        let sig = sk.sign(b"test").unwrap();
        let debug_str = format!("{sig:?}");
        assert!(
            debug_str.contains("64 bytes"),
            "Signature debug should be redacted: {debug_str}"
        );
    }

    #[test]
    fn parse_p256_did_key_accepts_p256_and_rejects_k256() {
        let p = P256SigningKey::generate();
        let k = K256SigningKey::generate();
        let parsed = parse_p256_did_key(&p.public_key().did_key()).unwrap();
        assert_eq!(&parsed, p.p256_public_key());
        assert!(parse_p256_did_key(&k.public_key().did_key()).is_err());
        assert!(parse_p256_did_key("not-a-did-key").is_err());

        let mb_p = parse_multibase_key(&p.public_key().multibase()).unwrap();
        assert_eq!(mb_p.to_bytes(), p.public_key().to_bytes());
        let mb_k = parse_multibase_key(&k.public_key().multibase()).unwrap();
        assert_eq!(mb_k.to_bytes(), k.public_key().to_bytes());

        // Error cases for parse_p256_did_key and K-256 65-byte uncompressed SEC1.
        assert!(parse_p256_did_key("did:key:z!!!").is_err());
        assert!(parse_p256_did_key("did:key:z1111").is_err());
        let k_sk = k256::ecdsa::SigningKey::from_bytes(&k.to_bytes().into()).unwrap();
        let k_uncomp = k_sk.verifying_key().to_encoded_point(false);
        let k_parsed = K256VerifyingKey::from_sec1_bytes(k_uncomp.as_bytes()).unwrap();
        assert_eq!(k_parsed.to_bytes(), k.public_key().to_bytes());
        let mut k_hybrid = k_uncomp.as_bytes().to_vec();
        k_hybrid[0] = 0x06;
        assert!(K256VerifyingKey::from_sec1_bytes(&k_hybrid).is_err());
    }
}
