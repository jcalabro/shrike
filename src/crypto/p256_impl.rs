use p256::ecdsa::{
    Signature as P256Sig, SigningKey as InnerSigningKey, VerifyingKey as InnerVerifyingKey,
    signature::hazmat::{PrehashSigner, PrehashVerifier},
};
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::crypto::{CryptoError, Signature, SigningKey, VerifyingKey, require_compressed};

// Static assertion: InnerSigningKey zeroizes on drop. If the p256 crate
// ever removes this, this line will fail to compile.
const _: () = {
    fn _assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    fn _check() {
        _assert_zeroize_on_drop::<InnerSigningKey>();
    }
};

// P-256 multicodec prefix: varint encoding of 0x1200
const P256_MULTICODEC_PREFIX: [u8; 2] = [0x80, 0x24];

/// NIST P-256 (secp256r1) signing key. Zeroizes private key material on drop.
pub struct P256SigningKey {
    inner: InnerSigningKey,
    verifying: P256VerifyingKey,
}

impl std::fmt::Debug for P256SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P256SigningKey")
            .field("public_key", &self.verifying)
            .finish_non_exhaustive()
    }
}

/// NIST P-256 (secp256r1) public key for signature verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P256VerifyingKey {
    inner: InnerVerifyingKey,
}

impl P256SigningKey {
    /// Generate a random P-256 signing key.
    pub fn generate() -> Self {
        let inner = InnerSigningKey::random(&mut OsRng);
        let verifying = P256VerifyingKey {
            inner: *inner.verifying_key(),
        };
        Self { inner, verifying }
    }

    /// Construct from raw 32-byte private key scalar bytes.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let inner = InnerSigningKey::from_bytes(bytes.into())
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        let verifying = P256VerifyingKey {
            inner: *inner.verifying_key(),
        };
        Ok(Self { inner, verifying })
    }

    /// Export raw 32-byte private key scalar bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.inner.to_bytes().into()
    }

    /// Return the typed P-256 verifying (public) key.
    pub fn p256_public_key(&self) -> &P256VerifyingKey {
        &self.verifying
    }

    /// Perform P-256 ECDH with a peer's verifying key, returning the 32-byte
    /// shared x-coordinate wrapped in [`Zeroizing`].
    #[allow(dead_code)]
    pub(crate) fn ecdh_diffie_hellman(
        &self,
        peer: &P256VerifyingKey,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let peer_pk = peer.to_ecdh_public_key()?;
        let shared =
            p256::ecdh::diffie_hellman(self.inner.as_nonzero_scalar(), peer_pk.as_affine());
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(shared.raw_secret_bytes());
        Ok(out)
    }
}

impl SigningKey for P256SigningKey {
    fn public_key(&self) -> &dyn VerifyingKey {
        &self.verifying
    }

    fn sign(&self, content: &[u8]) -> Result<Signature, CryptoError> {
        // SHA-256 hash the content, then sign the prehashed digest
        let digest = Sha256::digest(content);
        let (sig, _): (P256Sig, _) = self
            .inner
            .sign_prehash(&digest)
            .map_err(|e| CryptoError::SigningFailed(e.to_string()))?;
        let sig = sig.normalize_s().unwrap_or(sig); // normalize to low-S if needed
        // Convert to compact 64-byte [R || S]
        let bytes: [u8; 64] = sig.to_bytes().into();
        Ok(Signature::from_bytes(bytes))
    }
}

impl P256VerifyingKey {
    /// Construct from a 33-byte SEC1 compressed public key.
    pub fn from_bytes(bytes: &[u8; 33]) -> Result<Self, CryptoError> {
        require_compressed(bytes)?;
        let inner = InnerVerifyingKey::from_sec1_bytes(bytes)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Construct from a 65-byte SEC1 uncompressed public key (`0x04 || X || Y`).
    pub fn from_uncompressed_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 65 || bytes[0] != 0x04 {
            return Err(CryptoError::InvalidKey(
                "not a 65-byte uncompressed SEC1 P-256 point".into(),
            ));
        }
        let inner = InnerVerifyingKey::from_sec1_bytes(bytes)
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))?;
        Ok(Self { inner })
    }

    /// Construct from either a 33-byte compressed (`0x02`/`0x03`) or 65-byte
    /// uncompressed (`0x04`) SEC1 P-256 point. Rejects compact (`0x05`) and
    /// other encodings.
    pub fn from_sec1_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        match bytes.len() {
            33 => {
                let mut arr = [0u8; 33];
                arr.copy_from_slice(bytes);
                Self::from_bytes(&arr)
            }
            65 => Self::from_uncompressed_bytes(bytes),
            _ => Err(CryptoError::InvalidKey(format!(
                "invalid SEC1 P-256 point length: {} (expected 33 or 65)",
                bytes.len()
            ))),
        }
    }

    /// Serialize as a 65-byte SEC1 uncompressed public key (`0x04 || X || Y`).
    pub fn to_uncompressed_bytes(&self) -> [u8; 65] {
        let point = self.inner.to_encoded_point(false);
        let mut out = [0u8; 65];
        out.copy_from_slice(point.as_bytes());
        out
    }

    /// Convert to a `p256::PublicKey` for ECDH key agreement.
    pub(crate) fn to_ecdh_public_key(&self) -> Result<p256::PublicKey, CryptoError> {
        p256::PublicKey::from_sec1_bytes(&self.to_uncompressed_bytes())
            .map_err(|e| CryptoError::InvalidKey(e.to_string()))
    }
}

impl VerifyingKey for P256VerifyingKey {
    fn to_bytes(&self) -> [u8; 33] {
        let point = self.inner.to_encoded_point(true);
        let bytes = point.as_bytes();
        let mut out = [0u8; 33];
        out.copy_from_slice(bytes);
        out
    }

    fn verify(&self, content: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        use p256::elliptic_curve::scalar::IsHigh;

        let digest = Sha256::digest(content);
        let p256_sig = P256Sig::from_bytes(sig.as_bytes().into())
            .map_err(|e| CryptoError::InvalidSignature(e.to_string()))?;
        // atproto requires the low-S signature variant on both curves. The
        // p256 crate's verify_prehash does NOT reject high-S, so a malleable
        // (high-S) signature would otherwise verify. Reject it explicitly.
        if bool::from(p256_sig.s().is_high()) {
            return Err(CryptoError::InvalidSignature(
                "high-S signature rejected (atproto requires low-S)".into(),
            ));
        }
        self.inner
            .verify_prehash(&digest, &p256_sig)
            .map_err(|e| CryptoError::InvalidSignature(e.to_string()))
    }

    fn verify_malleable(&self, content: &[u8], sig: &Signature) -> Result<(), CryptoError> {
        let digest = Sha256::digest(content);
        let sig = P256Sig::from_bytes(sig.as_bytes().into())
            .map_err(|e| CryptoError::InvalidSignature(e.to_string()))?;
        // (r, s) verifies iff (r, n - s) does, so check the low-S form.
        let sig = sig.normalize_s().unwrap_or(sig);
        self.inner
            .verify_prehash(&digest, &sig)
            .map_err(|e| CryptoError::InvalidSignature(e.to_string()))
    }

    fn jwt_alg(&self) -> &'static str {
        "ES256"
    }

    fn did_key(&self) -> String {
        let mb = self.multibase();
        format!("did:key:{}", mb)
    }

    fn multibase(&self) -> String {
        let compressed = self.to_bytes();
        let mut payload = Vec::with_capacity(2 + 33);
        payload.extend_from_slice(&P256_MULTICODEC_PREFIX);
        payload.extend_from_slice(&compressed);
        format!("z{}", bs58::encode(&payload).into_string())
    }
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
    fn p256_generate_sign_verify() {
        let sk = P256SigningKey::generate();
        let msg = b"hello world";
        let sig = sk.sign(msg).unwrap();
        assert_eq!(sig.as_bytes().len(), 64);
        sk.public_key().verify(msg, &sig).unwrap();
    }

    #[test]
    fn p256_verify_wrong_data() {
        let sk = P256SigningKey::generate();
        let sig = sk.sign(b"hello").unwrap();
        assert!(sk.public_key().verify(b"world", &sig).is_err());
    }

    #[test]
    fn p256_compressed_bytes_roundtrip() {
        let sk = P256SigningKey::generate();
        let pk = sk.public_key();
        let bytes = pk.to_bytes();
        assert_eq!(bytes.len(), 33);
        let parsed = P256VerifyingKey::from_bytes(&bytes).unwrap();
        assert_eq!(pk.to_bytes(), parsed.to_bytes());
    }

    #[test]
    fn p256_did_key_format() {
        let sk = P256SigningKey::generate();
        let did_key = sk.public_key().did_key();
        assert!(did_key.starts_with("did:key:z"));
    }

    #[test]
    fn p256_private_key_roundtrip() {
        let sk = P256SigningKey::generate();
        let bytes = sk.to_bytes();
        let restored = P256SigningKey::from_bytes(&bytes).unwrap();
        let sig = restored.sign(b"test").unwrap();
        sk.public_key().verify(b"test", &sig).unwrap();
    }

    #[test]
    fn p256_sign_is_deterministic_structure() {
        // Multiple signatures should all be 64 bytes and verifiable
        let sk = P256SigningKey::generate();
        for _ in 0..10 {
            let sig = sk.sign(b"test").unwrap();
            assert_eq!(sig.as_bytes().len(), 64);
            sk.public_key().verify(b"test", &sig).unwrap();
        }
    }

    /// Signing is RFC 6979 over SHA-256 (RFC 6979 A.2.5), normalized to
    /// low-S. A wrong nonce would still verify, so only known answers catch
    /// a broken hash backend.
    #[test]
    fn p256_sign_matches_rfc6979_vectors() {
        let key = data_encoding::HEXLOWER
            .decode(b"c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
            .unwrap();
        let sk = P256SigningKey::from_bytes(&key.try_into().unwrap()).unwrap();
        let cases: [(&[u8], &str); 2] = [
            // The RFC's s is high: this is n - s.
            (
                b"sample",
                "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
                 0834e36ad29a83bf2bc9385e491d6099c8fdf9d1ed67aa7ea5f51f93782857a9",
            ),
            (
                b"test",
                "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367\
                 019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083",
            ),
        ];
        for (msg, want) in cases {
            let sig = sk.sign(msg).unwrap();
            assert_eq!(data_encoding::HEXLOWER.encode(sig.as_bytes()), want);
        }
    }

    #[test]
    fn p256_multibase_format() {
        let sk = P256SigningKey::generate();
        let mb = sk.public_key().multibase();
        assert!(mb.starts_with('z'));
    }

    #[test]
    fn p256_low_s_enforcement() {
        let sk = P256SigningKey::generate();
        for _ in 0..50 {
            let sig = sk.sign(b"test low-s").unwrap();
            let s = &sig.as_bytes()[32..];
            // For P-256, the curve order N/2 has high byte < 0x80
            // A low-S signature has S <= N/2, meaning the high byte of S should be < 0x80
            // (This is a simplified check — the actual N/2 boundary is more specific)
            assert!(
                s[0] < 0x80,
                "signature S component should be low-S: first byte was 0x{:02x}",
                s[0]
            );
        }
    }

    fn high_s(sig: &Signature) -> Signature {
        let low = P256Sig::from_bytes(sig.as_bytes().into()).unwrap();
        let high = P256Sig::from_scalars(low.r().to_bytes(), (-*low.s()).to_bytes()).unwrap();
        Signature::from_bytes(high.to_bytes().into())
    }

    #[test]
    fn p256_malleable_verification_accepts_high_s() {
        let sk = P256SigningKey::generate();
        let pk = sk.public_key();
        assert_eq!(pk.jwt_alg(), "ES256");
        let low = sk.sign(b"jwt").unwrap();
        let high = high_s(&low);
        assert_ne!(low.as_bytes(), high.as_bytes());

        pk.verify(b"jwt", &low).unwrap();
        assert!(pk.verify(b"jwt", &high).is_err());
        pk.verify_malleable(b"jwt", &low).unwrap();
        pk.verify_malleable(b"jwt", &high).unwrap();

        assert!(pk.verify_malleable(b"other", &high).is_err());
        let other = P256SigningKey::generate();
        assert!(other.public_key().verify_malleable(b"jwt", &high).is_err());
    }

    #[test]
    fn p256_uncompressed_sec1_and_ecdh_roundtrip() {
        let alice = P256SigningKey::generate();
        let bob = P256SigningKey::generate();

        let uncompressed = alice.p256_public_key().to_uncompressed_bytes();
        assert_eq!(uncompressed[0], 0x04);
        assert_eq!(uncompressed.len(), 65);

        let parsed_uncomp = P256VerifyingKey::from_uncompressed_bytes(&uncompressed).unwrap();
        assert_eq!(&parsed_uncomp, alice.p256_public_key());

        let parsed_sec1_uncomp = P256VerifyingKey::from_sec1_bytes(&uncompressed).unwrap();
        assert_eq!(&parsed_sec1_uncomp, alice.p256_public_key());

        let compressed = alice.public_key().to_bytes();
        let parsed_sec1_comp = P256VerifyingKey::from_sec1_bytes(&compressed).unwrap();
        assert_eq!(&parsed_sec1_comp, alice.p256_public_key());

        // Reject compact 0x05 tag and wrong lengths
        let mut bad = compressed;
        bad[0] = 0x05;
        assert!(P256VerifyingKey::from_sec1_bytes(&bad).is_err());
        assert!(P256VerifyingKey::from_uncompressed_bytes(&compressed).is_err());
        assert!(P256VerifyingKey::from_sec1_bytes(&[0x04; 64]).is_err());

        // ECDH symmetry: DH(alice, bob_pk) == DH(bob, alice_pk)
        let s1 = alice.ecdh_diffie_hellman(bob.p256_public_key()).unwrap();
        let s2 = bob.ecdh_diffie_hellman(alice.p256_public_key()).unwrap();
        assert_eq!(*s1, *s2);

        // Reject hybrid (0x06/0x07) and off-curve uncompressed point.
        let mut hybrid = uncompressed;
        hybrid[0] = 0x06;
        assert!(P256VerifyingKey::from_sec1_bytes(&hybrid).is_err());
        hybrid[0] = 0x07;
        assert!(P256VerifyingKey::from_sec1_bytes(&hybrid).is_err());
        let mut off_curve = uncompressed;
        off_curve[64] ^= 0x01;
        assert!(P256VerifyingKey::from_uncompressed_bytes(&off_curve).is_err());
    }

    /// RFC 9180 Appendix A.3.1 (DHKEM(P-256, HKDF-SHA256)) ECDH known-answer test.
    #[test]
    fn p256_ecdh_rfc9180_kat() {
        let sk_e_bytes: [u8; 32] = data_encoding::HEXLOWER
            .decode(b"4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb")
            .unwrap()
            .try_into()
            .unwrap();
        let sk_r_bytes: [u8; 32] = data_encoding::HEXLOWER
            .decode(b"f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29a4b8ffd05")
            .unwrap()
            .try_into()
            .unwrap();
        let sk_e = P256SigningKey::from_bytes(&sk_e_bytes).unwrap();
        let sk_r = P256SigningKey::from_bytes(&sk_r_bytes).unwrap();
        let dh = sk_e.ecdh_diffie_hellman(sk_r.p256_public_key()).unwrap();
        assert_eq!(
            data_encoding::HEXLOWER.encode(&*dh),
            "f8805347dc26e651ee24d63c2df188ec1cc3de0a9a15f531e3dec2bc3bab543e"
        );
    }
}
