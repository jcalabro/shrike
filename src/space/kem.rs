//! RFC 9180 §6.2 Base Mode Export-Only HPKE `DHKEM(P-256, HKDF-SHA256)` +
//! RFC 2104 HMAC-SHA256 + constant-time comparison, implemented directly on
//! `p256` and `sha2::Sha256` with zero external HPKE crates.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{P256SigningKey, P256VerifyingKey, SigningKey, parse_p256_did_key};
use crate::space::SpaceError;

const HPKE_VERSION: &[u8] = b"HPKE-v1";
const HPKE_INFO: &[u8] = b"atproto-mac";
// KEM ID: "KEM" || 0x0010 (DHKEM(P-256, HKDF-SHA256))
const KEM_ID: &[u8] = b"KEM\x00\x10";
// Suite ID: "HPKE" || 0x0010 (KEM) || 0x0001 (HKDF-SHA256) || 0xFFFF (Export-only AEAD)
const SUITE_ID: &[u8] = b"HPKE\x00\x10\x00\x01\xff\xff";
const MODE_BASE: &[u8] = &[0x00];

/// Compute RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = Zeroizing::new([0u8; BLOCK_SIZE]);
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = Zeroizing::new([0x36u8; BLOCK_SIZE]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK_SIZE]);
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(*ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(*opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Constant-time equality comparison for equal-length byte slices.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(hmac_sha256(salt, ikm))
}

/// Single-block HKDF-Expand-SHA256 for 32-byte outputs (L = 32 = HashLen).
fn hkdf_expand_sha256_32(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut data = Vec::with_capacity(info.len() + 1);
    data.extend_from_slice(info);
    data.push(0x01);
    Zeroizing::new(hmac_sha256(prk, &data))
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut labeled_ikm = Zeroizing::new(Vec::with_capacity(
        HPKE_VERSION.len() + suite.len() + label.len() + ikm.len(),
    ));
    labeled_ikm.extend_from_slice(HPKE_VERSION);
    labeled_ikm.extend_from_slice(suite);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    hkdf_extract_sha256(salt, &labeled_ikm)
}

fn labeled_expand_32(
    suite: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut labeled_info =
        Vec::with_capacity(2 + HPKE_VERSION.len() + suite.len() + label.len() + info.len());
    labeled_info.extend_from_slice(&32u16.to_be_bytes());
    labeled_info.extend_from_slice(HPKE_VERSION);
    labeled_info.extend_from_slice(suite);
    labeled_info.extend_from_slice(label);
    labeled_info.extend_from_slice(info);
    hkdf_expand_sha256_32(prk, &labeled_info)
}

/// RFC 9180 §4.1 + §5.1 + §6.2 Base Mode Export-Only secret derivation.
fn derive_shared_secret(
    dh: &[u8; 32],
    enc_uncompressed: &[u8; 65],
    pk_r_uncompressed: &[u8; 65],
) -> Zeroizing<[u8; 32]> {
    // 1. DHKEM ExtractAndExpand
    let eae_prk = labeled_extract(KEM_ID, b"", b"eae_prk", dh);
    let mut kem_context = [0u8; 130];
    kem_context[..65].copy_from_slice(enc_uncompressed);
    kem_context[65..].copy_from_slice(pk_r_uncompressed);
    let shared_secret = labeled_expand_32(KEM_ID, &eae_prk, b"shared_secret", &kem_context);

    // 2. KeySchedule (mode = Base 0x00, no PSK, info = "atproto-mac")
    let psk_id_hash = labeled_extract(SUITE_ID, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(SUITE_ID, b"", b"info_hash", HPKE_INFO);
    let mut key_schedule_context = [0u8; 65];
    key_schedule_context[0] = MODE_BASE[0];
    key_schedule_context[1..33].copy_from_slice(&*psk_id_hash);
    key_schedule_context[33..65].copy_from_slice(&*info_hash);

    let secret = labeled_extract(SUITE_ID, &*shared_secret, b"secret", b"");
    let exporter_secret = labeled_expand_32(SUITE_ID, &secret, b"exp", &key_schedule_context);

    // 3. Context.Export(exporter_context = "", L = 32)
    labeled_expand_32(SUITE_ID, &exporter_secret, b"sec", b"")
}

/// Syncer / Reader side: generate a fresh ephemeral P-256 keypair and derive a
/// 32-byte MAC shared secret against the author's `#atproto_kem` P-256 key.
///
/// Returns `(key_share_did_key, shared_secret)`. Must be called freshly for
/// every HTTP attempt (including retries).
pub fn encapsulate_mac_key(
    recipient: &P256VerifyingKey,
) -> Result<(String, Zeroizing<[u8; 32]>), SpaceError> {
    let ephemeral = P256SigningKey::generate();
    let dh = ephemeral
        .ecdh_diffie_hellman(recipient)
        .map_err(|e| SpaceError::Kem(format!("ECDH failed: {e}")))?;
    let enc_uncompressed = ephemeral.p256_public_key().to_uncompressed_bytes();
    let pk_r_uncompressed = recipient.to_uncompressed_bytes();
    let shared_secret = derive_shared_secret(&dh, &enc_uncompressed, &pk_r_uncompressed);
    Ok((ephemeral.public_key().did_key(), shared_secret))
}

/// Repo Host side: decapsulate the 32-byte MAC shared secret from the syncer's
/// ephemeral P-256 `did:key` (`key_share_did_key`) using the author's
/// `#atproto_kem` private key.
pub fn decapsulate_mac_key(
    recipient: &P256SigningKey,
    key_share_did_key: &str,
) -> Result<Zeroizing<[u8; 32]>, SpaceError> {
    let peer_pk = parse_p256_did_key(key_share_did_key)
        .map_err(|e| SpaceError::Kem(format!("invalid P-256 key share did:key: {e}")))?;
    let dh = recipient
        .ecdh_diffie_hellman(&peer_pk)
        .map_err(|e| SpaceError::Kem(format!("ECDH failed: {e}")))?;
    let enc_uncompressed = peer_pk.to_uncompressed_bytes();
    let pk_r_uncompressed = recipient.p256_public_key().to_uncompressed_bytes();
    Ok(derive_shared_secret(
        &dh,
        &enc_uncompressed,
        &pk_r_uncompressed,
    ))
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
    use crate::crypto::{K256SigningKey, VerifyingKey};

    #[test]
    fn encapsulate_and_decapsulate_roundtrip() {
        let author = P256SigningKey::generate();
        let (key_share, sender_secret) = encapsulate_mac_key(author.p256_public_key()).unwrap();
        let recv_secret = decapsulate_mac_key(&author, &key_share).unwrap();
        assert_eq!(*sender_secret, *recv_secret);

        // Fresh key share and secret on each call.
        let (key_share_2, sender_secret_2) = encapsulate_mac_key(author.p256_public_key()).unwrap();
        assert_ne!(key_share, key_share_2);
        assert_ne!(*sender_secret, *sender_secret_2);

        // Wrong author key yields different secret.
        let other = P256SigningKey::generate();
        let wrong_secret = decapsulate_mac_key(&other, &key_share).unwrap();
        assert_ne!(*sender_secret, *wrong_secret);
    }

    #[test]
    fn decapsulate_rejects_k256_and_malformed_key_share() {
        let author = P256SigningKey::generate();
        let k256 = K256SigningKey::generate();
        assert!(matches!(
            decapsulate_mac_key(&author, &k256.public_key().did_key()),
            Err(SpaceError::Kem(_))
        ));
        assert!(matches!(
            decapsulate_mac_key(&author, "did:key:nope"),
            Err(SpaceError::Kem(_))
        ));
    }

    /// CFRG / `@atproto/space` golden HPKE secret export vector (info = "atproto-mac",
    /// exporter_context = "").
    #[test]
    fn matches_cfrg_atproto_golden_vector() {
        let enc_uncompressed = data_encoding::HEXLOWER
            .decode(b"04d804370b7e24b94749eb1dc8df6d4d4a5d75f9effad01739ebcad5c54a40d57aaa8b4190fc124dbde2e4f1e1d1b012a3bc4038157dc29b55533a932306d8d38d")
            .unwrap();
        let sk_rm: [u8; 32] = data_encoding::HEXLOWER
            .decode(b"62c3868357a464f8461d03aa0182c7cebcde841036aea7230ddc7339f1088346")
            .unwrap()
            .try_into()
            .unwrap();

        let enc_pk = P256VerifyingKey::from_uncompressed_bytes(&enc_uncompressed).unwrap();
        let author = P256SigningKey::from_bytes(&sk_rm).unwrap();
        let secret = decapsulate_mac_key(&author, &enc_pk.did_key()).unwrap();

        assert_eq!(
            data_encoding::HEXLOWER.encode(&*secret),
            "2060e0558d1b34c10086bc137f849bb79ba59fcdc30544418e35c9cd301f0d0d"
        );
    }

    #[test]
    fn hmac_sha256_rfc4231_case1_and_ct_eq() {
        // RFC 4231 Test Case 1: key = 20x 0x0b, data = "Hi There"
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            data_encoding::HEXLOWER.encode(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert!(ct_eq(&mac, &mac));
        let mut flipped = mac;
        flipped[31] ^= 0x01;
        assert!(!ct_eq(&mac, &flipped));
        assert!(!ct_eq(&mac, &mac[..31]));
    }
}
