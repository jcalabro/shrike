//! RFC 9421 HTTP Message Signatures for ATProto Space Credential Proof-of-Possession.
//!
//! Signs and verifies `("authorization" "atproto-space-audience");tag="atproto-space-credential"`
//! using P-256 ECDSA (`ecdsa-p256-sha256`, 64-byte compact `r||s`).
//! Verification accepts both low-S and high-S signatures (`verify_malleable`)
//! for WebCrypto / JOSE interop, while rejecting wrong component order, extra
//! component params (`;sf`), missing/duplicate tags, and non-P-256 keys.

use crate::crypto::{P256SigningKey, Signature, SigningKey, VerifyingKey, parse_p256_did_key};
use crate::space::SpaceError;
use crate::space::sf::{
    BareItem, Dictionary, InnerList, Item, Member, get_param, parse_dictionary,
    serialize_inner_list, serialize_item,
};
use crate::syntax::Did;

/// Default label emitted by clients for Space Credential PoP signatures.
pub const CREDENTIAL_SIG_LABEL: &str = "sig";
/// RFC 9421 algorithm identifier for P-256 ECDSA.
pub const CREDENTIAL_SIG_ALG: &str = "ecdsa-p256-sha256";
/// RFC 9421 tag identifying an ATProto Space Credential PoP signature.
pub const CREDENTIAL_SIG_TAG: &str = "atproto-space-credential";

/// Signed headers produced by [`sign_credential_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSigHeaders {
    pub authorization: String,
    pub atproto_space_audience: String,
    pub signature_input: String,
    pub signature: String,
}

/// The exact covered component list for Space Credential PoP:
/// `("authorization" "atproto-space-audience")` with zero component parameters.
pub(crate) fn credential_components() -> Vec<Item> {
    vec![
        Item {
            value: BareItem::String("authorization".into()),
            params: Vec::new(),
        },
        Item {
            value: BareItem::String("atproto-space-audience".into()),
            params: Vec::new(),
        },
    ]
}

/// Build an RFC 9421 §2.5 signature base string.
pub(crate) fn signature_base(
    components: &[Item],
    values: &[&str],
    signature_params: &str,
) -> Vec<u8> {
    let mut out = String::new();
    for (comp, val) in components.iter().zip(values.iter()) {
        out.push_str(&serialize_item(comp));
        out.push_str(": ");
        out.push_str(val.trim_matches([' ', '\t']));
        out.push('\n');
    }
    out.push_str("\"@signature-params\": ");
    out.push_str(signature_params);
    out.into_bytes()
}

/// Find the unique signature member with `tag == expected_tag` in `Signature-Input`
/// and its matching raw byte sequence in `Signature`.
///
/// Validates exact covered components (in order, including component params) and
/// optional `alg` / `keyid` parameters if present.
pub(crate) fn find_signature(
    signature_input_header: &str,
    signature_header: &str,
    expected_tag: &str,
    expected_components: &[Item],
    expected_alg: &str,
    expected_keyid: &str,
    is_mac: bool,
) -> Result<(String, Vec<u8>), SpaceError> {
    let make_err = |msg: String| {
        if is_mac {
            SpaceError::InvalidMac(msg)
        } else {
            SpaceError::InvalidSignature(msg)
        }
    };

    let inputs = parse_dictionary(signature_input_header)
        .map_err(|e| make_err(format!("malformed Signature-Input: {e}")))?;
    let sigs = parse_dictionary(signature_header)
        .map_err(|e| make_err(format!("malformed Signature: {e}")))?;

    let tagged = members_with_tag(&inputs, expected_tag);
    if tagged.len() > 1 {
        return Err(make_err(format!(
            "more than one signature with tag {expected_tag:?}"
        )));
    }
    let Some((label, list)) = tagged.into_iter().next() else {
        return Err(make_err(format!(
            "missing signature with tag {expected_tag:?}"
        )));
    };

    // Match Signature dictionary member by label: must be a bare ByteSequence with no params.
    let sig_bytes = match sigs.get(label) {
        Some(Member::Item(Item {
            value: BareItem::ByteSequence(b),
            params,
        })) if params.is_empty() => b.clone(),
        _ => {
            return Err(make_err(format!(
                "missing or malformed signature bytes for label {label:?}"
            )));
        }
    };

    let expected_comp_str = serialize_inner_list(&InnerList {
        items: expected_components.to_vec(),
        params: Vec::new(),
    });
    let actual_comp_str = serialize_inner_list(&InnerList {
        items: list.items.clone(),
        params: Vec::new(),
    });
    if actual_comp_str != expected_comp_str {
        return Err(make_err(format!(
            "signature must cover exactly {expected_comp_str}, got {actual_comp_str}"
        )));
    }

    if let Some(alg_val) = get_param(&list.params, "alg")
        && alg_val != &BareItem::String(expected_alg.to_owned())
    {
        return Err(make_err(format!(
            "signature algorithm must be {expected_alg:?}"
        )));
    }
    if let Some(keyid_val) = get_param(&list.params, "keyid")
        && keyid_val != &BareItem::String(expected_keyid.to_owned())
    {
        return Err(make_err(
            "signature keyid does not match the expected key".into(),
        ));
    }

    Ok((serialize_inner_list(list), sig_bytes))
}

/// Return all `(label, &InnerList)` members of `dict` whose `;tag` parameter equals `tag`.
pub(crate) fn members_with_tag<'a>(
    dict: &'a Dictionary,
    tag: &str,
) -> Vec<(&'a str, &'a InnerList)> {
    let mut out = Vec::new();
    for (label, member) in &dict.members {
        if let Member::InnerList(list) = member
            && get_param(&list.params, "tag") == Some(&BareItem::String(tag.to_owned()))
        {
            out.push((label.as_str(), list));
        }
    }
    out
}

/// Sign an HTTP request presenting an ATProto Space Credential with RFC 9421 PoP.
///
/// `authorization` is the full `Authorization` header value
/// (`"Atproto-Space-Credential <jwt>"`), `audience` is the target DID
/// (`authorDid` on Repo Host reads or `spaceDid` on Space Host `listWriters`),
/// and `keypair` is the ephemeral P-256 key bound to the credential's `cnf.kid`.
pub fn sign_credential_request(
    authorization: &str,
    audience: &Did,
    keypair: &P256SigningKey,
) -> Result<CredentialSigHeaders, SpaceError> {
    let components = credential_components();
    let list = InnerList {
        items: components.clone(),
        params: vec![(
            "tag".to_owned(),
            BareItem::String(CREDENTIAL_SIG_TAG.to_owned()),
        )],
    };
    let sig_params = serialize_inner_list(&list);
    let base = signature_base(
        &components,
        &[authorization, audience.as_str()],
        &sig_params,
    );
    let sig = keypair
        .sign(&base)
        .map_err(|e| SpaceError::InvalidSignature(format!("signing failed: {e}")))?;

    Ok(CredentialSigHeaders {
        authorization: authorization.to_owned(),
        atproto_space_audience: audience.as_str().to_owned(),
        signature_input: format!("{CREDENTIAL_SIG_LABEL}={sig_params}"),
        signature: format!(
            "{CREDENTIAL_SIG_LABEL}=:{}:",
            data_encoding::BASE64.encode(sig.as_bytes())
        ),
    })
}

/// Verify an incoming RFC 9421 Space Credential Proof-of-Possession signature.
///
/// Accepts both low-S and high-S P-256 ECDSA signatures (`verify_malleable`)
/// for WebCrypto interop. Dynamically locates the unique signature member tagged
/// `"atproto-space-credential"` regardless of its label.
pub fn verify_credential_request(
    authorization: &str,
    audience: &str,
    expected_audience: &Did,
    signature_input: &str,
    signature_header: &str,
    credential_key_did_key: &str,
) -> Result<(), SpaceError> {
    if authorization.is_empty() {
        return Err(SpaceError::InvalidSignature(
            "missing authorization header".into(),
        ));
    }
    if audience.is_empty() {
        return Err(SpaceError::InvalidSignature(
            "missing atproto-space-audience header".into(),
        ));
    }
    if authorization.contains(['\r', '\n']) || audience.contains(['\r', '\n']) {
        return Err(SpaceError::InvalidSignature(
            "header value must not contain CR or LF".into(),
        ));
    }
    if audience.trim_matches([' ', '\t']) != expected_audience.as_str() {
        return Err(SpaceError::InvalidSignature(
            "atproto-space-audience does not match expected audience".into(),
        ));
    }

    let pk = parse_p256_did_key(credential_key_did_key).map_err(|e| {
        SpaceError::InvalidSignature(format!("credential key must be a P-256 did:key: {e}"))
    })?;

    let components = credential_components();
    let (sig_params, sig_bytes) = find_signature(
        signature_input,
        signature_header,
        CREDENTIAL_SIG_TAG,
        &components,
        CREDENTIAL_SIG_ALG,
        credential_key_did_key,
        false,
    )?;

    if sig_bytes.len() != 64 {
        return Err(SpaceError::InvalidSignature(format!(
            "expected 64-byte compact P-256 signature, got {} bytes",
            sig_bytes.len()
        )));
    }
    let mut arr = [0u8; 64];
    arr.copy_from_slice(&sig_bytes);
    let sig = Signature::from_bytes(arr);

    let base = signature_base(&components, &[authorization, audience], &sig_params);
    pk.verify_malleable(&base, &sig)
        .map_err(|e| SpaceError::InvalidSignature(format!("invalid HTTP message signature: {e}")))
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
    use crate::crypto::K256SigningKey;

    #[test]
    fn credential_pop_sign_and_verify_roundtrip() {
        let sk = P256SigningKey::generate();
        let aud: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
        let auth = "Atproto-Space-Credential eyJ.eyJ.sig";

        let hdrs = sign_credential_request(auth, &aud, &sk).unwrap();
        assert_eq!(
            hdrs.signature_input,
            r#"sig=("authorization" "atproto-space-audience");tag="atproto-space-credential""#
        );

        verify_credential_request(
            &hdrs.authorization,
            &hdrs.atproto_space_audience,
            &aud,
            &hdrs.signature_input,
            &hdrs.signature,
            &sk.public_key().did_key(),
        )
        .unwrap();
    }

    #[test]
    fn credential_pop_dynamic_label_and_high_s_acceptance() {
        let sk = P256SigningKey::generate();
        let aud: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
        let auth = "Atproto-Space-Credential eyJ.eyJ.sig";

        let hdrs = sign_credential_request(auth, &aud, &sk).unwrap();

        // Relabel `sig=` to `atproto-space-credential=` and add an unrelated co-existing signature.
        let custom_input = format!(
            r#"other=("@method");tag="other", {}"#,
            hdrs.signature_input.replacen("sig=", "custom_label=", 1)
        );
        // Also convert signature to high-S to verify malleable S acceptance!
        let sig_b64 = hdrs
            .signature
            .strip_prefix("sig=:")
            .unwrap()
            .strip_suffix(':')
            .unwrap();
        let low_bytes = data_encoding::BASE64.decode(sig_b64.as_bytes()).unwrap();
        let low = p256::ecdsa::Signature::from_bytes(low_bytes.as_slice().into()).unwrap();
        let high = p256::ecdsa::Signature::from_scalars(low.r().to_bytes(), (-*low.s()).to_bytes())
            .unwrap();
        let custom_sig = format!(
            "other=:AAAA:, custom_label=:{}:",
            data_encoding::BASE64.encode(&high.to_bytes())
        );

        verify_credential_request(
            auth,
            aud.as_str(),
            &aud,
            &custom_input,
            &custom_sig,
            &sk.public_key().did_key(),
        )
        .unwrap();
    }

    #[test]
    fn credential_pop_rejects_tampering_wrong_order_extra_sf_duplicate_tag_and_k256() {
        let sk = P256SigningKey::generate();
        let other = P256SigningKey::generate();
        let k256 = K256SigningKey::generate();
        let aud: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
        let auth = "Atproto-Space-Credential eyJ.eyJ.sig";
        let hdrs = sign_credential_request(auth, &aud, &sk).unwrap();

        // Wrong audience (header tampered)
        assert!(
            verify_credential_request(
                auth,
                "did:plc:carol00000000000000000000",
                &aud,
                &hdrs.signature_input,
                &hdrs.signature,
                &sk.public_key().did_key(),
            )
            .is_err()
        );
        // Cross-audience replay (valid signature for bob, replayed to carol)
        let carol: Did = "did:plc:carol00000000000000000000".parse().unwrap();
        assert!(
            verify_credential_request(
                auth,
                aud.as_str(),
                &carol,
                &hdrs.signature_input,
                &hdrs.signature,
                &sk.public_key().did_key(),
            )
            .is_err()
        );
        // Wrong key
        assert!(
            verify_credential_request(
                auth,
                aud.as_str(),
                &aud,
                &hdrs.signature_input,
                &hdrs.signature,
                &other.public_key().did_key(),
            )
            .is_err()
        );
        // K-256 key rejected
        assert!(
            verify_credential_request(
                auth,
                aud.as_str(),
                &aud,
                &hdrs.signature_input,
                &hdrs.signature,
                &k256.public_key().did_key(),
            )
            .is_err()
        );
        // Wrong component order
        assert!(
            verify_credential_request(
                auth,
                aud.as_str(),
                &aud,
                r#"sig=("atproto-space-audience" "authorization");tag="atproto-space-credential""#,
                &hdrs.signature,
                &sk.public_key().did_key(),
            )
            .is_err()
        );
        // Extra `;sf` param on PoP component
        assert!(
            verify_credential_request(
                auth,
                aud.as_str(),
                &aud,
                r#"sig=("authorization";sf "atproto-space-audience");tag="atproto-space-credential""#,
                &hdrs.signature,
                &sk.public_key().did_key(),
            )
            .is_err()
        );
        // Duplicate tag
        let dup = format!(
            "{}, {}",
            hdrs.signature_input,
            hdrs.signature_input.replacen("sig=", "sig2=", 1)
        );
        assert!(
            verify_credential_request(
                auth,
                aud.as_str(),
                &aud,
                &dup,
                &hdrs.signature,
                &sk.public_key().did_key(),
            )
            .is_err()
        );
    }
}
