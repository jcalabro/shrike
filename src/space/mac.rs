//! Deniable RFC 9421 / RFC 9651 `hmac-sha256` MACs for Space commits and records.

use crate::cbor::{Cid, Codec};
use crate::crypto::parse_p256_did_key;
use crate::space::SpaceError;
use crate::space::httpsig::{find_signature, members_with_tag, signature_base};
use crate::space::kem::{ct_eq, hmac_sha256};
use crate::space::sf::{
    BareItem, Dictionary, InnerList, Item, Member, get_param, parse_dictionary,
    serialize_dictionary, serialize_inner_list,
};
use crate::syntax::{AtUri, Did, SpaceRef, Tid};

/// RFC 9421 profile tag for Space Commit MACs (`getLatestCommit`, `getRepo`, `listRepoOps`).
pub const COMMIT_MAC_PROFILE: &str = "atproto-space-commit";
/// RFC 9421 profile tag for Space Record MACs (`getRecord`).
pub const RECORD_MAC_PROFILE: &str = "atproto-space-record";

/// Covered header name for commit MACs.
pub const COMMIT_MAC_HEADER: &str = "atproto-space-commit";
/// Covered header name for record MACs.
pub const RECORD_MAC_HEADER: &str = "atproto-space-record";

const MAC_ALG: &str = "hmac-sha256";
const MAC_LABEL: &str = "mac";

/// Current Space Commit format version.
pub const COMMIT_VERSION: i64 = 1;

/// Which deniable MAC profile is being requested or verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacProfile {
    Commit,
    Record,
}

impl MacProfile {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Commit => COMMIT_MAC_PROFILE,
            Self::Record => RECORD_MAC_PROFILE,
        }
    }

    pub fn covered_header(self) -> &'static str {
        match self {
            Self::Commit => COMMIT_MAC_HEADER,
            Self::Record => RECORD_MAC_HEADER,
        }
    }

    fn components(self) -> Vec<Item> {
        vec![Item {
            value: BareItem::String(self.covered_header().to_owned()),
            params: vec![("sf".to_owned(), BareItem::Boolean(true))],
        }]
    }
}

/// A Space repo commit authenticated by a deniable MAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceCommit {
    pub ver: i64,
    pub repo: Did,
    pub space: SpaceRef,
    pub rev: Tid,
    pub data: [u8; 32],
}

/// A parsed `Accept-Signature` MAC request received by a Repo Host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacRequest {
    pub label: String,
    pub key_share: String,
    pub signature_params: String,
}

/// MAC response headers emitted by a Repo Host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacResponseHeaders {
    pub covered_header_name: &'static str,
    pub covered_header_value: String,
    pub signature_input: String,
    pub signature: String,
}

/// Format an `Accept-Signature` request header for `profile` and ephemeral P-256
/// `key_share_did_key`.
pub fn format_mac_request(profile: MacProfile, key_share_did_key: &str) -> String {
    let list = InnerList {
        items: profile.components(),
        params: vec![
            (
                "keyid".to_owned(),
                BareItem::String(key_share_did_key.to_owned()),
            ),
            ("tag".to_owned(), BareItem::String(profile.tag().to_owned())),
        ],
    };
    format!("{MAC_LABEL}={}", serialize_inner_list(&list))
}

/// Parse an `Accept-Signature` header for `profile`.
///
/// Returns `Ok(None)` if no member carries `tag == profile.tag()`.
/// Rejects duplicate tags, wrong covered components, unsupported parameters
/// (anything other than `keyid`, `tag`, `alg`), wrong `alg`, or non-P-256 `keyid`.
pub fn parse_mac_request(
    accept_signature: &str,
    profile: MacProfile,
) -> Result<Option<MacRequest>, SpaceError> {
    let dict = parse_dictionary(accept_signature)
        .map_err(|e| SpaceError::InvalidMac(format!("malformed Accept-Signature: {e}")))?;
    let tagged = members_with_tag(&dict, profile.tag());
    if tagged.is_empty() {
        return Ok(None);
    }
    if tagged.len() > 1 {
        return Err(SpaceError::InvalidMac(format!(
            "more than one MAC requested with tag {:?}",
            profile.tag()
        )));
    }

    let (label, list) = tagged[0];
    let expected = serialize_inner_list(&InnerList {
        items: profile.components(),
        params: Vec::new(),
    });
    let actual = serialize_inner_list(&InnerList {
        items: list.items.clone(),
        params: Vec::new(),
    });
    if actual != expected {
        return Err(SpaceError::InvalidMac(format!(
            "MAC must cover exactly {expected}, got {actual}"
        )));
    }

    for (name, _) in &list.params {
        if !matches!(name.as_str(), "keyid" | "tag" | "alg") {
            return Err(SpaceError::InvalidMac(format!(
                "unsupported MAC parameter: {name:?}"
            )));
        }
    }

    if let Some(alg) = get_param(&list.params, "alg")
        && alg != &BareItem::String(MAC_ALG.to_owned())
    {
        return Err(SpaceError::InvalidMac(format!(
            "MAC algorithm must be {MAC_ALG:?}"
        )));
    }

    let key_share = match get_param(&list.params, "keyid") {
        Some(BareItem::String(s)) => {
            parse_p256_did_key(s)
                .map_err(|e| SpaceError::InvalidMac(format!("invalid keyid: {e}")))?;
            s.clone()
        }
        _ => return Err(SpaceError::InvalidMac("missing or malformed keyid".into())),
    };

    Ok(Some(MacRequest {
        label: label.to_owned(),
        key_share,
        signature_params: serialize_inner_list(list),
    }))
}

/// Sign a Commit MAC response header set for `commit`.
pub fn sign_commit_mac(
    commit: &SpaceCommit,
    req: &MacRequest,
    shared_secret: &[u8; 32],
) -> MacResponseHeaders {
    let dict = Dictionary {
        members: vec![
            (
                "ver".into(),
                Member::Item(Item {
                    value: BareItem::Integer(commit.ver),
                    params: Vec::new(),
                }),
            ),
            (
                "repo".into(),
                Member::Item(Item {
                    value: BareItem::String(commit.repo.as_str().to_owned()),
                    params: Vec::new(),
                }),
            ),
            (
                "space".into(),
                Member::Item(Item {
                    value: BareItem::String(commit.space.as_str().to_owned()),
                    params: Vec::new(),
                }),
            ),
            (
                "rev".into(),
                Member::Item(Item {
                    value: BareItem::String(commit.rev.to_string()),
                    params: Vec::new(),
                }),
            ),
            (
                "data".into(),
                Member::Item(Item {
                    value: BareItem::ByteSequence(commit.data.to_vec()),
                    params: Vec::new(),
                }),
            ),
        ],
    };
    let covered = serialize_dictionary(&dict);
    sign_mac_response(MacProfile::Commit, covered, req, shared_secret)
}

/// Sign a Record MAC response header set for `(uri, cid)`.
pub fn sign_record_mac(
    uri: &AtUri,
    cid: &Cid,
    req: &MacRequest,
    shared_secret: &[u8; 32],
) -> MacResponseHeaders {
    let dict = Dictionary {
        members: vec![
            (
                "uri".into(),
                Member::Item(Item {
                    value: BareItem::String(uri.as_str().to_owned()),
                    params: Vec::new(),
                }),
            ),
            (
                "cid".into(),
                Member::Item(Item {
                    value: BareItem::String(cid.to_string()),
                    params: Vec::new(),
                }),
            ),
        ],
    };
    let covered = serialize_dictionary(&dict);
    sign_mac_response(MacProfile::Record, covered, req, shared_secret)
}

fn sign_mac_response(
    profile: MacProfile,
    covered_value: String,
    req: &MacRequest,
    shared_secret: &[u8; 32],
) -> MacResponseHeaders {
    let base = signature_base(
        &profile.components(),
        &[&covered_value],
        &req.signature_params,
    );
    let mac = hmac_sha256(shared_secret, &base);
    MacResponseHeaders {
        covered_header_name: profile.covered_header(),
        covered_header_value: covered_value,
        signature_input: format!("{}={}", req.label, req.signature_params),
        signature: format!("{}=:{}:", req.label, data_encoding::BASE64.encode(&mac)),
    }
}

/// Verify a Commit MAC and assert exact equality with `expected_commit` (including
/// `ver == 1`, `repo`, `space`, `rev`, and 32-byte `data`).
pub fn verify_commit_mac(
    expected_commit: &SpaceCommit,
    covered_header: &str,
    signature_input: &str,
    signature_header: &str,
    key_share_did_key: &str,
    shared_secret: &[u8; 32],
) -> Result<(), SpaceError> {
    if expected_commit.ver != COMMIT_VERSION {
        return Err(SpaceError::ContentIntegrity(format!(
            "unsupported commit version: {}",
            expected_commit.ver
        )));
    }
    let fields = verify_mac_fields(
        MacProfile::Commit,
        covered_header,
        signature_input,
        signature_header,
        key_share_did_key,
        shared_secret,
    )?;

    let ok = fields.get_bare("ver") == Some(&BareItem::Integer(expected_commit.ver))
        && fields.get_bare("repo")
            == Some(&BareItem::String(expected_commit.repo.as_str().to_owned()))
        && fields.get_bare("space")
            == Some(&BareItem::String(expected_commit.space.as_str().to_owned()))
        && fields.get_bare("rev") == Some(&BareItem::String(expected_commit.rev.to_string()))
        && matches!(
            fields.get_bare("data"),
            Some(BareItem::ByteSequence(b)) if b.as_slice() == expected_commit.data
        );

    if !ok {
        return Err(SpaceError::ContentIntegrity(
            "commit does not match authenticated Atproto-Space-Commit header".into(),
        ));
    }
    Ok(())
}

/// Verify a Record MAC and parse/return the authenticated `(uri, cid)` pair,
/// checking they match `expected_uri` and `expected_cid` (and that `cid` is a
/// DAG-CBOR `0x71` CIDv1).
pub fn verify_record_mac(
    expected_uri: &AtUri,
    expected_cid: &Cid,
    covered_header: &str,
    signature_input: &str,
    signature_header: &str,
    key_share_did_key: &str,
    shared_secret: &[u8; 32],
) -> Result<(), SpaceError> {
    if expected_cid.codec() != Codec::Drisl {
        return Err(SpaceError::ContentIntegrity(
            "record CID must use DAG-CBOR (0x71) codec".into(),
        ));
    }
    let fields = verify_mac_fields(
        MacProfile::Record,
        covered_header,
        signature_input,
        signature_header,
        key_share_did_key,
        shared_secret,
    )?;

    let ok = fields.get_bare("uri") == Some(&BareItem::String(expected_uri.as_str().to_owned()))
        && fields.get_bare("cid") == Some(&BareItem::String(expected_cid.to_string()));

    if !ok {
        return Err(SpaceError::ContentIntegrity(
            "record does not match authenticated Atproto-Space-Record header".into(),
        ));
    }
    Ok(())
}

/// Verify a Record MAC AND re-encode `record_json` to canonical ATProto DRISL
/// CBOR, asserting `Cid::compute(Codec::Drisl, &drisl) == expected_cid`.
#[allow(clippy::too_many_arguments)]
pub fn verify_record_mac_and_value(
    expected_uri: &AtUri,
    expected_cid: &Cid,
    record_json: &serde_json::Value,
    covered_header: &str,
    signature_input: &str,
    signature_header: &str,
    key_share_did_key: &str,
    shared_secret: &[u8; 32],
) -> Result<Vec<u8>, SpaceError> {
    verify_record_mac(
        expected_uri,
        expected_cid,
        covered_header,
        signature_input,
        signature_header,
        key_share_did_key,
        shared_secret,
    )?;
    let drisl = crate::cbor::json::json_to_drisl(record_json, crate::cbor::json::Integers::Safe)
        .map_err(|e| SpaceError::ContentIntegrity(format!("record JSON to DRISL failed: {e}")))?;
    let computed = Cid::compute(Codec::Drisl, &drisl);
    if &computed != expected_cid {
        return Err(SpaceError::ContentIntegrity(format!(
            "record body CID {computed} does not match authenticated CID {expected_cid}"
        )));
    }
    Ok(drisl)
}

/// Verify an `Atproto-Space-Commit` MAC and return the parsed [`SpaceCommit`]
/// from the authenticated header.
pub fn verify_and_parse_commit_mac(
    expected_space: &SpaceRef,
    expected_repo: &Did,
    covered_header: &str,
    signature_input: &str,
    signature_header: &str,
    key_share_did_key: &str,
    shared_secret: &[u8; 32],
) -> Result<SpaceCommit, SpaceError> {
    let fields = verify_mac_fields(
        MacProfile::Commit,
        covered_header,
        signature_input,
        signature_header,
        key_share_did_key,
        shared_secret,
    )?;

    let ver = match fields.get_bare("ver") {
        Some(BareItem::Integer(v)) if *v == COMMIT_VERSION => *v,
        _ => {
            return Err(SpaceError::ContentIntegrity(
                "invalid or unsupported commit version in MAC header".into(),
            ));
        }
    };
    let repo_str = match fields.get_bare("repo") {
        Some(BareItem::String(s)) => s.as_str(),
        _ => {
            return Err(SpaceError::ContentIntegrity(
                "missing repo in MAC header".into(),
            ));
        }
    };
    let space_str = match fields.get_bare("space") {
        Some(BareItem::String(s)) => s.as_str(),
        _ => {
            return Err(SpaceError::ContentIntegrity(
                "missing space in MAC header".into(),
            ));
        }
    };
    let rev_str = match fields.get_bare("rev") {
        Some(BareItem::String(s)) => s.as_str(),
        _ => {
            return Err(SpaceError::ContentIntegrity(
                "missing rev in MAC header".into(),
            ));
        }
    };
    let data_bytes = match fields.get_bare("data") {
        Some(BareItem::ByteSequence(b)) if b.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(b);
            arr
        }
        _ => {
            return Err(SpaceError::ContentIntegrity(
                "missing or non-32-byte data in MAC header".into(),
            ));
        }
    };

    let repo = Did::try_from(repo_str)?;
    let space = SpaceRef::parse(space_str)?;
    let rev = Tid::try_from(rev_str)?;
    if &repo != expected_repo || &space != expected_space {
        return Err(SpaceError::ContentIntegrity(format!(
            "commit MAC is for ({repo}, {space}), expected ({expected_repo}, {expected_space})"
        )));
    }

    Ok(SpaceCommit {
        ver,
        repo,
        space,
        rev,
        data: data_bytes,
    })
}

fn verify_mac_fields(
    profile: MacProfile,
    covered_header: &str,
    signature_input: &str,
    signature_header: &str,
    key_share_did_key: &str,
    shared_secret: &[u8; 32],
) -> Result<Dictionary, SpaceError> {
    let components = profile.components();
    let (sig_params, sig_bytes) = find_signature(
        signature_input,
        signature_header,
        profile.tag(),
        &components,
        MAC_ALG,
        key_share_did_key,
        true,
    )?;

    // Because `;sf` is set, parse as RFC 9651 Dictionary and canonically re-serialize.
    let fields = parse_dictionary(covered_header).map_err(|e| {
        SpaceError::InvalidMac(format!(
            "malformed {} header: {e}",
            profile.covered_header()
        ))
    })?;
    let canonical = serialize_dictionary(&fields);
    let base = signature_base(&components, &[&canonical], &sig_params);
    let expected_mac = hmac_sha256(shared_secret, &base);
    if !ct_eq(&expected_mac, &sig_bytes) {
        return Err(SpaceError::InvalidMac("MAC does not match".into()));
    }
    Ok(fields)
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
    use crate::space::kem::{decapsulate_mac_key, encapsulate_mac_key};

    #[test]
    fn commit_and_record_mac_roundtrip_and_canonical_sf() {
        let author_kem = P256SigningKey::generate();
        let (key_share, sender_secret) = encapsulate_mac_key(author_kem.p256_public_key()).unwrap();
        let accept = format_mac_request(MacProfile::Commit, &key_share);

        let parsed_req = parse_mac_request(&accept, MacProfile::Commit)
            .unwrap()
            .unwrap();
        let recv_secret = decapsulate_mac_key(&author_kem, &parsed_req.key_share).unwrap();

        let commit = SpaceCommit {
            ver: 1,
            repo: "did:plc:bob0000000000000000000000".parse().unwrap(),
            space: SpaceRef::parse(
                "at:space/did:plc:alice00000000000000000000/org.example.forum/self",
            )
            .unwrap(),
            rev: "3jui7kd54zh2y".parse().unwrap(),
            data: [0x42u8; 32],
        };

        let resp = sign_commit_mac(&commit, &parsed_req, &recv_secret);
        verify_commit_mac(
            &commit,
            &resp.covered_header_value,
            &resp.signature_input,
            &resp.signature,
            &key_share,
            &sender_secret,
        )
        .unwrap();

        // Non-canonical whitespace in the covered `;sf` header still verifies (RFC 9421 §2.1).
        let messy_header = format!("  {}  ", resp.covered_header_value.replace(", ", " ,  "));
        verify_commit_mac(
            &commit,
            &messy_header,
            &resp.signature_input,
            &resp.signature,
            &key_share,
            &sender_secret,
        )
        .unwrap();

        // Tampered commit data fails content integrity check.
        let mut bad_commit = commit.clone();
        bad_commit.data[0] ^= 1;
        assert!(matches!(
            verify_commit_mac(
                &bad_commit,
                &resp.covered_header_value,
                &resp.signature_input,
                &resp.signature,
                &key_share,
                &sender_secret,
            ),
            Err(SpaceError::ContentIntegrity(_))
        ));

        // verify_and_parse_commit_mac rejects mismatched expected repo or space.
        let other_repo: Did = "did:plc:carol00000000000000000000".parse().unwrap();
        assert!(matches!(
            verify_and_parse_commit_mac(
                &commit.space,
                &other_repo,
                &resp.covered_header_value,
                &resp.signature_input,
                &resp.signature,
                &key_share,
                &sender_secret,
            ),
            Err(SpaceError::ContentIntegrity(_))
        ));

        // Record MAC + canonical CBOR CID body binding.
        let (r_share, r_sender) = encapsulate_mac_key(author_kem.p256_public_key()).unwrap();
        let r_accept = format_mac_request(MacProfile::Record, &r_share);
        let r_req = parse_mac_request(&r_accept, MacProfile::Record)
            .unwrap()
            .unwrap();
        let r_recv = decapsulate_mac_key(&author_kem, &r_req.key_share).unwrap();

        let record_json = serde_json::json!({"$type": "org.example.post", "text": "hello"});
        let drisl =
            crate::cbor::json::json_to_drisl(&record_json, crate::cbor::json::Integers::Safe)
                .unwrap();
        let cid = Cid::compute(Codec::Drisl, &drisl);
        let uri: AtUri = "at:space/did:plc:alice00000000000000000000/org.example.forum/self/did:plc:bob0000000000000000000000/org.example.post/3jui7kd54zh2y"
            .parse()
            .unwrap();
        let r_resp = sign_record_mac(&uri, &cid, &r_req, &r_recv);
        verify_record_mac_and_value(
            &uri,
            &cid,
            &record_json,
            &r_resp.covered_header_value,
            &r_resp.signature_input,
            &r_resp.signature,
            &r_share,
            &r_sender,
        )
        .unwrap();

        // Tampered JSON body with valid Record MAC MUST fail with ContentIntegrity!
        let tampered_json = serde_json::json!({"$type": "org.example.post", "text": "tampered!"});
        assert!(matches!(
            verify_record_mac_and_value(
                &uri,
                &cid,
                &tampered_json,
                &r_resp.covered_header_value,
                &r_resp.signature_input,
                &r_resp.signature,
                &r_share,
                &r_sender,
            ),
            Err(SpaceError::ContentIntegrity(_))
        ));
    }

    #[test]
    fn parse_mac_request_rejects_unsupported_params_and_duplicates() {
        let sk = P256SigningKey::generate();
        let kid = sk.public_key().did_key();

        // Unrelated tag returns Ok(None)
        assert!(
            parse_mac_request(
                &format!(r#"m=("x";sf);keyid="{kid}";tag="other""#),
                MacProfile::Commit
            )
            .unwrap()
            .is_none()
        );
        // `created` / `nonce` rejected
        assert!(
            parse_mac_request(
                &format!(
                    r#"mac=("atproto-space-commit";sf);keyid="{kid}";tag="atproto-space-commit";created=12345"#
                ),
                MacProfile::Commit
            )
            .is_err()
        );
        // Wrong alg rejected
        assert!(
            parse_mac_request(
                &format!(
                    r#"mac=("atproto-space-commit";sf);keyid="{kid}";tag="atproto-space-commit";alg="ecdsa-p256-sha256""#
                ),
                MacProfile::Commit
            )
            .is_err()
        );
        // Explicit alg="hmac-sha256" accepted
        assert!(
            parse_mac_request(
                &format!(
                    r#"mac=("atproto-space-commit";sf);keyid="{kid}";tag="atproto-space-commit";alg="hmac-sha256""#
                ),
                MacProfile::Commit
            )
            .unwrap()
            .is_some()
        );
    }
}
