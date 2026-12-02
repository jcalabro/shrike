#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use shrike::space::{
    MacProfile, parse_mac_request, verify_and_parse_commit_mac, verify_credential_request,
    verify_record_mac,
};
use shrike::{Did, SpaceRef};

#[derive(Debug, Arbitrary)]
struct SigInputs {
    authorization: String,
    audience: String,
    sig_input: String,
    signature: String,
    covered: String,
    accept_sig: String,
    secret: [u8; 32],
}

fuzz_target!(|input: SigInputs| {
    let _ = parse_mac_request(&input.accept_sig, MacProfile::Commit);
    let _ = parse_mac_request(&input.accept_sig, MacProfile::Record);

    let aud: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
    let space = SpaceRef::parse(
        "at:space/did:plc:alice00000000000000000000/org.example.forum/self",
    )
    .unwrap();
    let key = "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";

    let _ = verify_credential_request(
        &input.authorization,
        &input.audience,
        &aud,
        &input.sig_input,
        &input.signature,
        key,
    );
    let _ = verify_and_parse_commit_mac(
        &space,
        &aud,
        &input.covered,
        &input.sig_input,
        &input.signature,
        key,
        &input.secret,
    );
    let rec_uri: shrike::AtUri = "at:space/did:plc:alice00000000000000000000/org.example.forum/self/did:plc:bob0000000000000000000000/org.example.post/post1"
        .parse()
        .unwrap();
    let rec_cid = shrike::Cid::compute(shrike::cbor::Codec::Drisl, b"\xa0");
    let _ = verify_record_mac(
        &rec_uri,
        &rec_cid,
        &input.covered,
        &input.sig_input,
        &input.signature,
        key,
        &input.secret,
    );
});
