#![no_main]
use libfuzzer_sys::fuzz_target;
use shrike::space::{MacProfile, parse_mac_request, verify_credential_request};
use shrike::Did;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_mac_request(s, MacProfile::Commit);
        let _ = parse_mac_request(s, MacProfile::Record);
        let aud: Did = "did:plc:bob0000000000000000000000".parse().unwrap();
        let _ = verify_credential_request(
            s,
            aud.as_str(),
            &aud,
            s,
            s,
            "did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169",
        );
    }
});
