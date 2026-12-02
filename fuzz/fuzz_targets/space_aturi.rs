#![no_main]
use libfuzzer_sys::fuzz_target;
use shrike::{AtUri, SpaceRef};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let sr_res = SpaceRef::parse(s);
        if let Ok(uri) = AtUri::try_from(s) {
            assert_eq!(uri.is_space_ref(), sr_res.is_ok());
            if let Some(sr) = uri.space_ref() {
                let reparsed = SpaceRef::parse(sr.as_str()).expect("space_ref() must be valid");
                assert_eq!(sr, reparsed);
            }
            let norm = uri.normalize();
            assert_eq!(norm.normalize(), norm);
            assert_eq!(AtUri::try_from(norm.as_str()).unwrap(), norm);
        }
    }
});
