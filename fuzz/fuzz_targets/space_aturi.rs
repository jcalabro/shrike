#![no_main]
use libfuzzer_sys::fuzz_target;
use shrike::AtUri;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(uri) = AtUri::try_from(s) {
            let _ = uri.is_space();
            let _ = uri.is_space_ref();
            let _ = uri.space_did();
            let _ = uri.space_type();
            let _ = uri.space_key();
            let _ = uri.author_did();
            let _ = uri.space_ref();
            let norm = uri.normalize();
            assert_eq!(AtUri::try_from(norm.as_str()).unwrap(), norm);
        }
    }
});
