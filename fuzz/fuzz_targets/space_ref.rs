#![no_main]
use libfuzzer_sys::fuzz_target;
use shrike::SpaceRef;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(sr) = SpaceRef::parse(s) {
            let _ = sr.space_did();
            let _ = sr.space_type();
            let _ = sr.space_key();
            let canonical = sr.to_string();
            let reparsed = SpaceRef::parse(&canonical).expect("canonical SpaceRef must reparse");
            assert_eq!(sr, reparsed);
        }
    }
});
