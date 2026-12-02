#![no_main]
use libfuzzer_sys::fuzz_target;
use shrike::space::sf::{parse_dictionary, serialize_dictionary};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(dict) = parse_dictionary(s) {
            let serialized = serialize_dictionary(&dict);
            let reparsed =
                parse_dictionary(&serialized).expect("serialized SF dictionary must reparse");
            assert_eq!(dict, reparsed);
            assert_eq!(serialize_dictionary(&reparsed), serialized);
        }
    }
});
