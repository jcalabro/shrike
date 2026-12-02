#![no_main]
use libfuzzer_sys::fuzz_target;
use shrike::star::{ReadOptions, Reader};

fuzz_target!(|data: &[u8]| {
    let opts = ReadOptions {
        max_meta_len: Some(16 * 1024),
        max_key_len: Some(4 * 1024),
        max_value_len: Some(64 * 1024),
    };
    if let Ok(reader) = Reader::open(data, opts) {
        let _ = reader.meta_type();
        for pair in reader.take(1_024) {
            if pair.is_err() {
                break;
            }
        }
    }
});
