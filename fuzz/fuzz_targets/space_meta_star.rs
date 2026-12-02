#![no_main]
use libfuzzer_sys::fuzz_target;
use shrike::space::read_space_meta_star;

fuzz_target!(|data: &[u8]| {
    let _ = read_space_meta_star(data);
});
