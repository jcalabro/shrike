#![no_main]
use libfuzzer_sys::fuzz_target;
use shrike::space::read_repo_star;

fuzz_target!(|data: &[u8]| {
    let _ = read_repo_star(data);
});
