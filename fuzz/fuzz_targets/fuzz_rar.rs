#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::rar::extract_rar(data, 512 << 10, 2 << 20, 64);
});
