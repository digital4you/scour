#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::chm::extract_chm(data, 512 << 10, 2 << 20, 64);
    let _ = scour::lzh::extract_lzh(data, 512 << 10, 2 << 20, 64);
});
