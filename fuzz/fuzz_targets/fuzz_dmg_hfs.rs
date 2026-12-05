#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::dmg::extract_dmg(data, 512 << 10, 2 << 20, 64);
    let _ = scour::hfs::extract_hfsplus(data, 512 << 10, 2 << 20, 64);
});
