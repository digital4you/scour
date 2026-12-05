#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::containers::extract_ar(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_rpm_payload(data);
    let _ = scour::containers::extract_lz4(data, 512 << 10);
    let _ = scour::containers::extract_zstd(data, 512 << 10);
});
