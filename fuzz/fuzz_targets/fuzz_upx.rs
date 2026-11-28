#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::unpack::extract_upx(data, 2 << 20);
    let _ = scour::unpack::extract_embedded_pe(data);
    let _ = scour::unpack::has_authenticode(data);
});
