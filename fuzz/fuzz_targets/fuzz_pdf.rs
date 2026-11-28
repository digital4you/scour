#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::pdf::analyze_pdf(data, 512 << 10, 2 << 20);
    let _ = scour::pdf::decode_ascii_hex(data, 256 << 10);
    let _ = scour::pdf::decode_ascii85(data, 256 << 10);
    let _ = scour::pdf::decode_lzw(data, true, 256 << 10);
});
