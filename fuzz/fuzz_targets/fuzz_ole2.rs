#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let streams = scour::ole2::extract_streams(data, 512 << 10, 2 << 20);
    let _ = scour::ole2::extract_ole10native_pub(data);
    let _ = scour::ole2::decompress_vba(data, 512 << 10);
    let _ = scour::vbaproject::project_texts(&streams, 512 << 10);
    let _ = scour::vbaproject::project_text(data, |_| Some(data), 512 << 10);
});
