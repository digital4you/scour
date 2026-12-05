#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::screnc::decode(data, 0);
    if let Some(pos) = data.windows(4).position(|w| w == b"#@~^") {
        let _ = scour::screnc::decode(data, pos + 4);
    }
    let _ = scour::containers::extract_deobfuscated_blobs(data, 512 << 10, 2 << 20);
    let _ = scour::containers::extract_data_uris(data, 512 << 10, 2 << 20);
    let _ = scour::containers::detect_svg_script(data);
});
