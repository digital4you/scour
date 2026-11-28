#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::containers::extract_rtf_objects(data, 512 << 10, 2 << 20);
    let _ = scour::containers::extract_onenote_files(data, 512 << 10, 2 << 20);
    let _ = scour::containers::extract_lnk_info(data, 256 << 10);
    let _ = scour::containers::find_trailing_zip(data);
    let _ = scour::containers::detect_svg_script(data);
    let _ = scour::containers::extract_data_uris(data, 512 << 10, 2 << 20);
    let _ = scour::containers::extract_deobfuscated_blobs(data, 512 << 10, 2 << 20);
    let _ = scour::filetype::normalize_html(data);
    let _ = scour::filetype::normalize_text(data);
});
