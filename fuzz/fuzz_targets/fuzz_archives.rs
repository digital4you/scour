#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::containers::extract_cab(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_cpio(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_tnef(data, 512 << 10, 2 << 20);
    let _ = scour::containers::extract_szdd(data, 512 << 10);
    let _ = scour::containers::extract_binhex(data, 512 << 10);
    let _ = scour::containers::extract_zip_bzip2_entries(data, 512 << 10, 2 << 20);
    let _ = scour::containers::extract_7z(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_iso9660(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_xar(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_zstd(data, 512 << 10);
});
