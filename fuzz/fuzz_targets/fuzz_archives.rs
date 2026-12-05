#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::containers::extract_cab(data, 512 << 10, 2 << 20, 64);
    let _ = scour::lzh::extract_lzh(data, 512 << 10, 2 << 20, 64);
    let _ = scour::chm::extract_chm(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_cpio(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_tnef(data, 512 << 10, 2 << 20);
    let _ = scour::containers::extract_szdd(data, 512 << 10);
    let _ = scour::containers::extract_binhex(data, 512 << 10);
    let _ = scour::containers::extract_zip_bzip2_entries(data, 512 << 10, 2 << 20);
    let _ = scour::containers::extract_7z(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_iso9660(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_xar(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_zstd(data, 512 << 10);
    let _ = scour::containers::extract_lz4(data, 512 << 10);
    let _ = scour::containers::extract_ar(data, 512 << 10, 2 << 20, 64);
    let _ = scour::containers::extract_rpm_payload(data);
    let _ = scour::dmg::extract_dmg(data, 512 << 10, 2 << 20, 64);
    let _ = scour::hfs::extract_hfsplus(data, 512 << 10, 2 << 20, 64);
    let _ = scour::screnc::decode(data, 0);
    if let Some(pos) = data.windows(4).position(|w| w == b"#@~^") {
        let _ = scour::screnc::decode(data, pos + 4);
    }
    scour::fuzzing::fuzz_archive_engine(data);
});
