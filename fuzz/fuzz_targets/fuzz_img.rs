#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = scour::img::fuzzy_image_hash(data);
    let _ = scour::img::pe_version_info(data);
    let _ = scour::img::pe_icon_signatures(data);
    if let Some(pe) = scour::filetype::pe_info(data) {
        let _ = scour::containers::pe_overlay(data, &pe);
    }
    let _ = scour::filetype::elf_info(data);
    let _ = scour::filetype::macho_info(data);
});
