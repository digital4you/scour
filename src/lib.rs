#[cfg(feature = "endpoint")]
pub mod agent;
pub mod cache;
pub mod compile;
pub mod config;
pub mod containers;
pub mod cvd;
pub mod db;
pub mod engine;
pub mod filetype;
pub mod http;
pub mod img;
pub mod mime;
pub mod ole2;
pub mod pattern;
pub mod pdf;
pub mod rar;
pub mod sandbox;
pub mod server;
pub mod unpack;
#[cfg(feature = "endpoint")]
pub mod update;
pub mod yara;
#[cfg(test)]
mod tests;

pub fn memstats() -> String {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let get = |k: &str| {
        s.lines()
            .find(|l| l.starts_with(k))
            .map(|l| l[k.len()..].trim().to_string())
            .unwrap_or_default()
    };
    format!(
        "VmRSS {} (anon {}, file-backed {}), VmHWM {}",
        get("VmRSS:"),
        get("RssAnon:"),
        get("RssFile:"),
        get("VmHWM:")
    )
}

/// Unified fuzz entrypoints shared by `cargo-fuzz` targets (`fuzz/`) and `fuzz_runner`.
pub mod fuzzing {
    use crate::{containers, engine, filetype, img, mime, ole2, pattern, pdf, yara};

    const FUZZ_ONE: usize = 512 << 10;
    const FUZZ_TOT: usize = 2 << 20;
    const FUZZ_FILES: usize = 64;

    /// Hammer every standalone format parser & unpacker on arbitrary untrusted bytes.
    pub fn fuzz_all_parsers(data: &[u8]) {
        let kind = filetype::detect(data);
        let _ = filetype::detected_label(data, kind);
        if let Some(pe) = filetype::pe_info(data) {
            let _ = containers::pe_overlay(data, &pe);
        }
        let _ = filetype::elf_info(data);
        let _ = filetype::macho_info(data);
        let _ = filetype::archive(data);
        let _ = filetype::normalize_text(data);
        let _ = filetype::normalize_html(data);

        let _ = mime::extract_parts(data, FUZZ_ONE);
        let _ = pdf::analyze_pdf(data, FUZZ_ONE, FUZZ_TOT);
        let _ = pdf::decode_ascii_hex(data, FUZZ_ONE);
        let _ = pdf::decode_ascii85(data, FUZZ_ONE);
        let _ = pdf::decode_lzw(data, true, FUZZ_ONE);
        let _ = ole2::extract_streams(data, FUZZ_ONE, FUZZ_TOT);
        let _ = ole2::extract_ole10native_pub(data);
        let _ = ole2::decompress_vba(data, FUZZ_ONE);
        let _ = img::fuzzy_image_hash(data);
        let _ = img::pe_version_info(data);
        let _ = img::pe_icon_signatures(data);

        let _ = containers::extract_cab(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_cpio(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_tnef(data, FUZZ_ONE, FUZZ_TOT);
        let _ = containers::extract_szdd(data, FUZZ_ONE);
        let _ = containers::extract_binhex(data, FUZZ_ONE);
        let _ = containers::extract_zip_bzip2_entries(data, FUZZ_ONE, FUZZ_TOT);
        let _ = containers::extract_7z(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_iso9660(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_xar(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_zstd(data, FUZZ_ONE);
        let _ = crate::rar::extract_rar(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = crate::unpack::extract_upx(data, FUZZ_ONE);
        let _ = crate::unpack::extract_nsis(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = crate::unpack::extract_embedded_pe(data);
        let _ = crate::unpack::has_authenticode(data);
        let _ = containers::extract_lnk_info(data, FUZZ_ONE);
        let _ = containers::extract_rtf_objects(data, FUZZ_ONE, FUZZ_TOT);
        let _ = containers::extract_onenote_files(data, FUZZ_ONE, FUZZ_TOT);
        let _ = containers::find_trailing_zip(data);
        let _ = containers::detect_svg_script(data);
        let _ = containers::extract_data_uris(data, FUZZ_ONE, FUZZ_TOT);
        let _ = containers::extract_deobfuscated_blobs(data, FUZZ_ONE, FUZZ_TOT);
        let _ = containers::shannon_entropy(data);
    }

    /// Hammer the full recursive scanner with strict policy alerts enabled.
    pub fn fuzz_scanner(db: &crate::db::Db, data: &[u8]) {
        let lim = engine::Limits {
            max_file_size: 4 << 20,
            max_scan_size: 8 << 20,
            max_recursion: 8,
            max_files: 64,
            alert_encrypted: true,
            alert_exceeds_max: true,
            alert_macros: true,
            alert_pdf_js: true,
            alert_svg_script: true,
            alert_polyglot: true,
            alert_lnk: true,
        };
        let mut sc = engine::Scanner::new(db, &lim);
        let _ = sc.scan_report(data, true);
    }

    /// Hammer hex pattern, YARA, `.ign2` glob, and MIME-mismatch parsers on arbitrary bytes.
    pub fn fuzz_sig_parsers(data: &[u8]) {
        if let Ok(s) = std::str::from_utf8(data) {
            let _ = pattern::parse(s);
            let _ = yara::parse_yara_file(s);
            let _ = crate::http::is_mime_mismatch(s, "pe");
            if let Some((pat, text)) = s.split_once('\n') {
                let _ = crate::compile::glob_match(pat, text);
            } else {
                let _ = crate::compile::glob_match(s, "Yara.INDICATOR_Suspicious_Payload_Test");
            }
        }
    }

    /// Hammer `.scdb` binary validation and `scour agent` JSON/quarantine parsers on arbitrary bytes.
    pub fn fuzz_agent_and_db(data: &[u8]) {
        let _ = crate::db::Db::validate_scdb_bytes(data);
        #[cfg(feature = "endpoint")]
        crate::agent::fuzz_agent_parsers(data);
    }

    /// Hammer HTTP/1.1 request, chunked-body, multipart, and auth parsers on arbitrary bytes.
    pub fn fuzz_http(data: &[u8]) {
        crate::http::fuzz_http_parsers(data);
    }
}
