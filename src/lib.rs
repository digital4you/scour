#[cfg(feature = "endpoint")]
pub mod agent;
pub mod audit;
pub mod cache;
pub mod cdr;
pub mod chm;
pub mod ci;
pub mod compile;
pub mod config;
pub mod containers;
pub mod cvd;
pub mod db;
pub mod delta;
pub mod detonate;
pub mod digests;
pub mod dmg;
pub mod edr;
pub mod engine;
pub mod filetype;
pub mod heur;
pub mod hfs;
pub mod http;
pub mod icap;
pub mod img;
pub mod immune;
pub mod lzh;
pub mod lzx;
pub mod mime;
pub mod ml;
pub mod model;
#[cfg(feature = "endpoint")]
pub mod native_host;
pub mod net_graph;
pub mod ole2;
pub mod pattern;
pub mod pdf;
pub mod posture;
pub mod prompt_shield;
pub mod qr;
pub mod rar;
pub mod sandbox;
pub mod screnc;
pub mod server;
pub mod shield;
pub mod sim;
pub mod soc;
pub mod timemachine;
pub mod unpack;
#[cfg(feature = "endpoint")]
pub mod update;
pub mod url;
pub mod vaccine;
pub mod vbaproject;
mod vbaproject_cp;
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
    use crate::{containers, engine, filetype, img, mime, ole2, pattern, pdf, vbaproject, yara};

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
        let _ = vbaproject::project_texts(&ole2::extract_streams(data, FUZZ_ONE, FUZZ_TOT), FUZZ_ONE);
        let _ = vbaproject::project_text(data, |_| Some(data), FUZZ_ONE);
        let _ = img::fuzzy_image_hash(data);
        let _ = img::pe_version_info(data);
        let _ = img::pe_icon_signatures(data);

        let _ = containers::extract_cab(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = crate::lzh::extract_lzh(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = crate::chm::extract_chm(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_cpio(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_tnef(data, FUZZ_ONE, FUZZ_TOT);
        let _ = containers::extract_szdd(data, FUZZ_ONE);
        let _ = containers::extract_binhex(data, FUZZ_ONE);
        let _ = containers::extract_zip_bzip2_entries(data, FUZZ_ONE, FUZZ_TOT);
        let _ = containers::extract_7z(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_iso9660(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_xar(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = crate::dmg::extract_dmg(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = crate::hfs::extract_hfsplus(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_zstd(data, FUZZ_ONE);
        let _ = containers::extract_lz4(data, FUZZ_ONE);
        let _ = containers::extract_ar(data, FUZZ_ONE, FUZZ_TOT, FUZZ_FILES);
        let _ = containers::extract_rpm_payload(data);
        let _ = crate::screnc::decode(data, 0);
        if let Some(pos) = memchr::memmem::find(data, b"#@~^") {
            let _ = crate::screnc::decode(data, pos + 4);
        }
        let _ = crate::prompt_shield::analyze(data);
        let _ = crate::cdr::sanitize(data, &crate::cdr::CdrOptions::default());
        let _ = crate::qr::decode_qr_from_bytes(data);
        if data.len() >= 21 * 21 + 2 {
            // Directly fuzz QR luma binarization, finder detection, affine sampler, BCH & GF(256) RS!
            let w = 21 + (data[0] as usize % 80);
            let h = 21 + (data[1] as usize % 80);
            let payload = &data[2..];
            if payload.len() >= w * h {
                let _ = crate::qr::decode_qr_from_luma(w, h, &payload[..w * h]);
            }
        }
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
        crate::url::extract::fuzz_extract(data);
        crate::url::phish::fuzz_phish(data);
        crate::sim::build::fuzz_lists(data);
        crate::heur::fuzz(data);
    }

    /// Exercise `engine::Scanner`'s archive recursion paths (`Gzip` multi-stream recovery, `Zip` +
    /// orphan LFH + CD/LFH check, `Tar` GNU/PAX, `Xz`, `Bzip2`, trailing/prefix embedded archives)
    /// against an empty DB without signature/URL/similarity overhead — high throughput for `fuzz_archives`.
    pub fn fuzz_archive_engine(data: &[u8]) {
        static EMPTY_DB: std::sync::OnceLock<crate::db::Db> = std::sync::OnceLock::new();
        let db = EMPTY_DB.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("scour-fuzz-empty-{}", std::process::id()));
            let _ = std::fs::create_dir_all(&dir);
            let ndb = dir.join("empty.ndb");
            let scdb = dir.join("empty.scdb");
            let _ = std::fs::write(&ndb, "");
            crate::compile::compile(&[ndb], &scdb).expect("compile empty fuzz db");
            crate::db::Db::open(&scdb).expect("open empty fuzz db")
        });
        let lim = engine::Limits {
            max_file_size: 1 << 20,
            max_scan_size: 2 << 20,
            max_recursion: 6,
            max_files: 32,
            max_scan_ms: 0,
            phishing: crate::url::extract::Policy::Off,
            file_heuristics: crate::url::extract::Policy::Off,
            ..engine::Limits::default()
        };
        let mut sc = engine::Scanner::new(db, &lim);
        let _ = sc.scan(data);
    }

    /// Hammer the full recursive scanner with strict policy alerts enabled.
    pub fn fuzz_scanner(db: &crate::db::Db, data: &[u8]) {
        let lim = engine::Limits {
            max_file_size: 4 << 20,
            max_scan_size: 8 << 20,
            max_recursion: 8,
            max_files: 64,
            max_scan_ms: 0,
            alert_encrypted: true,
            alert_exceeds_max: true,
            alert_macros: true,
            alert_pdf_js: true,
            alert_svg_script: true,
            alert_polyglot: true,
            alert_lnk: true,
            alert_prompt_injection: true,
            skip_unsized_hashes: false,
            max_image_pixels: 0,
            phishing: crate::url::extract::Policy::Alert,
            phishing_opts: crate::url::phish::Options { ssl: true, cloak: true },
            file_heuristics: crate::url::extract::Policy::Alert,
        };
        let mut sc = engine::Scanner::new(db, &lim);
        let _ = sc.scan_report(data, true);
    }

    /// The scanner with URL extraction and lookups (alert policy), first-match and all-match.
    pub fn fuzz_scanner_urls(db: &crate::db::Db, url_db: &crate::url::db::UrlDb, data: &[u8]) {
        let lim = engine::Limits { max_file_size: 4 << 20, max_scan_size: 8 << 20, max_recursion: 8, max_files: 64, ..engine::Limits::default() };
        let mut sc = engine::Scanner::new(db, &lim);
        sc.check_urls(url_db, crate::url::extract::Policy::Alert);
        let _ = sc.scan(data);
        let _ = sc.take_url_report();
        let _ = sc.scan_report(data, true);
    }

    /// The scanner with similarity checks (alert policy, wide thresholds), first-match and all-match.
    pub fn fuzz_scanner_sim(db: &crate::db::Db, sim_db: &crate::sim::db::SimDb, data: &[u8]) {
        let lim = engine::Limits { max_file_size: 4 << 20, max_scan_size: 8 << 20, max_recursion: 8, max_files: 64, ..engine::Limits::default() };
        let opts = crate::sim::MatchOptions { policy: crate::url::extract::Policy::Alert, tlsh_max: Some(300), ssdeep_min: Some(1), budget: 1.0 };
        let mut sc = engine::Scanner::new(db, &lim);
        sc.check_similarity(sim_db, opts);
        let mut hits: Vec<String> = sc.scan(data).into_iter().collect();
        if let Some(r) = sc.take_sim_report() {
            crate::sim::apply_alerts(&r, &mut hits, false);
            let _ = r.json();
        }
        sc.check_similarity(sim_db, opts);
        let _ = sc.scan_report(data, true);
        let _ = sc.take_sim_report();
    }

    /// Hammer hex pattern, YARA, `.ign2` glob, and MIME-mismatch parsers on arbitrary bytes.
    pub fn fuzz_sig_parsers(data: &[u8]) {
        let _ = yara::parse_yara_file(data);
        if let Ok(s) = std::str::from_utf8(data) {
            let _ = pattern::parse(s);
            let _ = crate::http::is_mime_mismatch(s, "pe");
            if let Some((pat, text)) = s.split_once('\n') {
                let _ = crate::compile::glob_match(pat, text);
            } else {
                let _ = crate::compile::glob_match(s, "Yara.INDICATOR_Suspicious_Payload_Test");
            }
        }
    }

    /// Hammer `.scdb` (full and delta) and URL database validation, URL canonicalisation/unwrapping, URL feed
    /// parsing and download checks, and `scour agent` JSON/quarantine parsers on arbitrary bytes.
    pub fn fuzz_agent_and_db(data: &[u8]) {
        let _ = crate::db::Db::validate_scdb_bytes(data);
        let _ = crate::db::Db::validate_delta_bytes(data);
        crate::url::fuzz_url(data);
        #[cfg(feature = "endpoint")]
        crate::agent::fuzz_agent_parsers(data);
        #[cfg(feature = "endpoint")]
        crate::update::fuzz_url_feed(data);
        #[cfg(feature = "endpoint")]
        crate::native_host::fuzz_native_host(data);
    }

    /// Hammer HTTP/1.1 + ICAP/1.0 request, chunked-body, multipart, and auth parsers on arbitrary bytes.
    pub fn fuzz_http(data: &[u8]) {
        crate::http::fuzz_http_parsers(data);
        crate::icap::fuzz_icap_parsers(data);
    }

    /// Focused high-throughput fuzz target for all v0.9.0 attack surfaces:
    /// QR decoder (encoded images + raw luma), CDR (normal + strict: PNG/PDF/OOXML/ODF/SVG/recursive ZIP),
    /// ICAP/1.0 wire framing, Prompt Shield / BiDi / Unicode Tag stego, x86_64 Micro-Emulator,
    /// Byte-CNN `.scnn` deserializer & inference, and Native Messaging IPC framing.
    pub fn fuzz_v090_surfaces(data: &[u8]) {
        let _ = crate::qr::decode_qr_from_bytes(data);
        if data.len() >= 21 * 21 + 2 {
            let w = 21 + (data[0] as usize % 96);
            let h = 21 + (data[1] as usize % 96);
            let payload = &data[2..];
            if payload.len() >= w * h {
                let _ = crate::qr::decode_qr_from_luma(w, h, &payload[..w * h]);
            }
        }
        let _ = crate::cdr::sanitize(data, &crate::cdr::CdrOptions::default());
        let _ = crate::cdr::sanitize(data, &crate::cdr::CdrOptions { strict: true, strip_prompts: true });
        let _ = crate::prompt_shield::analyze(data);
        crate::icap::fuzz_icap_parsers(data);
        #[cfg(feature = "endpoint")]
        crate::native_host::fuzz_native_host(data);
        let _ = crate::ml::micro_emu::emulate_x86_64(data, 4096);
        let _ = crate::ml::byte_cnn::ByteCnnModel::from_bytes(data);
        if let Some(cnn) = crate::ml::embedded_byte_cnn() {
            let _ = cnn.evaluate(data);
        }
    }
}
