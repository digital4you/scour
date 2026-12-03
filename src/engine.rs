//! Scanning: file hashes, PE section hashes, fuzzy image hashes, PE icons & VersionInfo,
//! 64-bit blocked-Bloom trigger-indexed content scanning, fixed-offset fast path,
//! lazy short-circuiting logical + PCRE + ByteCmp evaluation, heuristic alerts,
//! and archive/MIME/OLE2+VBA/PDF/HTML-data-URI unpacking.

use crate::db::*;
use crate::filetype::{self, Archive, ExeInfo, Kind};
use crate::pattern::{self, is_word, Matcher, EV, LOWER};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::io::Read;

const VERIFY_BUDGET: u32 = 20_000;
const MAX_ZIP_RESERVE: usize = 1 << 20;

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_file_size: u64,
    pub max_scan_size: u64,
    pub max_recursion: u32,
    pub max_files: u32,
    pub alert_encrypted: bool,
    pub alert_exceeds_max: bool,
    pub alert_macros: bool,
    pub alert_pdf_js: bool,
    pub alert_svg_script: bool,
    pub alert_polyglot: bool,
    pub alert_lnk: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_size: 100 << 20,
            max_scan_size: 400 << 20,
            max_recursion: 17,
            max_files: 10_000,
            alert_encrypted: false,
            alert_exceeds_max: false,
            alert_macros: false,
            alert_pdf_js: false,
            alert_svg_script: false,
            alert_polyglot: false,
            alert_lnk: false,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ScanSignals {
    pub archive_entries: u32,
    pub has_macros: bool,
    pub has_pdf_js: bool,
    pub has_svg_script: bool,
    pub is_encrypted: bool,
    pub is_polyglot: bool,
    pub has_external_rels: bool,
    pub suspicious_lnk: bool,
    pub signed: bool,
}

#[derive(Clone, Debug)]
pub struct ScanReport {
    pub matches: Vec<String>,
    pub detected_type: &'static str,
    pub entropy: f32,
    pub signals: ScanSignals,
}

pub struct AttachmentFinding {
    pub part: String,
    pub filename: Option<String>,
    pub matches: Vec<String>,
}

pub struct Scanner<'a> {
    pub(crate) image_budget: Option<&'a crate::img::ImageBudget>,
    reporting: bool,
    db: &'a Db,
    limits: &'a Limits,
    scanned_bytes: u64,
    scanned_files: u32,
    allmatch: bool,
    matches: Vec<String>,
    attachment_findings: Option<Vec<AttachmentFinding>>,
    signals: ScanSignals,
    top_type: &'static str,
}

struct Obj<'b> {
    data: &'b [u8],
    kind: Kind,
    exe: Option<ExeInfo>,
    container: u32,
    hashes: [Option<Vec<u8>>; 3],
    /// Lazily extracted PE `RT_VERSION` bytes (only computed if a `VI:` subsig is evaluated).
    vi_data: OnceCell<Option<Vec<u8>>>,
    /// Lazily extracted PE icon signatures (only computed if an `IconGroup` rule triggers).
    pe_icons: OnceCell<Vec<[u8; 62]>>,
}

impl<'b> Obj<'b> {
    fn new(data: &'b [u8], kind: Kind, exe: Option<ExeInfo>, container: u32) -> Self {
        Obj {
            data,
            kind,
            exe,
            container,
            hashes: [None, None, None],
            vi_data: OnceCell::new(),
            pe_icons: OnceCell::new(),
        }
    }

    fn hash(&mut self, algo: u32) -> &[u8] {
        let data = self.data;
        self.hashes[algo as usize].get_or_insert_with(|| match algo {
            HA_MD5 => Md5::digest(data).to_vec(),
            HA_SHA1 => Sha1::digest(data).to_vec(),
            _ => Sha256::digest(data).to_vec(),
        })
    }

    fn version_info(&self) -> Option<&[u8]> {
        self.vi_data
            .get_or_init(|| if self.kind == Kind::Pe { crate::img::pe_version_info(self.data) } else { None })
            .as_deref()
    }

    fn icons(&self) -> &[[u8; 62]] {
        self.pe_icons
            .get_or_init(|| if self.kind == Kind::Pe { crate::img::pe_icon_signatures(self.data) } else { Vec::new() })
            .as_slice()
    }
}

fn hash_bytes(algo: u32, data: &[u8]) -> Vec<u8> {
    match algo {
        HA_MD5 => Md5::digest(data).to_vec(),
        HA_SHA1 => Sha1::digest(data).to_vec(),
        _ => Sha256::digest(data).to_vec(),
    }
}

impl<'a> Scanner<'a> {
    pub fn new(db: &'a Db, limits: &'a Limits) -> Self {
        Scanner {
            image_budget: None,
            reporting: false,
            db,
            limits,
            scanned_bytes: 0,
            scanned_files: 0,
            allmatch: false,
            matches: Vec::new(),
            attachment_findings: None,
            signals: ScanSignals::default(),
            top_type: "binary",
        }
    }

    pub fn scan(&mut self, data: &[u8]) -> Option<String> {
        self.reporting = false;
        self.allmatch = false;
        self.matches.clear();
        self.signals = ScanSignals::default();
        self.scan_obj(data, 0, CONT_NONE);
        self.matches.pop()
    }

    pub fn scan_all(&mut self, data: &[u8]) -> Vec<String> {
        self.reporting = false;
        self.allmatch = true;
        self.matches.clear();
        self.signals = ScanSignals::default();
        self.scan_obj(data, 0, CONT_NONE);
        std::mem::take(&mut self.matches)
    }

    pub fn scan_report(&mut self, data: &[u8], allmatch: bool) -> ScanReport {
        self.reporting = true;
        self.allmatch = allmatch;
        self.matches.clear();
        self.signals = ScanSignals::default();
        let top_kind = filetype::detect(data);
        self.top_type = filetype::detected_label(data, top_kind);
        self.scan_obj(data, 0, CONT_NONE);
        let entropy = crate::containers::shannon_entropy(data);
        ScanReport {
            matches: std::mem::take(&mut self.matches),
            detected_type: self.top_type,
            entropy,
            signals: std::mem::take(&mut self.signals),
        }
    }

    pub(crate) fn scan_email_report(&mut self, data: &[u8]) -> (ScanReport, Vec<AttachmentFinding>) {
        self.attachment_findings = Some(Vec::new());
        let report = self.scan_report(data, true);
        (report, self.attachment_findings.take().unwrap_or_default())
    }

    fn scan_attachment(&mut self, bytes: &[u8], depth: u32, attachment: &crate::mime::Attachment) {
        // A signature can appear in the parent and in several different attachments.
        let message_matches = std::mem::take(&mut self.matches);
        self.scan_obj(bytes, depth, CONT_MAIL);
        let hits = std::mem::replace(&mut self.matches, message_matches);
        if hits.is_empty() { return; }
        for name in &hits {
            if !self.matches.contains(name) { self.matches.push(name.clone()); }
        }
        let findings = self.attachment_findings.as_mut().expect("attachment details requested");
        if let Some(existing) = findings.iter_mut().find(|f| f.part == attachment.part && f.filename == attachment.filename) {
            for name in hits {
                if !existing.matches.contains(&name) { existing.matches.push(name); }
            }
        } else {
            findings.push(AttachmentFinding { part: attachment.part.clone(), filename: attachment.filename.clone(), matches: hits });
        }
    }

    #[inline]
    fn done(&self) -> bool {
        !self.allmatch && !self.matches.is_empty()
    }

    fn is_allowlisted(&self, obj: &mut Obj) -> bool {
        let size = obj.data.len() as u64;
        for algo in [HA_MD5, HA_SHA1, HA_SHA256] {
            if let Some(t) = self.db.hash_table(HK_FP, algo) {
                if t.wants_size(size) && t.lookup(obj.hash(algo), size).is_some() {
                    return true;
                }
            }
        }
        false
    }

    fn record_hit_name(&mut self, obj: &mut Obj, name: String) -> bool {
        if self.is_allowlisted(obj) {
            return true;
        }
        if !self.matches.contains(&name) {
            self.matches.push(name);
        }
        self.done()
    }

    fn record_hit(&mut self, obj: &mut Obj, name_off: u32) -> bool {
        let name = self.db.name(name_off).to_string();
        self.record_hit_name(obj, name)
    }

    fn record_heuristic(&mut self, name: &str) -> bool {
        let s = name.to_string();
        if !self.matches.contains(&s) {
            self.matches.push(s);
        }
        self.done()
    }

    fn scan_obj(&mut self, data: &[u8], depth: u32, container: u32) {
        if self.done() { return; }
        if data.len() as u64 > self.limits.max_file_size {
            if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize"); }
            return;
        }
        if self.scanned_files >= self.limits.max_files {
            if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxFiles"); }
            return;
        }
        if self.scanned_bytes.saturating_add(data.len() as u64) > self.limits.max_scan_size {
            if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxScanSize"); }
            return;
        }
        self.scanned_files += 1;
        self.scanned_bytes = self.scanned_bytes.saturating_add(data.len() as u64);

        let kind = filetype::detect(data);
        let exe = match kind {
            Kind::Pe => filetype::pe_info(data),
            Kind::Elf => filetype::elf_info(data),
            Kind::MachO => filetype::macho_info(data),
            _ => None,
        };
        let mut obj = Obj::new(data, kind, exe, container);
        let size = data.len() as u64;

        // 1. whole-file hashes (skip < 5 bytes matching ClamAV's CL_MIN_FILE_SIZE to avoid bogus 2-byte hash FPs)
        if size >= 5 {
            let want_md5 = self.db.hash_table(HK_FILE, HA_MD5).filter(|t| t.wants_size(size));
            let want_sha1 = self.db.hash_table(HK_FILE, HA_SHA1).filter(|t| t.wants_size(size));
            let want_sha256 = self.db.hash_table(HK_FILE, HA_SHA256).filter(|t| t.wants_size(size));
            let needed_cnt = want_md5.is_some() as u8 + want_sha1.is_some() as u8 + want_sha256.is_some() as u8;
            if needed_cnt >= 2 {
                let mut h_md5 = want_md5.is_some().then(Md5::new);
                let mut h_sha1 = want_sha1.is_some().then(Sha1::new);
                let mut h_sha256 = want_sha256.is_some().then(Sha256::new);
                for chunk in data.chunks(64 << 10) {
                    if let Some(h) = &mut h_md5 { h.update(chunk); }
                    if let Some(h) = &mut h_sha1 { h.update(chunk); }
                    if let Some(h) = &mut h_sha256 { h.update(chunk); }
                }
                if let Some(h) = h_md5 { obj.hashes[HA_MD5 as usize] = Some(h.finalize().to_vec()); }
                if let Some(h) = h_sha1 { obj.hashes[HA_SHA1 as usize] = Some(h.finalize().to_vec()); }
                if let Some(h) = h_sha256 { obj.hashes[HA_SHA256 as usize] = Some(h.finalize().to_vec()); }
            }
            for (algo, tbl) in [(HA_MD5, want_md5), (HA_SHA1, want_sha1), (HA_SHA256, want_sha256)] {
                if let Some(t) = tbl {
                    if let Some(n) = t.lookup(obj.hash(algo), size) {
                        if self.record_hit(&mut obj, n) { return; }
                    }
                }
            }
        }

        // 2. PE section hashes
        if kind == Kind::Pe {
            let sections: Vec<_> = obj.exe.as_ref().map(|e| e.sections.clone()).unwrap_or_default();
            for s in sections {
                let (o, l) = (s.raw_off as usize, s.raw_size as usize);
                if l == 0 || o.checked_add(l).is_none_or(|e| e > data.len()) { continue; }
                for algo in [HA_MD5, HA_SHA1, HA_SHA256] {
                    if let Some(t) = self.db.hash_table(HK_PESECT, algo) {
                        if t.wants_size(l as u64) {
                            if let Some(n) = t.lookup(&hash_bytes(algo, &data[o..o + l]), l as u64) {
                                if self.record_hit(&mut obj, n) { return; }
                            }
                        }
                    }
                }
            }
        }

        // 2b. Fuzzy image hash (`fuzzy_img#...`) on graphics files
        if kind == Kind::Graphics && self.db.has_fuzzy_imgs() {
            if let Some(fhash) = crate::img::fuzzy_image_hash_with_budget(data, self.image_budget) {
                let mut fhits = Vec::new();
                self.db.fuzzy_img_lookup(fhash, &mut fhits);
                for sig_id in fhits {
                    if let Some(sig) = self.db.sig(sig_id) {
                        if self.cons_ok(&sig, &obj) && self.record_hit(&mut obj, sig.name_off()) {
                            return;
                        }
                    }
                }
            }
        }

        // 3. content signatures (raw targets — include raw HTML so literal `&nbsp;` & spacing match,
        // while Target:7 Text runs on lowercased `normalize_text` matching ClamAV's `textnorm.c`)
        let text_like = matches!(kind, Kind::Html | Kind::Mail | Kind::Text);
        let raw_t1 = if kind != Kind::Any && kind != Kind::Text { Some(kind as u32) } else { None };
        let mut triggered_ldbs: Vec<(u32, u32)> = Vec::new();
        let mut matched_ndbs: Vec<u32> = Vec::new();
        self.scan_patterns(data, 0, raw_t1, &obj, &mut matched_ndbs, &mut triggered_ldbs);
        let extra_raw_t = match container {
            CONT_OLE2 if raw_t1 != Some(Kind::Ole2 as u32) => Some(Kind::Ole2 as u32),
            CONT_PDF if raw_t1 != Some(Kind::Pdf as u32) => Some(Kind::Pdf as u32),
            _ => None,
        };
        if let Some(ct) = extra_raw_t {
            self.scan_patterns(data, ct, None, &obj, &mut matched_ndbs, &mut triggered_ldbs);
        }
        // Include tiny unanchorable fallback LDB list for active targets
        for chunk in self.db.fallback_ldbs().chunks_exact(2) {
            let ft = chunk[0];
            let sid = chunk[1];
            if ft == 0 || Some(ft) == raw_t1 || Some(ft) == extra_raw_t {
                triggered_ldbs.push((sid, u32::MAX));
            }
        }
        for sig_id in matched_ndbs.drain(..) {
            if let Some(sig) = self.db.sig(sig_id) {
                if self.record_hit(&mut obj, sig.name_off()) { return; }
            }
        }
        if !triggered_ldbs.is_empty() {
            self.eval_triggered_ldbs(&mut triggered_ldbs, data, &mut obj);
            if self.done() { return; }
        }

        // 4. normalized text/HTML/mail content signatures
        let has_text_rules = self.db.has_patterns_for(Kind::Text);
        if text_like && (has_text_rules || self.db.has_patterns_for(kind)) {
            let (mut norm, text_differs) = if kind == Kind::Html {
                filetype::normalize_html_for_scan(data)
            } else {
                (filetype::normalize_text(data), false)
            };
            let norm_t1 = if kind != Kind::Text { Some(kind as u32) } else { None };
            let nobj = Obj::new(&norm, kind, None, container);
            triggered_ldbs.clear();
            matched_ndbs.clear();
            self.scan_patterns(&norm, Kind::Text as u32, norm_t1, &nobj, &mut matched_ndbs, &mut triggered_ldbs);
            for chunk in self.db.fallback_ldbs().chunks_exact(2) {
                let ft = chunk[0];
                let sid = chunk[1];
                if ft == Kind::Text as u32 || Some(ft) == norm_t1 {
                    triggered_ldbs.push((sid, u32::MAX));
                }
            }
            for sig_id in matched_ndbs.drain(..) {
                if let Some(sig) = self.db.sig(sig_id) {
                    if self.record_hit(&mut obj, sig.name_off()) { return; }
                }
            }
            if !triggered_ldbs.is_empty() {
                let mut found_names = Vec::new();
                self.collect_triggered_ldbs(&mut triggered_ldbs, &norm, &nobj, &mut found_names);
                for name in found_names {
                    if self.record_hit_name(&mut obj, name) { return; }
                }
            }
            if text_differs && has_text_rules {
                filetype::normalize_text_into(data, &mut norm);
                let tobj = Obj::new(&norm, kind, None, container);
                triggered_ldbs.clear();
                matched_ndbs.clear();
                self.scan_patterns(&norm, Kind::Text as u32, None, &tobj, &mut matched_ndbs, &mut triggered_ldbs);
                for sig_id in matched_ndbs.drain(..) {
                    if let Some(sig) = self.db.sig(sig_id) {
                        if self.record_hit(&mut obj, sig.name_off()) { return; }
                    }
                }
                if !triggered_ldbs.is_empty() {
                    let mut found_names = Vec::new();
                    self.collect_triggered_ldbs(&mut triggered_ldbs, &norm, &tobj, &mut found_names);
                    for name in found_names {
                        if self.record_hit_name(&mut obj, name) { return; }
                    }
                }
            }
        }

        // 5. archives, deep containers, polyglots, overlays & script deobfuscation
        if depth < self.limits.max_recursion {
            if let Some(a) = filetype::archive(data) {
                self.scan_archive(a, data, depth);
            } else if crate::containers::is_rtf(data) {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                for obj_bytes in crate::containers::extract_rtf_objects(data, max_one, max_tot) {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    self.scan_obj(&obj_bytes, depth + 1, CONT_RTF);
                }
            } else if crate::containers::is_onenote(data) {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                for emb in crate::containers::extract_onenote_files(data, max_one, max_tot) {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    self.scan_obj(&emb, depth + 1, CONT_OTHER);
                }
            } else if crate::containers::is_lnk(data) {
                let (cmd_text, suspicious) = crate::containers::extract_lnk_info(data, 64 << 10);
                if suspicious {
                    self.signals.suspicious_lnk = true;
                    if self.limits.alert_lnk && self.record_heuristic("Heuristics.Policy.SuspiciousLnk") {
                        return;
                    }
                }
                if !cmd_text.is_empty() && self.scanned_files < self.limits.max_files {
                    self.scan_obj(cmd_text.as_bytes(), depth + 1, CONT_OTHER);
                }
            } else if kind == Kind::Ole2 {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                for st in crate::ole2::extract_streams(data, max_one, max_tot) {
                    if st.name.ends_with(".vba") || st.name.eq_ignore_ascii_case("vbaProject.bin") {
                        self.signals.has_macros = true;
                        if self.limits.alert_macros && self.record_heuristic("Heuristics.Policy.Macros") { return; }
                    }
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    self.scan_obj(&st.data, depth + 1, CONT_OLE2);
                }
            } else if kind == Kind::Mail {
                let max_part = self.room().min(usize::MAX as u64) as usize;
                if self.scanned_files < self.limits.max_files {
                    let details = depth == 0 && self.attachment_findings.is_some();
                    crate::mime::visit_parts(data, max_part, details, |part, owner| {
                        if let Some(owner) = owner {
                            self.scan_attachment(&part, depth + 1, owner);
                        } else {
                            self.scan_obj(&part, depth + 1, CONT_MAIL);
                        }
                        !self.done() && self.scanned_files < self.limits.max_files
                    });
                }
            } else if kind == Kind::Pdf {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                let pdf = crate::pdf::analyze_pdf(data, max_one, max_tot);
                if pdf.is_encrypted {
                    self.signals.is_encrypted = true;
                    if self.limits.alert_encrypted && self.record_heuristic("Heuristics.Encrypted.PDF") { return; }
                }
                if pdf.has_js {
                    self.signals.has_pdf_js = true;
                    if self.limits.alert_pdf_js && self.record_heuristic("Heuristics.Policy.PdfJavaScript") { return; }
                }
                for st in pdf.streams {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    self.scan_obj(&st, depth + 1, CONT_PDF);
                }
            } else if matches!(kind, Kind::Html | Kind::Text) {
                let (is_svg, has_svg_js) = crate::containers::detect_svg_script(data);
                if is_svg && has_svg_js {
                    self.signals.has_svg_script = true;
                    if self.limits.alert_svg_script && self.record_heuristic("Heuristics.Policy.SvgScript") { return; }
                }
                if matches!(kind, Kind::Html | Kind::Text) {
                    let max_uri = self.room().min(4 << 20) as usize;
                    for uri_bytes in crate::containers::extract_data_uris(data, max_uri, self.room().min(8 << 20) as usize) {
                        if self.done() || self.scanned_files >= self.limits.max_files { break; }
                        self.scan_obj(&uri_bytes, depth + 1, CONT_HTML);
                    }
                }
                // Deobfuscate HTML smuggling (`atob`), PHP `base64_decode`/`gzinflate`, PowerShell `-enc`
                let max_one = self.room().min(4 << 20) as usize;
                let max_tot = self.room().min(8 << 20) as usize;
                for blob in crate::containers::extract_deobfuscated_blobs(data, max_one, max_tot) {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    self.scan_obj(&blob, depth + 1, if kind == Kind::Html { CONT_HTML } else { CONT_OTHER });
                }
            }

            // Polyglot / SFX trailing ZIP detection (e.g. JPEG/PNG/PDF/PE with appended ZIP!)
            if !self.done() && filetype::archive(data).is_none() {
                if let Some(trailing_zip) = crate::containers::find_trailing_zip(data) {
                    self.signals.is_polyglot = true;
                    if kind != Kind::Pe && self.limits.alert_polyglot && self.record_heuristic("Heuristics.Policy.Polyglot") {
                        return;
                    }
                    self.scan_archive(Archive::Zip, trailing_zip, depth);
                }
            }

            // PE & ELF UPX unpacking + NSIS installer unpacking + PE trailing overlay scanning
            if !self.done() && matches!(kind, Kind::Pe | Kind::Elf) {
                let max_upx = self.room().min(32 << 20) as usize;
                for unpacked in crate::unpack::extract_upx(data, max_upx) {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    self.scan_obj(&unpacked, depth + 1, if kind == Kind::Pe { CONT_MSEXE } else { CONT_OTHER });
                }
            }
            if !self.done() && kind == Kind::Pe && crate::unpack::is_nsis(data) {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                let rem_files = self.limits.max_files.saturating_sub(self.scanned_files) as usize;
                for item in crate::unpack::extract_nsis(data, max_one, max_tot, rem_files) {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    self.scan_obj(&item, depth + 1, CONT_MSEXE);
                }
            }
            if !self.done() && kind == Kind::Pe {
                if depth == 0 && crate::unpack::has_authenticode(data) {
                    self.signals.signed = true;
                }
                for emb_pe in crate::unpack::extract_embedded_pe(data) {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    self.scan_obj(emb_pe, depth + 1, CONT_MSEXE);
                }
            }
            if !self.done() && kind == Kind::Pe {
                if let Some(ref exe) = obj.exe {
                    if let Some(overlay) = crate::containers::pe_overlay(data, exe) {
                        if filetype::archive(overlay).is_some()
                            || overlay.starts_with(b"MZ")
                            || overlay.starts_with(b"7z\xBC\xAF\x27\x1C")
                            || overlay.starts_with(b"{\\rtf")
                        {
                            self.scan_obj(overlay, depth + 1, CONT_MSEXE);
                        }
                    }
                }
            }
        } else if self.limits.alert_exceeds_max && (filetype::archive(data).is_some() || matches!(kind, Kind::Ole2 | Kind::Mail | Kind::Pdf)) {
            self.record_heuristic("Heuristics.Limits.Exceeded.MaxRecursion");
        }
    }

    fn room(&self) -> u64 {
        self.limits.max_file_size.min(self.limits.max_scan_size.saturating_sub(self.scanned_bytes))
    }

    fn scan_archive(&mut self, a: Archive, data: &[u8], depth: u32) {
        match a {
            Archive::Gzip => {
                let lim = self.room();
                let mut out = Vec::new();
                let _ = flate2::read::MultiGzDecoder::new(data).take(lim.saturating_add(1)).read_to_end(&mut out);
                if out.len() as u64 > lim {
                    if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize"); }
                    return;
                }
                if !out.is_empty() { self.scan_obj(&out, depth + 1, CONT_OTHER); }
            }
            Archive::Bzip2 => {
                let lim = self.room();
                let mut out = Vec::new();
                let _ = bzip2_rs::DecoderReader::new(data).take(lim.saturating_add(1)).read_to_end(&mut out);
                if out.len() as u64 > lim {
                    if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize"); }
                    return;
                }
                if !out.is_empty() { self.scan_obj(&out, depth + 1, CONT_OTHER); }
            }
            Archive::Xz => {
                let lim = self.room();
                let mut out = Vec::new();
                let mut cur = std::io::Cursor::new(data);
                struct LimWriter<'a> { out: &'a mut Vec<u8>, lim: usize, exceeded: bool }
                impl std::io::Write for LimWriter<'_> {
                    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                        if self.out.len().saturating_add(buf.len()) > self.lim {
                            self.exceeded = true;
                            return Err(std::io::Error::new(std::io::ErrorKind::Other, "limit"));
                        }
                        self.out.extend_from_slice(buf);
                        Ok(buf.len())
                    }
                    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
                }
                let mut lw = LimWriter { out: &mut out, lim: lim.min(usize::MAX as u64) as usize, exceeded: false };
                let _ = lzma_rs::xz_decompress(&mut cur, &mut lw);
                if lw.exceeded {
                    if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize"); }
                    return;
                }
                if !out.is_empty() { self.scan_obj(&out, depth + 1, CONT_OTHER); }
            }
            Archive::Tar => {
                let mut off = 0usize;
                while off.saturating_add(512) <= data.len() && !self.done() {
                    let h = &data[off..off + 512];
                    if h.iter().all(|&b| b == 0) { break; }
                    let sz = std::str::from_utf8(&h[124..136])
                        .ok()
                        .and_then(|s| u64::from_str_radix(s.trim_matches(|c: char| c == '\0' || c == ' '), 8).ok());
                    let Some(sz) = sz else { break };
                    let start = off + 512;
                    let end = if sz > (data.len() - start) as u64 { data.len() } else { start + sz as usize };
                    if (h[156] == b'0' || h[156] == 0) && end > start {
                        self.scan_obj(&data[start..end], depth + 1, CONT_OTHER);
                    }
                    let blocks = sz.div_ceil(512);
                    let Some(advance) = blocks.checked_mul(512).and_then(|b| usize::try_from(b).ok()) else { break };
                    let Some(next) = start.checked_add(advance) else { break };
                    if next <= off { break; }
                    off = next;
                }
            }
            Archive::Zstd => {
                let lim = self.room().min(usize::MAX as u64) as usize;
                if let Some(out) = crate::containers::extract_zstd(data, lim) {
                    self.scan_obj(&out, depth + 1, CONT_OTHER);
                }
            }
            Archive::Szdd => {
                let lim = self.room().min(usize::MAX as u64) as usize;
                if let Some(out) = crate::containers::extract_szdd(data, lim) {
                    self.scan_obj(&out, depth + 1, CONT_OTHER);
                }
            }
            Archive::BinHex => {
                let lim = self.room().min(usize::MAX as u64) as usize;
                if let Some(out) = crate::containers::extract_binhex(data, lim) {
                    self.scan_obj(&out, depth + 1, CONT_OTHER);
                }
            }
            Archive::Tnef => {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                crate::containers::visit_tnef(data, max_one, max_tot, |att| {
                    if self.done() || self.scanned_files >= self.limits.max_files { return false; }
                    self.scan_obj(att, depth + 1, CONT_OTHER);
                    !self.done() && self.scanned_files < self.limits.max_files
                });
            }
            Archive::Cpio | Archive::Cab | Archive::Iso | Archive::Xar => {
                use crate::containers::{visit_cab, visit_cpio, visit_iso9660, visit_xar};
                let (walk, container): (crate::containers::MemberWalker, u32) = match a {
                    Archive::Cab => (visit_cab, CONT_CAB),
                    Archive::Iso => (visit_iso9660, CONT_ISO),
                    Archive::Cpio => (visit_cpio, CONT_OTHER),
                    _ => (visit_xar, CONT_OTHER),
                };
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                let rem_files = self.limits.max_files.saturating_sub(self.scanned_files) as usize;
                let mut cdb_hits = Vec::new();
                let mut position = 0;
                walk(data, max_one, max_tot, rem_files, &mut |name: &str, bytes: &[u8], compressed_size| {
                    position += 1;
                    self.signals.archive_entries = self.signals.archive_entries.saturating_add(1);
                    if container != CONT_OTHER && self.db.has_cdbs() {
                        cdb_hits.clear();
                        self.db.match_cdb(container, data.len() as u64, name, compressed_size, bytes.len() as u64, false, position, None, &mut cdb_hits);
                        for noff in &cdb_hits {
                            if self.record_heuristic(self.db.name(*noff)) { return false; }
                        }
                    }
                    if self.done() || self.scanned_files >= self.limits.max_files { return false; }
                    self.scan_obj(bytes, depth + 1, container);
                    true
                });
            }
            Archive::Rar | Archive::SevenZ => {
                let (container, alert) = if a == Archive::Rar {
                    (CONT_RAR, "Heuristics.Encrypted.RAR")
                } else {
                    (CONT_7Z, "Heuristics.Encrypted.7z")
                };
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                let rem_files = self.limits.max_files.saturating_sub(self.scanned_files) as usize;
                let before = (self.scanned_files, self.scanned_bytes, self.matches.len(), self.signals.clone());
                let mut position = 0;
                let mut cdb_hits = Vec::new();
                let finish_metadata = self.reporting || self.limits.alert_encrypted;
                let visit = |it: crate::containers::ExtractedItem| {
                    position += 1;
                    self.signals.archive_entries = self.signals.archive_entries.saturating_add(1);
                    if self.db.has_cdbs() {
                        cdb_hits.clear();
                        self.db.match_cdb(container, data.len() as u64, &it.name, it.compressed_size, it.data.len() as u64, it.encrypted, position, it.crc32, &mut cdb_hits);
                        for noff in &cdb_hits {
                            if self.record_heuristic(self.db.name(*noff)) { return false; }
                        }
                    }
                    if self.done() || self.scanned_files >= self.limits.max_files { return false; }
                    if container == CONT_7Z || !it.data.is_empty() {
                        self.scan_obj(&it.data, depth + 1, container);
                    }
                    true
                };
                let encrypted = if a == Archive::Rar {
                    crate::rar::visit_rar(data, max_one, max_tot, rem_files, visit)
                } else {
                    crate::containers::visit_7z(data, max_one, max_tot, rem_files, finish_metadata, visit)
                };
                if encrypted {
                    // The container encryption alert precedes member verdicts, including
                    // when a decoder reports encryption late in a solid stream.
                    if self.limits.alert_encrypted {
                        if !self.allmatch {
                            self.scanned_files = before.0;
                            self.scanned_bytes = before.1;
                            self.matches.truncate(before.2);
                            self.signals = before.3;
                        }
                        if !self.matches[..before.2].iter().any(|s| s == alert) {
                            self.matches.retain(|s| s != alert);
                            self.matches.insert(before.2, alert.into());
                        }
                    }
                    self.signals.is_encrypted = true;
                }
            }
            Archive::Zip => {
                // Also extract BZip2-compressed (method 12) ZIP entries via pure-Rust `bzip2-rs`
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                crate::containers::visit_zip_bzip2(data, max_one, max_tot, |bz_item| {
                    if self.done() || self.scanned_files >= self.limits.max_files { return false; }
                    self.scan_obj(&bz_item, depth + 1, CONT_ZIP);
                    !self.done() && self.scanned_files < self.limits.max_files
                });
                if self.done() { return; }
                // Support both standard ZIPs and single-segment split ZIPs (`PK\x07\x08PK\x03\x04` where CD offsets are from 0)
                let Some(mut z) = zip::ZipArchive::new(std::io::Cursor::new(data))
                    .ok()
                    .or_else(|| data.get(4..).and_then(|d| zip::ZipArchive::new(std::io::Cursor::new(d)).ok()))
                else {
                    return;
                };
                let mut cont = CONT_ZIP;
                for name in z.file_names().flatten() {
                    match name.as_ref() {
                        "word/document.xml" => { cont = CONT_OOXML_WORD; if depth == 0 { self.top_type = "ooxml_docx"; } break; }
                        "xl/workbook.xml" => { cont = CONT_OOXML_XL; if depth == 0 { self.top_type = "ooxml_xlsx"; } break; }
                        "ppt/presentation.xml" => { cont = CONT_OOXML_PPT; if depth == 0 { self.top_type = "ooxml_pptx"; } break; }
                        _ => {}
                    }
                }
                let mut cdb_hits = Vec::new();
                let mut file_pos = 0u32;
                for i in 0..z.len() {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    let lim = self.room();
                    let mut buf = Vec::new();
                    let mut is_rels = false;
                    let mut need_raw = false;
                    {
                        if let Ok(mut f) = z.by_index(i) {
                            if f.is_dir() { continue; }
                            file_pos += 1;
                            self.signals.archive_entries = self.signals.archive_entries.saturating_add(1);
                            let entry_name = f.name().map(|c| c.into_owned()).unwrap_or_default();
                            is_rels = entry_name.ends_with(".rels");
                            if entry_name.to_ascii_lowercase().ends_with("vbaproject.bin") {
                                self.signals.has_macros = true;
                                if self.limits.alert_macros && self.record_heuristic("Heuristics.Policy.Macros") { return; }
                            }
                            if self.db.has_cdbs() {
                                cdb_hits.clear();
                                self.db.match_cdb(CONT_ZIP, data.len() as u64, &entry_name, f.compressed_size(), f.size(), f.encrypted(), file_pos, Some(f.crc32()), &mut cdb_hits);
                                for noff in &cdb_hits {
                                    if self.record_heuristic(self.db.name(*noff)) { return; }
                                }
                            }
                            if f.encrypted() {
                                self.signals.is_encrypted = true;
                                if self.limits.alert_encrypted && self.record_heuristic("Heuristics.Encrypted.Zip") { return; }
                                continue;
                            }
                            if f.size() > lim {
                                if self.limits.alert_exceeds_max && self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize") { return; }
                                continue;
                            }
                            buf.reserve((f.size() as usize).min(MAX_ZIP_RESERVE));
                            if (&mut f).take(lim.saturating_add(1)).read_to_end(&mut buf).is_err() { continue; }
                            if buf.len() as u64 > lim {
                                if self.limits.alert_exceeds_max && self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize") { return; }
                                continue;
                            }
                        } else {
                            need_raw = true;
                        }
                    }
                    if need_raw {
                        // Pure-Rust fallback for ZIP method 12 (BZip2) using `bzip2-rs` (catches `clam.bz2.zip`!)
                        let Ok(mut raw) = z.by_index_raw(i) else { continue };
                        if raw.is_dir() { continue; }
                        file_pos += 1;
                        self.signals.archive_entries = self.signals.archive_entries.saturating_add(1);
                        let entry_name = raw.name().map(|c| c.into_owned()).unwrap_or_default();
                        if self.db.has_cdbs() {
                            cdb_hits.clear();
                            self.db.match_cdb(CONT_ZIP, data.len() as u64, &entry_name, raw.compressed_size(), raw.size(), raw.encrypted(), file_pos, Some(raw.crc32()), &mut cdb_hits);
                            for noff in &cdb_hits {
                                if self.record_heuristic(self.db.name(*noff)) { return; }
                            }
                        }
                        if raw.encrypted() {
                            self.signals.is_encrypted = true;
                            if self.limits.alert_encrypted && self.record_heuristic("Heuristics.Encrypted.Zip") { return; }
                            continue;
                        }
                        if raw.compression() == zip::CompressionMethod::BZIP2 && raw.size() <= lim {
                            let mut comp = Vec::new();
                            if (&mut raw).take(lim.saturating_add(1)).read_to_end(&mut comp).is_ok() {
                                let _ = bzip2_rs::DecoderReader::new(comp.as_slice()).take(lim.saturating_add(1)).read_to_end(&mut buf);
                                if buf.len() as u64 > lim { continue; }
                            }
                        } else {
                            continue;
                        }
                    }
                    if is_rels && memchr::memmem::find(&buf, b"TargetMode=\"External\"").is_some() {
                        self.signals.has_external_rels = true;
                    }
                    if !buf.is_empty() {
                        self.scan_obj(&buf, depth + 1, cont);
                    }
                }
            }
        }
    }

    fn offset_ok_raw(&self, kind: u8, sec: u8, a: i64, b: u64, start: usize, obj: &Obj) -> bool {
        let s = start as i64;
        let in_range = |base: i64| s >= base && s <= base + b as i64;
        let sections = || obj.exe.as_ref().map(|e| e.sections.as_slice()).unwrap_or(&[]);
        match kind {
            OFF_ANY | OFF_VI => true,
            OFF_ABS => in_range(a),
            OFF_EOF => in_range(obj.data.len() as i64 - a),
            OFF_EP => obj.exe.as_ref().and_then(|e| e.ep).is_some_and(|ep| in_range(ep as i64 + a)),
            OFF_SEC => sections().get(sec as usize).is_some_and(|x| in_range(x.raw_off as i64 + a)),
            OFF_SL => sections().last().is_some_and(|x| in_range(x.raw_off as i64 + a)),
            OFF_SE => sections().get(sec as usize).is_some_and(|x| s >= x.raw_off as i64 && s < x.raw_off as i64 + x.raw_size as i64),
            _ => false,
        }
    }

    fn offset_ok(&self, sp: &SubPat, start: usize, obj: &Obj) -> bool {
        self.offset_ok_raw(sp.off_kind(), sp.off_sec(), sp.off_a(), sp.off_b(), start, obj)
    }

    fn offset_bounds_raw(&self, kind: u8, sec: u8, a: i64, b: u64, obj: &Obj) -> Option<(usize, usize)> {
        let len = obj.data.len();
        let clamp = |base: i64, range: u64| -> Option<(usize, usize)> {
            let hi = base.checked_add(range as i64)?;
            if hi < 0 || base > len as i64 { return None; }
            Some((base.max(0) as usize, (hi as usize).min(len)))
        };
        let sections = || obj.exe.as_ref().map(|e| e.sections.as_slice()).unwrap_or(&[]);
        match kind {
            OFF_ANY => Some((0, len)),
            OFF_ABS => clamp(a, b),
            OFF_EOF => clamp(len as i64 - a, b),
            OFF_EP => obj.exe.as_ref().and_then(|e| e.ep).and_then(|ep| clamp(ep as i64 + a, b)),
            OFF_SEC => sections().get(sec as usize).and_then(|x| clamp(x.raw_off as i64 + a, b)),
            OFF_SL => sections().last().and_then(|x| clamp(x.raw_off as i64 + a, b)),
            OFF_SE => sections().get(sec as usize).and_then(|x| {
                if x.raw_size == 0 { None } else { clamp(x.raw_off as i64, x.raw_size as u64 - 1) }
            }),
            _ => None,
        }
    }

    fn offset_bounds(&self, sp: &SubPat, obj: &Obj) -> Option<(usize, usize)> {
        self.offset_bounds_raw(sp.off_kind(), sp.off_sec(), sp.off_a(), sp.off_b(), obj)
    }

    fn verify<'b>(
        &self,
        spid: u32,
        sp: &SubPat,
        buf: &'b [u8],
        anchor_pos: usize,
        obj: &Obj,
        evs: &mut Vec<EV<'a>>,
        cache: &mut HashMap<u32, (usize, Option<usize>)>,
    ) -> Option<(usize, usize)> {
        if !pattern::decode_into(self.db.prog(sp), evs) { return None; }
        let ei = sp.anchor_elem();
        if ei >= evs.len() { return None; }
        let estart = anchor_pos.checked_sub(sp.anchor_byte())?;
        let nocase = sp.flags() & SP_NOCASE != 0;
        let fullword = sp.flags() & SP_FULLWORD != 0;
        let wide = sp.flags() & SP_WIDE != 0;
        let mut m = Matcher { buf, nocase, budget: VERIFY_BUDGET };

        let end_ok = |e: usize| !fullword || e >= buf.len() || !is_word(buf[e]);
        let start_ok = |st: usize| {
            if fullword && st > 0 {
                if is_word(buf[st - 1]) { return false; }
                if wide && st >= 2 && buf[st - 1] == 0 && is_word(buf[st - 2]) { return false; }
            }
            self.offset_ok(sp, st, obj)
        };
        let unbounded = |e: &EV| matches!(e, EV::Skip(_, pattern::UNBOUNDED));

        let mut end = 0;
        match (ei + 1..evs.len()).find(|&k| unbounded(&evs[k])) {
            None => {
                if !m.fwd(evs, ei, estart, &mut |e| { end = e; end_ok(e) }) { return None; }
            }
            Some(j) => {
                let mut local_end = 0;
                if !m.fwd(&evs[..j], ei, estart, &mut |e| { local_end = e; true }) { return None; }
                let c = cache.entry(spid).or_insert((usize::MAX, None));
                if local_end >= c.0 { return None; }
                if !m.fwd(evs, j, local_end, &mut |e| { end = e; end_ok(e) }) {
                    c.0 = c.0.min(local_end);
                    return None;
                }
            }
        }
        let mut start = 0;
        match (0..ei).rev().find(|&k| unbounded(&evs[k])) {
            None => {
                if !m.bwd(evs, ei, estart, &mut |st| { start = st; start_ok(st) }) { return None; }
            }
            Some(k) => {
                let mut local_start = 0;
                if !m.bwd(&evs[k + 1..], ei - (k + 1), estart, &mut |st| { local_start = st; true }) { return None; }
                // O(1) fast-reject when an exact/narrow offset starts with a literal byte run
                if sp.off_kind() != OFF_ANY {
                    if let Some((min_st, max_st)) = self.offset_bounds(sp, obj) {
                        if min_st == max_st {
                            if let Some(EV::Bytes(v, None)) = evs.first() {
                                if !m.bytes_at(min_st, v, None) {
                                    return None;
                                }
                            }
                        }
                    } else {
                        return None;
                    }
                }
                let c = cache.entry(spid).or_insert((usize::MAX, None));
                // Strictly O(N) incremental scan for `literal*anchor` (avoids O(N^2) on repeated anchors)
                if k == 1 && !fullword && sp.off_kind() == OFF_ANY {
                    if let EV::Bytes(v, None) = &evs[0] {
                        if c.1 == Some(usize::MAX) {
                            return Some((0, end));
                        }
                        let prev = c.1.unwrap_or(0);
                        if local_start <= prev {
                            return None;
                        }
                        let search_lo = prev.saturating_sub(v.len().saturating_sub(1));
                        let found_pos = if !nocase && v.len() >= 2 {
                            memchr::memmem::find(&buf[search_lo..local_start], v).map(|p| search_lo + p)
                        } else if !nocase && v.len() == 1 {
                            memchr::memchr(v[0], &buf[search_lo..local_start]).map(|p| search_lo + p)
                        } else {
                            let mut fp = None;
                            let end_scan = local_start.saturating_sub(v.len()).min(buf.len());
                            for p in search_lo..=end_scan {
                                if m.bytes_at(p, v, None) {
                                    fp = Some(p);
                                    break;
                                }
                            }
                            fp
                        };
                        if let Some(st) = found_pos {
                            c.1 = Some(usize::MAX);
                            return Some((st, end));
                        } else {
                            c.1 = Some(local_start);
                            return None;
                        }
                    }
                }
                if c.1.is_some_and(|f| f != usize::MAX && local_start <= f) { return None; }
                if !m.bwd(evs, k + 1, local_start, &mut |st| { start = st; start_ok(st) }) {
                    c.1 = Some(c.1.map_or(local_start, |f| if f == usize::MAX { usize::MAX } else { f.max(local_start) }));
                    return None;
                }
            }
        }
        Some((start, end))
    }

    /// Count matches of `spid` (also optionally recording the first match start offset for ByteCmp).
    fn count_subpat(&self, spid: u32, buf: &[u8], obj: &Obj, limit: u32, first_off: &mut Option<usize>) -> u32 {
        if limit == 0 { return 0; }
        let Some(sp) = self.db.subpat(spid) else { return 0 };
        // Special handling for `VI:` (PE VersionInfo resource)
        let target_buf: &[u8] = if sp.off_kind() == OFF_VI {
            match obj.version_info() {
                Some(vi) => vi,
                None => return 0,
            }
        } else {
            buf
        };
        let (min_st, max_st) = if sp.off_kind() == OFF_VI {
            (0, target_buf.len())
        } else {
            let Some(b) = self.offset_bounds(&sp, obj) else { return 0 };
            b
        };
        let mut evs = Vec::new();
        if !pattern::decode_into(self.db.prog(&sp), &mut evs) { return 0; }
        let ei = sp.anchor_elem();
        let ab = sp.anchor_byte();
        let alen = sp.anchor_len();
        let nocase = sp.flags() & SP_NOCASE != 0;
        let mut cache = HashMap::new();
        let mut count = 0u32;
        let mut last_start: Option<usize> = None;

        let (s_lo, s_hi) = if ei == 0 {
            let lo = min_st.saturating_add(ab).min(target_buf.len());
            let hi = max_st.saturating_add(ab).saturating_add(alen).min(target_buf.len());
            (lo, hi)
        } else {
            (0, target_buf.len())
        };
        if s_lo > s_hi { return 0; }

        if alen == 0 {
            let mut evs_v = Vec::new();
            for pos in min_st..=max_st {
                if let Some((st, _)) = self.verify(spid, &sp, target_buf, pos, obj, &mut evs_v, &mut cache) {
                    if last_start != Some(st) {
                        if first_off.is_none() { *first_off = Some(st); }
                        last_start = Some(st);
                        count += 1;
                        if count >= limit { return count; }
                    }
                }
            }
            return count;
        }

        let needle = match evs.get(ei) {
            Some(EV::Bytes(v, _)) if ab + alen <= v.len() => &v[ab..ab + alen],
            _ => return 0,
        };
        if s_lo + alen > s_hi { return 0; }
        let hay = &target_buf[s_lo..s_hi];
        let mut evs_v = Vec::new();

        if !nocase {
            if alen >= 2 {
                let finder = memchr::memmem::Finder::new(needle);
                let mut cur = 0usize;
                while let Some(rel) = finder.find(&hay[cur..]) {
                    let off = cur + rel;
                    cur = off + 1;
                    if let Some((st, _)) = self.verify(spid, &sp, target_buf, s_lo + off, obj, &mut evs_v, &mut cache) {
                        if last_start != Some(st) {
                            if first_off.is_none() { *first_off = Some(st); }
                            last_start = Some(st);
                            count += 1;
                            if count >= limit { return count; }
                        }
                    }
                }
            } else {
                for off in memchr::memchr_iter(needle[0], hay) {
                    if let Some((st, _)) = self.verify(spid, &sp, target_buf, s_lo + off, obj, &mut evs_v, &mut cache) {
                        if last_start != Some(st) {
                            if first_off.is_none() { *first_off = Some(st); }
                            last_start = Some(st);
                            count += 1;
                            if count >= limit { return count; }
                        }
                    }
                }
            }
        } else {
            let b0 = needle[0];
            let search_end = (s_hi - alen + 1).min(target_buf.len());
            let hay1 = &target_buf[s_lo..search_end];
            let check_rest = |pos: usize| -> bool {
                for j in 1..alen {
                    if LOWER[target_buf[pos + j] as usize] != needle[j] { return false; }
                }
                true
            };
            if b0.is_ascii_alphabetic() {
                for off in memchr::memchr2_iter(b0, b0.to_ascii_uppercase(), hay1) {
                    let pos = s_lo + off;
                    if !check_rest(pos) { continue; }
                    if let Some((st, _)) = self.verify(spid, &sp, target_buf, pos, obj, &mut evs_v, &mut cache) {
                        if last_start != Some(st) {
                            if first_off.is_none() { *first_off = Some(st); }
                            last_start = Some(st);
                            count += 1;
                            if count >= limit { return count; }
                        }
                    }
                }
            } else {
                for off in memchr::memchr_iter(b0, hay1) {
                    let pos = s_lo + off;
                    if !check_rest(pos) { continue; }
                    if let Some((st, _)) = self.verify(spid, &sp, target_buf, pos, obj, &mut evs_v, &mut cache) {
                        if last_start != Some(st) {
                            if first_off.is_none() { *first_off = Some(st); }
                            last_start = Some(st);
                            count += 1;
                            if count >= limit { return count; }
                        }
                    }
                }
            }
        }
        count
    }

    fn eval_ldb(&self, sig_id: u32, trig_spid: u32, buf: &[u8], obj: &Obj) -> bool {
        let Some(sig) = self.db.sig(sig_id) else { return false };
        if !self.cons_ok(&sig, obj) { return false; }
        let nsub = sig.nsub().min(64);
        let mut memo: [(u32, u32); 64] = [(0, 0); 64];
        let mut match_offs: [Option<usize>; 64] = [None; 64];
        if trig_spid != u32::MAX {
            for idx in 0..nsub {
                match self.db.sig_sub(&sig, idx) {
                    Some(SigSub::Hex1(sp0)) if sp0 == trig_spid => memo[idx] = (1, 1),
                    Some(SigSub::Hex2(sp0, sp1)) if sp0 == trig_spid || sp1 == trig_spid => memo[idx] = (1, 1),
                    _ => {}
                }
            }
        }
        let expr = self.db.expr(&sig);
        self.eval_expr_lazy(expr, &sig, buf, obj, &mut memo, &mut match_offs, 0).0 > 0
    }

    fn sub_cost(&self, sig: &Sig, idx: usize, memo: &[(u32, u32); 64]) -> u32 {
        if memo[idx].1 > 0 {
            return if memo[idx].0 > 0 { 10_000 } else { 0 };
        }
        match self.db.sig_sub(sig, idx) {
            Some(SigSub::Hex1(sp0)) => {
                let Some(sp) = self.db.subpat(sp0) else { return 500 };
                if sp.off_kind() == OFF_VI { return 5; }
                let fixed = sp.off_kind() != OFF_ANY && sp.off_b() <= 4096;
                let nocase = sp.flags() & SP_NOCASE != 0;
                let alen = sp.anchor_len();
                if fixed { 1 } else if !nocase && alen >= 4 { 10 } else if !nocase && alen >= 2 { 25 } else if alen >= 1 { 200 } else { 5000 }
            }
            Some(SigSub::Hex2(_, _)) => 40,
            Some(SigSub::ByteCmp(_)) => 50,
            Some(SigSub::Pcre(_)) => 1000,
            None => 0,
        }
    }

    fn eval_sub_count(
        &self,
        sig: &Sig,
        idx: usize,
        need: u32,
        buf: &[u8],
        obj: &Obj,
        memo: &mut [(u32, u32); 64],
        match_offs: &mut [Option<usize>; 64],
        depth: u8,
    ) -> u32 {
        if idx >= 64 || need == 0 { return 0; }
        if memo[idx].1 >= need { return memo[idx].0; }
        let c = match self.db.sig_sub(sig, idx) {
            Some(SigSub::Hex1(sp0)) => self.count_subpat(sp0, buf, obj, need, &mut match_offs[idx]),
            Some(SigSub::Hex2(sp0, sp1)) => {
                let c0 = self.count_subpat(sp0, buf, obj, need, &mut match_offs[idx]);
                let rem = need.saturating_sub(c0);
                let c1 = if rem > 0 { self.count_subpat(sp1, buf, obj, rem, &mut match_offs[idx]) } else { 0 };
                c0.saturating_add(c1)
            }
            Some(SigSub::ByteCmp(bcid)) => {
                if let Some(bc) = self.db.bytecmp_rec(bcid) {
                    let t = bc.trig_sub as usize;
                    // Ensure we have the exact byte offset of the trigger subsignature!
                    if match_offs[t].is_none() {
                        memo[t] = (0, 0);
                        self.eval_sub_count(sig, t, 1, buf, obj, memo, match_offs, depth + 1);
                    }
                    if let Some(base) = match_offs[t] {
                        let p = base as isize + bc.rel_off as isize;
                        if p >= 0 && (p as usize) + (bc.nbytes as usize) <= buf.len() {
                            let s = &buf[p as usize..p as usize + bc.nbytes as usize];
                            let v: i64 = match (bc.nbytes, bc.big_endian) {
                                (1, _) => s[0] as i64,
                                (2, true) => u16::from_be_bytes([s[0], s[1]]) as i64,
                                (2, false) => u16::from_le_bytes([s[0], s[1]]) as i64,
                                (4, true) => u32::from_be_bytes(s.try_into().unwrap()) as i64,
                                (4, false) => u32::from_le_bytes(s.try_into().unwrap()) as i64,
                                (8, true) => u64::from_be_bytes(s.try_into().unwrap()) as i64,
                                (8, false) => u64::from_le_bytes(s.try_into().unwrap()) as i64,
                                _ => 0,
                            };
                            let ok = match bc.op {
                                b'>' => v > bc.val,
                                b'<' => v < bc.val,
                                _ => v == bc.val,
                            };
                            ok as u32
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                } else {
                    0
                }
            }
            Some(SigSub::Pcre(pid)) => {
                if depth > 8 {
                    0
                } else if let Some(pr) = self.db.pcre_rec(pid) {
                    let trig = self.db.expr_slice(pr.trig_off(), pr.trig_len());
                    if trig.is_empty() || self.eval_expr_lazy(trig, sig, buf, obj, memo, match_offs, depth + 1).0 > 0 {
                        if let Some(cre) = self.db.pcre_regex(pid) {
                            let start_off = if pr.off_kind() == OFF_ANY {
                                Some(0usize)
                            } else {
                                self.offset_bounds_raw(pr.off_kind(), pr.off_sec(), pr.off_a(), pr.off_b(), obj).map(|(lo, _)| lo)
                            };
                            if let Some(so) = start_off {
                                let hay = &buf[so.min(buf.len())..];
                                let max_shift = pr.off_b() as usize;
                                match cre.as_ref() {
                                    CompiledRegex::Fast(re) => {
                                        if pr.flags() & PCRE_G != 0 && need > 1 {
                                            re.find_iter(hay)
                                                .filter(|m| max_shift == 0 || m.start() <= max_shift)
                                                .take(need as usize)
                                                .count() as u32
                                        } else {
                                            re.find(hay).is_some_and(|m| max_shift == 0 || m.start() <= max_shift) as u32
                                        }
                                    }
                                    CompiledRegex::Fancy(re) => {
                                        // Cap Latin-1 conversion to 4 MiB for safety on backtracking PCREs
                                        let slice = &hay[..hay.len().min(4 << 20)];
                                        let text: String = slice.iter().map(|&b| b as char).collect();
                                        if pr.flags() & PCRE_G != 0 && need > 1 {
                                            re.find_iter(&text)
                                                .filter_map(|r| r.ok())
                                                .filter(|m| max_shift == 0 || m.start() <= max_shift)
                                                .take(need as usize)
                                                .count() as u32
                                        } else {
                                            re.find(&text)
                                                .ok()
                                                .flatten()
                                                .is_some_and(|m| max_shift == 0 || m.start() <= max_shift) as u32
                                        }
                                    }
                                }
                            } else {
                                0
                            }
                        } else {
                            0
                        }
                    } else {
                        0
                    }
                } else {
                    0
                }
            }
            None => 0,
        };
        memo[idx] = (c, need);
        c
    }

    fn eval_expr_lazy(
        &self,
        code: &[u8],
        sig: &Sig,
        buf: &[u8],
        obj: &Obj,
        memo: &mut [(u32, u32); 64],
        match_offs: &mut [Option<usize>; 64],
        depth: u8,
    ) -> (u32, u64) {
        enum Node {
            Sub(u8),
            And(usize, usize),
            Or(usize, usize),
            Cmp(usize, u8, u32, u32),
        }
        let mut nodes: Vec<Node> = Vec::with_capacity(16);
        let mut st: Vec<usize> = Vec::with_capacity(16);
        let mut i = 0;
        while i < code.len() {
            match code[i] {
                EX_SUB if i + 1 < code.len() => {
                    let id = nodes.len();
                    nodes.push(Node::Sub(code[i + 1]));
                    st.push(id);
                    i += 2;
                }
                EX_AND | EX_OR => {
                    let (Some(b), Some(a)) = (st.pop(), st.pop()) else { return (0, 0) };
                    let id = nodes.len();
                    nodes.push(if code[i] == EX_AND { Node::And(a, b) } else { Node::Or(a, b) });
                    st.push(id);
                    i += 1;
                }
                EX_CMP if i + 10 <= code.len() => {
                    let Some(x) = st.pop() else { return (0, 0) };
                    let id = nodes.len();
                    nodes.push(Node::Cmp(x, code[i + 1], rd32(code, i + 2), rd32(code, i + 6)));
                    st.push(id);
                    i += 10;
                }
                _ => return (0, 0),
            }
        }
        let Some(root) = st.pop() else { return (0, 0) };

        fn node_cost(s: &Scanner, sig: &Sig, nodes: &[Node], id: usize, memo: &[(u32, u32); 64]) -> u32 {
            match nodes[id] {
                Node::Sub(idx) => s.sub_cost(sig, idx as usize, memo),
                Node::And(a, b) => node_cost(s, sig, nodes, a, memo).min(node_cost(s, sig, nodes, b, memo)),
                Node::Or(a, b) => node_cost(s, sig, nodes, a, memo).saturating_add(node_cost(s, sig, nodes, b, memo)),
                Node::Cmp(x, _, _, _) => node_cost(s, sig, nodes, x, memo).saturating_add(50),
            }
        }

        fn eval_node(
            s: &Scanner,
            sig: &Sig,
            nodes: &[Node],
            id: usize,
            need: u32,
            buf: &[u8],
            obj: &Obj,
            memo: &mut [(u32, u32); 64],
            match_offs: &mut [Option<usize>; 64],
            depth: u8,
        ) -> (u32, u64) {
            match nodes[id] {
                Node::Sub(idx) => {
                    let c = s.eval_sub_count(sig, idx as usize, need, buf, obj, memo, match_offs, depth);
                    let mask = if c > 0 && idx < 64 { 1u64 << idx } else { 0 };
                    (c, mask)
                }
                Node::And(a, b) => {
                    let (first, second) = if node_cost(s, sig, nodes, a, memo) <= node_cost(s, sig, nodes, b, memo) {
                        (a, b)
                    } else {
                        (b, a)
                    };
                    let va = eval_node(s, sig, nodes, first, need, buf, obj, memo, match_offs, depth);
                    if va.0 == 0 { return (0, 0); }
                    let vb = eval_node(s, sig, nodes, second, need, buf, obj, memo, match_offs, depth);
                    if vb.0 == 0 { return (0, 0); }
                    (va.0.saturating_add(vb.0), va.1 | vb.1)
                }
                Node::Or(a, b) => {
                    let (first, second) = if node_cost(s, sig, nodes, a, memo) <= node_cost(s, sig, nodes, b, memo) {
                        (a, b)
                    } else {
                        (b, a)
                    };
                    let va = eval_node(s, sig, nodes, first, need, buf, obj, memo, match_offs, depth);
                    if need == 1 && va.0 > 0 { return va; }
                    let vb = eval_node(s, sig, nodes, second, need, buf, obj, memo, match_offs, depth);
                    (va.0.saturating_add(vb.0), va.1 | vb.1)
                }
                Node::Cmp(x, op, n, m) => {
                    let sub_need = n.saturating_add(1).min(100_000);
                    let vx = eval_node(s, sig, nodes, x, sub_need, buf, obj, memo, match_offs, depth);
                    let distinct = vx.1.count_ones();
                    let ok = match op {
                        b'=' => vx.0 == n && (m == u32::MAX || distinct == m),
                        b'>' => vx.0 > n && (m == u32::MAX || distinct > m),
                        _ => vx.0 < n && (m == u32::MAX || distinct < m),
                    };
                    if ok { (1, vx.1) } else { (0, 0) }
                }
            }
        }

        eval_node(self, sig, &nodes, root, 1, buf, obj, memo, match_offs, depth)
    }

    fn eval_triggered_ldbs(&mut self, triggered: &mut Vec<(u32, u32)>, buf: &[u8], obj: &mut Obj) {
        triggered.sort_unstable_by_key(|&(sig_id, _)| sig_id);
        triggered.dedup_by_key(|&mut (sig_id, _)| sig_id);
        for &(sig_id, spid) in triggered.iter() {
            if self.eval_ldb(sig_id, spid, buf, obj) {
                if let Some(sig) = self.db.sig(sig_id) {
                    if self.record_hit(obj, sig.name_off()) { return; }
                }
            }
        }
    }

    fn collect_triggered_ldbs(&self, triggered: &mut Vec<(u32, u32)>, buf: &[u8], obj: &Obj, out: &mut Vec<String>) {
        triggered.sort_unstable_by_key(|&(sig_id, _)| sig_id);
        triggered.dedup_by_key(|&mut (sig_id, _)| sig_id);
        for &(sig_id, spid) in triggered.iter() {
            if self.eval_ldb(sig_id, spid, buf, obj) {
                if let Some(sig) = self.db.sig(sig_id) {
                    out.push(self.db.name(sig.name_off()).to_string());
                    if !self.allmatch { return; }
                }
            }
        }
    }

    fn scan_fixed(
        &self,
        buf: &[u8],
        tgt: u32,
        obj: &Obj,
        cands: &mut Vec<u32>,
        evs: &mut Vec<EV<'a>>,
        cache: &mut HashMap<u32, (usize, Option<usize>)>,
        matched_ndbs: &mut Vec<u32>,
        triggered_ldbs: &mut Vec<(u32, u32)>,
    ) -> bool {
        let Some(ft) = self.db.fixed_table(tgt) else { return false };
        let sections = obj.exe.as_ref().map(|e| e.sections.as_slice()).unwrap_or(&[]);
        let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(ft.regions.len() / 4);
        for chunk in ft.regions.chunks_exact(4) {
            let kind = (chunk[0] & 0xFF) as u8;
            let sec = ((chunk[0] >> 8) & 0xFF) as u8;
            let lo_d = chunk[1] as i32 as i64;
            let hi_d = chunk[2] as i32 as i64;
            let base: Option<i64> = match kind {
                OFF_ABS => Some(0),
                OFF_EOF => Some(buf.len() as i64),
                OFF_EP => obj.exe.as_ref().and_then(|e| e.ep).map(|x| x as i64),
                OFF_SEC => sections.get(sec as usize).map(|s| s.raw_off as i64),
                OFF_SL => sections.last().map(|s| s.raw_off as i64),
                _ => None,
            };
            if let Some(b) = base {
                let lo = (b + lo_d).max(0) as usize;
                let hi = (b + hi_d).max(0).min(buf.len() as i64) as usize;
                if lo < hi { ranges.push((lo, hi)); }
            }
        }
        if ranges.is_empty() { return false; }
        ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            if let Some(last) = merged.last_mut() {
                if lo <= last.1 { last.1 = last.1.max(hi); continue; }
            }
            merged.push((lo, hi));
        }

        for (lo, hi) in merged {
            let end_pos = hi.min(buf.len().saturating_sub(1));
            for i in lo..end_pos {
                if i + 2 > buf.len() { break; }
                let full4 = i + 4 <= buf.len();
                let full3 = i + 3 <= buf.len();
                let k = u32::from_le_bytes([buf[i], buf[i + 1], if full3 { buf[i + 2] } else { 0 }, if full4 { buf[i + 3] } else { 0 }]);
                cands.clear();
                if full4 {
                    if let Some(t) = ft.anchor4 {
                        let h = mix32(k);
                        if t.test_hash(h) { t.probe_bucket(k, h, buf, i, cands); }
                    }
                }
                if let Some(t) = ft.short {
                    if t.test_u16(k as u16) { t.probe_u16(k, full3, buf, i, cands); }
                }
                if !cands.is_empty() {
                    for &spid in cands.iter() {
                        let Some(sp) = self.db.subpat(spid) else { continue };
                        if self.verify(spid, &sp, buf, i, obj, evs, cache).is_none() { continue; }
                        for &sig_id in self.db.refs(&sp) {
                            if let Some(sig) = self.db.sig(sig_id) {
                                if sig.kind() == KIND_NDB {
                                    matched_ndbs.push(sig_id);
                                    if !self.allmatch { return true; }
                                } else {
                                    triggered_ldbs.push((sig_id, spid));
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }

    fn scan_patterns(
        &self,
        buf: &[u8],
        t0: u32,
        t1: Option<u32>,
        obj: &Obj,
        matched_ndbs: &mut Vec<u32>,
        triggered_ldbs: &mut Vec<(u32, u32)>,
    ) {
        if buf.len() < 2 { return; }
        let mut cands: Vec<u32> = Vec::with_capacity(16);
        let mut evs: Vec<EV<'a>> = Vec::with_capacity(16);
        let mut cache: HashMap<u32, (usize, Option<usize>)> = HashMap::new();

        if self.scan_fixed(buf, t0, obj, &mut cands, &mut evs, &mut cache, matched_ndbs, triggered_ldbs) { return; }
        if let Some(t) = t1 {
            if self.scan_fixed(buf, t, obj, &mut cands, &mut evs, &mut cache, matched_ndbs, triggered_ldbs) { return; }
        }

        let mut a4_0 = self.db.anchor_table(t0);
        let mut a4_1 = t1.and_then(|t| self.db.anchor_table(t));
        if a4_0.is_none() { a4_0 = a4_1.take(); }
        let mut sh_0 = self.db.short_table(t0);
        let mut sh_1 = t1.and_then(|t| self.db.short_table(t));
        if sh_0.is_none() { sh_0 = sh_1.take(); }
        if a4_0.is_none() && sh_0.is_none() { return; }

        let mut verify_cands = |pos: usize, cands: &mut Vec<u32>, evs: &mut Vec<EV<'a>>, cache: &mut HashMap<u32, (usize, Option<usize>)>| -> bool {
            for &spid in cands.iter() {
                let Some(sp) = self.db.subpat(spid) else { continue };
                if self.verify(spid, &sp, buf, pos, obj, evs, cache).is_none() { continue; }
                for &sig_id in self.db.refs(&sp) {
                    if let Some(sig) = self.db.sig(sig_id) {
                        if sig.kind() == KIND_NDB {
                            matched_ndbs.push(sig_id);
                            if !self.allmatch { return true; }
                        } else {
                            triggered_ldbs.push((sig_id, spid));
                        }
                    }
                }
            }
            false
        };

        let mut i = 0usize;
        let main_end = buf.len().saturating_sub(7);

        macro_rules! probe_one {
            ($pos:expr, $k:expr, $h:expr) => {{
                cands.clear();
                if let Some(t) = a4_0 { if t.test_hash($h) { t.probe_bucket($k, $h, buf, $pos, &mut cands); } }
                if let Some(t) = a4_1 { if t.test_hash($h) { t.probe_bucket($k, $h, buf, $pos, &mut cands); } }
                if let Some(t) = sh_0 { if t.test_u16($k as u16) { t.probe_u16($k, true, buf, $pos, &mut cands); } }
                if let Some(t) = sh_1 { if t.test_u16($k as u16) { t.probe_u16($k, true, buf, $pos, &mut cands); } }
                if !cands.is_empty() && verify_cands($pos, &mut cands, &mut evs, &mut cache) { return; }
            }};
        }

        match (a4_0, a4_1, sh_0, sh_1) {
            (Some(t0), Some(t1), Some(s0), Some(s1)) => {
                while i < main_end {
                    let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                    let k0 = w as u32; let k1 = (w >> 8) as u32; let k2 = (w >> 16) as u32; let k3 = (w >> 24) as u32;
                    let h0 = mix32(k0); let h1 = mix32(k1); let h2 = mix32(k2); let h3 = mix32(k3);
                    let m0 = t0.test_hash(h0) | t1.test_hash(h0) | s0.test_u16(k0 as u16) | s1.test_u16(k0 as u16);
                    let m1 = t0.test_hash(h1) | t1.test_hash(h1) | s0.test_u16(k1 as u16) | s1.test_u16(k1 as u16);
                    let m2 = t0.test_hash(h2) | t1.test_hash(h2) | s0.test_u16(k2 as u16) | s1.test_u16(k2 as u16);
                    let m3 = t0.test_hash(h3) | t1.test_hash(h3) | s0.test_u16(k3 as u16) | s1.test_u16(k3 as u16);
                    if m0 | m1 | m2 | m3 {
                        if m0 { probe_one!(i, k0, h0); }
                        if m1 { probe_one!(i + 1, k1, h1); }
                        if m2 { probe_one!(i + 2, k2, h2); }
                        if m3 { probe_one!(i + 3, k3, h3); }
                    }
                    i += 4;
                }
            }
            (Some(t0), Some(t1), Some(s0), None) => {
                while i < main_end {
                    let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                    let k0 = w as u32; let k1 = (w >> 8) as u32; let k2 = (w >> 16) as u32; let k3 = (w >> 24) as u32;
                    let h0 = mix32(k0); let h1 = mix32(k1); let h2 = mix32(k2); let h3 = mix32(k3);
                    let m0 = t0.test_hash(h0) | t1.test_hash(h0) | s0.test_u16(k0 as u16);
                    let m1 = t0.test_hash(h1) | t1.test_hash(h1) | s0.test_u16(k1 as u16);
                    let m2 = t0.test_hash(h2) | t1.test_hash(h2) | s0.test_u16(k2 as u16);
                    let m3 = t0.test_hash(h3) | t1.test_hash(h3) | s0.test_u16(k3 as u16);
                    if m0 | m1 | m2 | m3 {
                        if m0 { probe_one!(i, k0, h0); }
                        if m1 { probe_one!(i + 1, k1, h1); }
                        if m2 { probe_one!(i + 2, k2, h2); }
                        if m3 { probe_one!(i + 3, k3, h3); }
                    }
                    i += 4;
                }
            }
            (Some(t0), Some(t1), None, None) => {
                while i < main_end {
                    let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                    let k0 = w as u32; let k1 = (w >> 8) as u32; let k2 = (w >> 16) as u32; let k3 = (w >> 24) as u32;
                    let h0 = mix32(k0); let h1 = mix32(k1); let h2 = mix32(k2); let h3 = mix32(k3);
                    let m0 = t0.test_hash(h0) | t1.test_hash(h0);
                    let m1 = t0.test_hash(h1) | t1.test_hash(h1);
                    let m2 = t0.test_hash(h2) | t1.test_hash(h2);
                    let m3 = t0.test_hash(h3) | t1.test_hash(h3);
                    if m0 | m1 | m2 | m3 {
                        if m0 { probe_one!(i, k0, h0); }
                        if m1 { probe_one!(i + 1, k1, h1); }
                        if m2 { probe_one!(i + 2, k2, h2); }
                        if m3 { probe_one!(i + 3, k3, h3); }
                    }
                    i += 4;
                }
            }
            (Some(t0), None, Some(s0), None) => {
                while i < main_end {
                    let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                    let k0 = w as u32; let k1 = (w >> 8) as u32; let k2 = (w >> 16) as u32; let k3 = (w >> 24) as u32;
                    let h0 = mix32(k0); let h1 = mix32(k1); let h2 = mix32(k2); let h3 = mix32(k3);
                    let m0 = t0.test_hash(h0) | s0.test_u16(k0 as u16);
                    let m1 = t0.test_hash(h1) | s0.test_u16(k1 as u16);
                    let m2 = t0.test_hash(h2) | s0.test_u16(k2 as u16);
                    let m3 = t0.test_hash(h3) | s0.test_u16(k3 as u16);
                    if m0 | m1 | m2 | m3 {
                        if m0 { probe_one!(i, k0, h0); }
                        if m1 { probe_one!(i + 1, k1, h1); }
                        if m2 { probe_one!(i + 2, k2, h2); }
                        if m3 { probe_one!(i + 3, k3, h3); }
                    }
                    i += 4;
                }
            }
            (Some(t0), None, None, None) => {
                while i < main_end {
                    let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                    let k0 = w as u32; let k1 = (w >> 8) as u32; let k2 = (w >> 16) as u32; let k3 = (w >> 24) as u32;
                    let h0 = mix32(k0); let h1 = mix32(k1); let h2 = mix32(k2); let h3 = mix32(k3);
                    let m0 = t0.test_hash(h0);
                    let m1 = t0.test_hash(h1);
                    let m2 = t0.test_hash(h2);
                    let m3 = t0.test_hash(h3);
                    if m0 | m1 | m2 | m3 {
                        if m0 { probe_one!(i, k0, h0); }
                        if m1 { probe_one!(i + 1, k1, h1); }
                        if m2 { probe_one!(i + 2, k2, h2); }
                        if m3 { probe_one!(i + 3, k3, h3); }
                    }
                    i += 4;
                }
            }
            _ => {
                while i < main_end {
                    let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
                    let k0 = w as u32; let k1 = (w >> 8) as u32; let k2 = (w >> 16) as u32; let k3 = (w >> 24) as u32;
                    let h0 = mix32(k0); let h1 = mix32(k1); let h2 = mix32(k2); let h3 = mix32(k3);
                    probe_one!(i, k0, h0);
                    probe_one!(i + 1, k1, h1);
                    probe_one!(i + 2, k2, h2);
                    probe_one!(i + 3, k3, h3);
                    i += 4;
                }
            }
        }

        while i + 2 <= buf.len() {
            let full4 = i + 4 <= buf.len();
            let full3 = i + 3 <= buf.len();
            let k = u32::from_le_bytes([buf[i], buf[i + 1], if full3 { buf[i + 2] } else { 0 }, if full4 { buf[i + 3] } else { 0 }]);
            cands.clear();
            if full4 {
                let h = mix32(k);
                if let Some(t) = a4_0 { if t.test_hash(h) { t.probe_bucket(k, h, buf, i, &mut cands); } }
                if let Some(t) = a4_1 { if t.test_hash(h) { t.probe_bucket(k, h, buf, i, &mut cands); } }
            }
            if let Some(t) = sh_0 { if t.test_u16(k as u16) { t.probe_u16(k, full3, buf, i, &mut cands); } }
            if let Some(t) = sh_1 { if t.test_u16(k as u16) { t.probe_u16(k, full3, buf, i, &mut cands); } }
            if !cands.is_empty() && verify_cands(i, &mut cands, &mut evs, &mut cache) { return; }
            i += 1;
        }
    }

    fn cons_ok(&self, sig: &Sig, obj: &Obj) -> bool {
        let c = sig.cons();
        if c == u32::MAX { return true; }
        let Some(c) = self.db.cons(c) else { return false };
        let within = |v: u64, (lo, hi): (u32, u32)| v >= lo as u64 && v <= hi as u64;
        let unconstrained = |(lo, hi): (u32, u32)| lo == 0 && hi == u32::MAX;
        if !within(obj.data.len() as u64, c.fsize) { return false; }
        if !unconstrained(c.ep) && !obj.exe.as_ref().and_then(|e| e.ep).is_some_and(|ep| within(ep, c.ep)) { return false; }
        if !unconstrained(c.nsect) && !obj.exe.as_ref().is_some_and(|e| !e.sections.is_empty() && within(e.sections.len() as u64, c.nsect)) { return false; }
        match c.container {
            CONT_NONE => {}
            CONT_ANY => if obj.container == CONT_NONE { return false; },
            x => if obj.container != x { return false; },
        }
        if c.handler_type == 100 {
            if filetype::archive(obj.data) != Some(Archive::Zip) {
                return false;
            }
        } else if c.handler_type != 0 && (obj.kind as u32 + 1) != c.handler_type {
            return false;
        }
        if c.icon_group1 != 0 || c.icon_group2 != 0 {
            if !self.db.icon_group_matches(obj.icons(), c.icon_group1, c.icon_group2) {
                return false;
            }
        }
        true
    }
}
