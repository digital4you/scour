//! Scanning: file hashes, PE section hashes, 64-bit blocked-Bloom trigger-indexed
//! content scanning, fixed-offset fast path, lazy logical + PCRE evaluation,
//! heuristic alerts, and archive/MIME/OLE2+VBA/PDF unpacking.

use crate::db::*;
use crate::filetype::{self, Archive, ExeInfo, Kind};
use crate::pattern::{self, is_word, Matcher, EV, LOWER};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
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
        }
    }
}

pub struct Scanner<'a> {
    db: &'a Db,
    limits: &'a Limits,
    scanned_bytes: u64,
    scanned_files: u32,
    allmatch: bool,
    matches: Vec<String>,
}

struct Obj<'b> {
    data: &'b [u8],
    exe: Option<ExeInfo>,
    container: u32,
    hashes: [Option<Vec<u8>>; 3],
}

impl Obj<'_> {
    fn hash(&mut self, algo: u32) -> &[u8] {
        let data = self.data;
        self.hashes[algo as usize].get_or_insert_with(|| match algo {
            HA_MD5 => Md5::digest(data).to_vec(),
            HA_SHA1 => Sha1::digest(data).to_vec(),
            _ => Sha256::digest(data).to_vec(),
        })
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
        Scanner { db, limits, scanned_bytes: 0, scanned_files: 0, allmatch: false, matches: Vec::new() }
    }

    pub fn scan(&mut self, data: &[u8]) -> Option<String> {
        self.allmatch = false;
        self.matches.clear();
        self.scan_obj(data, 0, CONT_NONE);
        self.matches.pop()
    }

    pub fn scan_all(&mut self, data: &[u8]) -> Vec<String> {
        self.allmatch = true;
        self.matches.clear();
        self.scan_obj(data, 0, CONT_NONE);
        std::mem::take(&mut self.matches)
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
        if self.done() {
            return;
        }
        if data.len() as u64 > self.limits.max_file_size {
            if self.limits.alert_exceeds_max {
                self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize");
            }
            return;
        }
        if self.scanned_files >= self.limits.max_files {
            if self.limits.alert_exceeds_max {
                self.record_heuristic("Heuristics.Limits.Exceeded.MaxFiles");
            }
            return;
        }
        if self.scanned_bytes.saturating_add(data.len() as u64) > self.limits.max_scan_size {
            if self.limits.alert_exceeds_max {
                self.record_heuristic("Heuristics.Limits.Exceeded.MaxScanSize");
            }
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
        let mut obj = Obj { data, exe, container, hashes: [None, None, None] };
        let size = data.len() as u64;

        // 1. whole-file hashes (single-pass chunked hashing when multiple algos want this size)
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
                    if self.record_hit(&mut obj, n) {
                        return;
                    }
                }
            }
        }

        // 2. PE section hashes
        if kind == Kind::Pe {
            let sections: Vec<_> = obj.exe.as_ref().map(|e| e.sections.clone()).unwrap_or_default();
            for s in sections {
                let (o, l) = (s.raw_off as usize, s.raw_size as usize);
                if l == 0 || o.checked_add(l).is_none_or(|e| e > data.len()) {
                    continue;
                }
                for algo in [HA_MD5, HA_SHA1, HA_SHA256] {
                    if let Some(t) = self.db.hash_table(HK_PESECT, algo) {
                        if t.wants_size(l as u64) {
                            if let Some(n) = t.lookup(&hash_bytes(algo, &data[o..o + l]), l as u64) {
                                if self.record_hit(&mut obj, n) {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. content signatures (raw targets)
        let text_like = matches!(kind, Kind::Html | Kind::Mail | Kind::Text);
        let raw_t1 = if !text_like && kind != Kind::Any { Some(kind as u32) } else { None };
        let mut triggered_ldbs: Vec<(u32, u32)> = Vec::new();
        let mut matched_ndbs: Vec<u32> = Vec::new();
        self.scan_patterns(data, 0, raw_t1, &obj, &mut matched_ndbs, &mut triggered_ldbs);
        let container_target = match container {
            CONT_OLE2 if raw_t1 != Some(Kind::Ole2 as u32) => Some(Kind::Ole2 as u32),
            CONT_PDF if raw_t1 != Some(Kind::Pdf as u32) => Some(Kind::Pdf as u32),
            _ => None,
        };
        if let Some(ct) = container_target {
            self.scan_patterns(data, ct, None, &obj, &mut matched_ndbs, &mut triggered_ldbs);
        }
        for sig_id in matched_ndbs.drain(..) {
            if let Some(sig) = self.db.sig(sig_id) {
                if self.record_hit(&mut obj, sig.name_off()) {
                    return;
                }
            }
        }
        if !triggered_ldbs.is_empty() {
            self.eval_triggered_ldbs(&mut triggered_ldbs, data, &mut obj);
            if self.done() {
                return;
            }
        }

        // 4. normalized text/HTML/mail content signatures
        if text_like {
            let norm = if kind == Kind::Html {
                filetype::normalize_html(data)
            } else {
                filetype::normalize_text(data)
            };
            let norm_t1 = if kind != Kind::Text { Some(kind as u32) } else { None };
            let nobj = Obj { data: &norm, exe: None, container, hashes: [None, None, None] };
            triggered_ldbs.clear();
            matched_ndbs.clear();
            self.scan_patterns(&norm, Kind::Text as u32, norm_t1, &nobj, &mut matched_ndbs, &mut triggered_ldbs);
            for sig_id in matched_ndbs.drain(..) {
                if let Some(sig) = self.db.sig(sig_id) {
                    if self.record_hit(&mut obj, sig.name_off()) {
                        return;
                    }
                }
            }
            if !triggered_ldbs.is_empty() {
                let mut found_names = Vec::new();
                self.collect_triggered_ldbs(&mut triggered_ldbs, &norm, &nobj, &mut found_names);
                for name in found_names {
                    if self.record_hit_name(&mut obj, name) {
                        return;
                    }
                }
            }
        }

        // 5. archives & containers
        if depth < self.limits.max_recursion {
            if let Some(a) = filetype::archive(data) {
                self.scan_archive(a, data, depth);
            } else if kind == Kind::Ole2 {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                for st in crate::ole2::extract_streams(data, max_one, max_tot) {
                    if self.done() || self.scanned_files >= self.limits.max_files {
                        break;
                    }
                    self.scan_obj(&st.data, depth + 1, CONT_OLE2);
                }
            } else if kind == Kind::Mail {
                let max_part = self.room().min(usize::MAX as u64) as usize;
                for part in crate::mime::extract_parts(data, max_part) {
                    if self.done() || self.scanned_files >= self.limits.max_files {
                        break;
                    }
                    self.scan_obj(&part, depth + 1, CONT_MAIL);
                }
            } else if kind == Kind::Pdf {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                for st in crate::pdf::extract_streams(data, max_one, max_tot) {
                    if self.done() || self.scanned_files >= self.limits.max_files {
                        break;
                    }
                    self.scan_obj(&st, depth + 1, CONT_PDF);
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
            Archive::Zip => {
                let Ok(mut z) = zip::ZipArchive::new(std::io::Cursor::new(data)) else { return };
                let mut cont = CONT_ZIP;
                for name in z.file_names().flatten() {
                    match name.as_ref() {
                        "word/document.xml" => { cont = CONT_OOXML_WORD; break; }
                        "xl/workbook.xml" => { cont = CONT_OOXML_XL; break; }
                        "ppt/presentation.xml" => { cont = CONT_OOXML_PPT; break; }
                        _ => {}
                    }
                }
                for i in 0..z.len() {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    let lim = self.room();
                    let mut buf = Vec::new();
                    {
                        let Ok(mut f) = z.by_index(i) else { continue };
                        if f.is_dir() { continue; }
                        if f.encrypted() {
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
                    }
                    self.scan_obj(&buf, depth + 1, cont);
                }
            }
        }
    }

    fn offset_ok_raw(&self, kind: u8, sec: u8, a: i64, b: u64, start: usize, obj: &Obj) -> bool {
        let s = start as i64;
        let in_range = |base: i64| s >= base && s <= base + b as i64;
        let sections = || obj.exe.as_ref().map(|e| e.sections.as_slice()).unwrap_or(&[]);
        match kind {
            OFF_ANY => true,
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
        if !pattern::decode_into(self.db.prog(sp), evs) {
            return None;
        }
        let ei = sp.anchor_elem();
        if ei >= evs.len() {
            return None;
        }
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
                let c = cache.entry(spid).or_insert((usize::MAX, None));
                if c.1.is_some_and(|f| local_start <= f) { return None; }
                if !m.bwd(evs, k + 1, local_start, &mut |st| { start = st; start_ok(st) }) {
                    c.1 = Some(c.1.map_or(local_start, |f| f.max(local_start)));
                    return None;
                }
            }
        }
        Some((start, end))
    }

    fn count_subpat(&self, spid: u32, buf: &[u8], obj: &Obj, limit: u32) -> u32 {
        if limit == 0 { return 0; }
        let Some(sp) = self.db.subpat(spid) else { return 0 };
        let Some((min_st, max_st)) = self.offset_bounds(&sp, obj) else { return 0 };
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
            let lo = min_st.saturating_add(ab).min(buf.len());
            let hi = max_st.saturating_add(ab).saturating_add(alen).min(buf.len());
            (lo, hi)
        } else {
            (0, buf.len())
        };
        if s_lo > s_hi { return 0; }

        if alen == 0 {
            let mut evs_v = Vec::new();
            for pos in min_st..=max_st {
                if let Some((st, _)) = self.verify(spid, &sp, buf, pos, obj, &mut evs_v, &mut cache) {
                    if last_start != Some(st) {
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
        let hay = &buf[s_lo..s_hi];
        let mut evs_v = Vec::new();

        if !nocase {
            if alen >= 2 {
                // Must advance by 1 (not needle.len()) so self-overlapping anchors like "MMMM" in "MMMMMM" are never skipped!
                let finder = memchr::memmem::Finder::new(needle);
                let mut cur = 0usize;
                while let Some(rel) = finder.find(&hay[cur..]) {
                    let off = cur + rel;
                    cur = off + 1;
                    if let Some((st, _)) = self.verify(spid, &sp, buf, s_lo + off, obj, &mut evs_v, &mut cache) {
                        if last_start != Some(st) {
                            last_start = Some(st);
                            count += 1;
                            if count >= limit { return count; }
                        }
                    }
                }
            } else {
                for off in memchr::memchr_iter(needle[0], hay) {
                    if let Some((st, _)) = self.verify(spid, &sp, buf, s_lo + off, obj, &mut evs_v, &mut cache) {
                        if last_start != Some(st) {
                            last_start = Some(st);
                            count += 1;
                            if count >= limit { return count; }
                        }
                    }
                }
            }
        } else {
            let b0 = needle[0];
            let search_end = (s_hi - alen + 1).min(buf.len());
            let hay1 = &buf[s_lo..search_end];
            let check_rest = |pos: usize| -> bool {
                for j in 1..alen {
                    if LOWER[buf[pos + j] as usize] != needle[j] { return false; }
                }
                true
            };
            if b0.is_ascii_alphabetic() {
                for off in memchr::memchr2_iter(b0, b0.to_ascii_uppercase(), hay1) {
                    let pos = s_lo + off;
                    if !check_rest(pos) { continue; }
                    if let Some((st, _)) = self.verify(spid, &sp, buf, pos, obj, &mut evs_v, &mut cache) {
                        if last_start != Some(st) {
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
                    if let Some((st, _)) = self.verify(spid, &sp, buf, pos, obj, &mut evs_v, &mut cache) {
                        if last_start != Some(st) {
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

    /// Short-circuiting lazy LDB evaluator:
    /// - Immediately rejects if TDB constraints (`FileSize`, `EntryPoint`, `NumberOfSections`, `Container`) fail.
    /// - Reuses the known match of `trig_spid` (zero re-scanning when limit == 1).
    /// - Short-circuits `AND` / `OR` branches so failed conjunctions stop on the VERY FIRST missing subsig!
    /// - Passes exact per-subexpression count limits (1 outside comparisons, `n+1` only inside `Cmp`).
    fn eval_ldb(&self, sig_id: u32, trig_spid: u32, buf: &[u8], obj: &Obj) -> bool {
        let Some(sig) = self.db.sig(sig_id) else { return false };
        if !self.cons_ok(&sig, obj) {
            return false;
        }
        let nsub = sig.nsub().min(64);
        // Memoized (count, computed_up_to_limit) per subsignature index.
        let mut memo: [(u32, u32); 64] = [(0, 0); 64];
        // Pre-populate any subsig whose subpat is the trigger that already matched!
        for idx in 0..nsub {
            match self.db.sig_sub(&sig, idx) {
                Some(SigSub::Hex1(sp0)) if sp0 == trig_spid => memo[idx] = (1, 1),
                Some(SigSub::Hex2(sp0, sp1)) if sp0 == trig_spid || sp1 == trig_spid => memo[idx] = (1, 1),
                _ => {}
            }
        }
        let expr = self.db.expr(&sig);
        self.eval_expr_lazy(expr, &sig, buf, obj, &mut memo, 0).0 > 0
    }

    /// Estimate the scan cost of a subsignature (lower = cheaper to check first in AND).
    fn sub_cost(&self, sig: &Sig, idx: usize, memo: &[(u32, u32); 64]) -> u32 {
        if memo[idx].1 > 0 {
            // Already known to be true (trigger): check the OTHER side of AND first!
            return if memo[idx].0 > 0 { 10_000 } else { 0 };
        }
        match self.db.sig_sub(sig, idx) {
            Some(SigSub::Hex1(sp0)) => {
                let Some(sp) = self.db.subpat(sp0) else { return 500 };
                let fixed = sp.off_kind() != OFF_ANY && sp.off_b() <= 4096;
                let nocase = sp.flags() & SP_NOCASE != 0;
                let alen = sp.anchor_len();
                if fixed { 1 } else if !nocase && alen >= 4 { 10 } else if !nocase && alen >= 2 { 25 } else if alen >= 1 { 200 } else { 5000 }
            }
            Some(SigSub::Hex2(_, _)) => 40,
            Some(SigSub::Pcre(_)) => 1000,
            None => 0,
        }
    }

    fn eval_sub_count(&self, sig: &Sig, idx: usize, need: u32, buf: &[u8], obj: &Obj, memo: &mut [(u32, u32); 64], depth: u8) -> u32 {
        if idx >= 64 || need == 0 {
            return 0;
        }
        if memo[idx].1 >= need {
            return memo[idx].0;
        }
        let c = match self.db.sig_sub(sig, idx) {
            Some(SigSub::Hex1(sp0)) => self.count_subpat(sp0, buf, obj, need),
            Some(SigSub::Hex2(sp0, sp1)) => {
                let c0 = self.count_subpat(sp0, buf, obj, need);
                let rem = need.saturating_sub(c0);
                let c1 = if rem > 0 { self.count_subpat(sp1, buf, obj, rem) } else { 0 };
                c0.saturating_add(c1)
            }
            Some(SigSub::Pcre(pid)) => {
                if depth > 8 {
                    0
                } else if let Some(pr) = self.db.pcre_rec(pid) {
                    let trig = self.db.expr_slice(pr.trig_off(), pr.trig_len());
                    if self.eval_expr_lazy(trig, sig, buf, obj, memo, depth + 1).0 > 0 {
                        if let Some(re) = self.db.pcre_regex(pid) {
                            let start_off = if pr.off_kind() == OFF_ANY {
                                Some(0usize)
                            } else {
                                self.offset_bounds_raw(pr.off_kind(), pr.off_sec(), pr.off_a(), pr.off_b(), obj).map(|(lo, _)| lo)
                            };
                            if let Some(so) = start_off {
                                let hay = &buf[so.min(buf.len())..];
                                let max_shift = pr.off_b() as usize;
                                if pr.flags() & PCRE_G != 0 && need > 1 {
                                    re.find_iter(hay)
                                        .filter(|m| max_shift == 0 || m.start() <= max_shift)
                                        .take(need as usize)
                                        .count() as u32
                                } else {
                                    re.find(hay).is_some_and(|m| max_shift == 0 || m.start() <= max_shift) as u32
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

    fn eval_expr_lazy(&self, code: &[u8], sig: &Sig, buf: &[u8], obj: &Obj, memo: &mut [(u32, u32); 64], depth: u8) -> (u32, u64) {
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
            depth: u8,
        ) -> (u32, u64) {
            match nodes[id] {
                Node::Sub(idx) => {
                    let c = s.eval_sub_count(sig, idx as usize, need, buf, obj, memo, depth);
                    let mask = if c > 0 && idx < 64 { 1u64 << idx } else { 0 };
                    (c, mask)
                }
                Node::And(a, b) => {
                    // Evaluate cheaper/non-trigger branch first so a failing AND short-circuits immediately!
                    let (first, second) = if node_cost(s, sig, nodes, a, memo) <= node_cost(s, sig, nodes, b, memo) {
                        (a, b)
                    } else {
                        (b, a)
                    };
                    let va = eval_node(s, sig, nodes, first, need, buf, obj, memo, depth);
                    if va.0 == 0 {
                        return (0, 0);
                    }
                    let vb = eval_node(s, sig, nodes, second, need, buf, obj, memo, depth);
                    if vb.0 == 0 {
                        return (0, 0);
                    }
                    (va.0.saturating_add(vb.0), va.1 | vb.1)
                }
                Node::Or(a, b) => {
                    let (first, second) = if node_cost(s, sig, nodes, a, memo) <= node_cost(s, sig, nodes, b, memo) {
                        (a, b)
                    } else {
                        (b, a)
                    };
                    let va = eval_node(s, sig, nodes, first, need, buf, obj, memo, depth);
                    if need == 1 && va.0 > 0 {
                        return va; // boolean OR short-circuit!
                    }
                    let vb = eval_node(s, sig, nodes, second, need, buf, obj, memo, depth);
                    (va.0.saturating_add(vb.0), va.1 | vb.1)
                }
                Node::Cmp(x, op, n, m) => {
                    let sub_need = n.saturating_add(1).min(100_000);
                    let vx = eval_node(s, sig, nodes, x, sub_need, buf, obj, memo, depth);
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

        eval_node(self, sig, &nodes, root, 1, buf, obj, memo, depth)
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

    /// Scan ONLY the tiny fixed-offset windows (`0`, `EP`, `EOF`, `S0..Sn`, `SL`) for target `tgt`.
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
        // Collect resolved byte intervals `[lo, hi)` and merge overlaps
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
                if lo < hi {
                    ranges.push((lo, hi));
                }
            }
        }
        if ranges.is_empty() {
            return false;
        }
        ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            if let Some(last) = merged.last_mut() {
                if lo <= last.1 {
                    last.1 = last.1.max(hi);
                    continue;
                }
            }
            merged.push((lo, hi));
        }

        for (lo, hi) in merged {
            let end_pos = hi.min(buf.len().saturating_sub(1));
            for i in lo..end_pos {
                if i + 2 > buf.len() { break; }
                let full4 = i + 4 <= buf.len();
                let full3 = i + 3 <= buf.len();
                let b0 = buf[i];
                let b1 = buf[i + 1];
                let b2 = if full3 { buf[i + 2] } else { 0 };
                let b3 = if full4 { buf[i + 3] } else { 0 };
                let k = u32::from_le_bytes([b0, b1, b2, b3]);
                cands.clear();
                if full4 {
                    if let Some(t) = ft.anchor4 {
                        let h = mix32(k);
                        if t.test_hash(h) {
                            t.probe_bucket(k, h, buf, i, cands);
                        }
                    }
                }
                if let Some(t) = ft.short {
                    if t.test_u16(k as u16) {
                        t.probe_u16(k, full3, buf, i, cands);
                    }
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

    /// Ultra-fast full-file content scanner:
    /// - Fixed-offset triggers checked in O(1) microsecond windows first.
    /// - Full-file scan has ZERO nocase overhead (folded into exact tables) and
    ///   uses 64-bit word-blocked 3-bit Bloom filters (~0.07% FPR) + 4x unrolled MLP!
    fn scan_patterns(
        &self,
        buf: &[u8],
        t0: u32,
        t1: Option<u32>,
        obj: &Obj,
        matched_ndbs: &mut Vec<u32>,
        triggered_ldbs: &mut Vec<(u32, u32)>,
    ) {
        if buf.len() < 2 {
            return;
        }
        let mut cands: Vec<u32> = Vec::with_capacity(16);
        let mut evs: Vec<EV<'a>> = Vec::with_capacity(16);
        let mut cache: HashMap<u32, (usize, Option<usize>)> = HashMap::new();

        // 1. Check narrow fixed-offset triggers first (scans ~1 KB total!)
        if self.scan_fixed(buf, t0, obj, &mut cands, &mut evs, &mut cache, matched_ndbs, triggered_ldbs) {
            return;
        }
        if let Some(t) = t1 {
            if self.scan_fixed(buf, t, obj, &mut cands, &mut evs, &mut cache, matched_ndbs, triggered_ldbs) {
                return;
            }
        }

        // 2. Full-file anchor tables (at most 2 4-byte Bloom tables + at most 2 8-KiB short tables)
        let mut a4_0 = self.db.anchor_table(t0);
        let mut a4_1 = t1.and_then(|t| self.db.anchor_table(t));
        if a4_0.is_none() {
            a4_0 = a4_1.take();
        }
        let mut sh_0 = self.db.short_table(t0);
        let mut sh_1 = t1.and_then(|t| self.db.short_table(t));
        if sh_0.is_none() {
            sh_0 = sh_1.take();
        }
        if a4_0.is_none() && sh_0.is_none() {
            return;
        }

        let mut verify_cands = |pos: usize, cands: &mut Vec<u32>, evs: &mut Vec<EV<'a>>, cache: &mut HashMap<u32, (usize, Option<usize>)>| -> bool {
            for &spid in cands.iter() {
                let Some(sp) = self.db.subpat(spid) else { continue };
                if self.verify(spid, &sp, buf, pos, obj, evs, cache).is_none() {
                    continue;
                }
                for &sig_id in self.db.refs(&sp) {
                    if let Some(sig) = self.db.sig(sig_id) {
                        if sig.kind() == KIND_NDB {
                            matched_ndbs.push(sig_id);
                            if !self.allmatch {
                                return true;
                            }
                        } else {
                            triggered_ldbs.push((sig_id, spid));
                        }
                    }
                }
            }
            false
        };

        // Specialized ultra-tight hot loop for the 99% common case: (a4_0, optional a4_1, optional sh_0, optional sh_1)
        let mut i = 0usize;
        let main_end = buf.len().saturating_sub(7);

        macro_rules! probe_one {
            ($pos:expr, $k:expr, $h:expr) => {{
                cands.clear();
                if let Some(t) = a4_0 {
                    if t.test_hash($h) { t.probe_bucket($k, $h, buf, $pos, &mut cands); }
                }
                if let Some(t) = a4_1 {
                    if t.test_hash($h) { t.probe_bucket($k, $h, buf, $pos, &mut cands); }
                }
                if let Some(t) = sh_0 {
                    if t.test_u16($k as u16) { t.probe_u16($k, true, buf, $pos, &mut cands); }
                }
                if let Some(t) = sh_1 {
                    if t.test_u16($k as u16) { t.probe_u16($k, true, buf, $pos, &mut cands); }
                }
                if !cands.is_empty() && verify_cands($pos, &mut cands, &mut evs, &mut cache) {
                    return;
                }
            }};
        }

        // Specialize by exact table presence so the inner loop has ZERO runtime option branches!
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

        // Tail: remaining positions where at least 2 bytes remain
        while i + 2 <= buf.len() {
            let full4 = i + 4 <= buf.len();
            let full3 = i + 3 <= buf.len();
            let b0 = buf[i];
            let b1 = buf[i + 1];
            let b2 = if full3 { buf[i + 2] } else { 0 };
            let b3 = if full4 { buf[i + 3] } else { 0 };
            let k = u32::from_le_bytes([b0, b1, b2, b3]);
            cands.clear();
            if full4 {
                let h = mix32(k);
                if let Some(t) = a4_0 {
                    if t.test_hash(h) { t.probe_bucket(k, h, buf, i, &mut cands); }
                }
                if let Some(t) = a4_1 {
                    if t.test_hash(h) { t.probe_bucket(k, h, buf, i, &mut cands); }
                }
            }
            if let Some(t) = sh_0 {
                if t.test_u16(k as u16) { t.probe_u16(k, full3, buf, i, &mut cands); }
            }
            if let Some(t) = sh_1 {
                if t.test_u16(k as u16) { t.probe_u16(k, full3, buf, i, &mut cands); }
            }
            if !cands.is_empty() && verify_cands(i, &mut cands, &mut evs, &mut cache) {
                return;
            }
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
            CONT_NONE => true,
            CONT_ANY => obj.container != CONT_NONE,
            x => obj.container == x,
        }
    }
}
