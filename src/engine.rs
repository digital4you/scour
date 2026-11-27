//! Scanning: file hashes, PE section hashes, content patterns, logical
//! signature evaluation and recursion into archives.

use crate::db::*;
use crate::filetype::{self, Archive, ExeInfo, Kind};
use crate::pattern::{self, Matcher, LOWER};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use crate::pattern::EV;
use std::collections::HashMap;
use std::io::Read;

/// Container code for archives no signature names explicitly (gzip, tar).
const CONT_OTHER: u32 = 7;
/// Maximum backtracking steps when verifying one candidate match.
const VERIFY_BUDGET: u32 = 20_000;
/// Cap on recorded part matches of split patterns per buffer.
const MAX_PARTIAL: usize = 1 << 20;

#[derive(Clone, Debug)]
pub struct Limits {
    /// Largest single file (or archive member) that is scanned.
    pub max_file_size: u64,
    /// Total bytes scanned per request, including archive members.
    pub max_scan_size: u64,
    /// Archive nesting depth.
    pub max_recursion: u32,
    /// Files scanned per request, including archive members.
    pub max_files: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_file_size: 100 << 20, max_scan_size: 400 << 20, max_recursion: 17, max_files: 10_000 }
    }
}

pub struct Scanner<'a> {
    db: &'a Db,
    limits: &'a Limits,
    scanned_bytes: u64,
    scanned_files: u32,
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
        Scanner { db, limits, scanned_bytes: 0, scanned_files: 0 }
    }

    /// Scan a buffer; returns the name of the first matching signature.
    pub fn scan(&mut self, data: &[u8]) -> Option<String> {
        self.scan_obj(data, 0, CONT_NONE)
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

    fn report(&self, obj: &mut Obj, name_off: u32) -> Option<String> {
        if self.is_allowlisted(obj) {
            return None;
        }
        Some(self.db.name(name_off).to_string())
    }

    fn scan_obj(&mut self, data: &[u8], depth: u32, container: u32) -> Option<String> {
        if data.len() as u64 > self.limits.max_file_size
            || self.scanned_files >= self.limits.max_files
            || self.scanned_bytes + data.len() as u64 > self.limits.max_scan_size
        {
            return None;
        }
        self.scanned_files += 1;
        self.scanned_bytes += data.len() as u64;

        let kind = filetype::detect(data);
        let exe = match kind {
            Kind::Pe => filetype::pe_info(data),
            Kind::Elf => filetype::elf_info(data),
            _ => None,
        };
        let mut obj = Obj { data, exe, container, hashes: [None, None, None] };
        let size = data.len() as u64;

        // 1. whole-file hashes
        for algo in [HA_MD5, HA_SHA1, HA_SHA256] {
            if let Some(t) = self.db.hash_table(HK_FILE, algo) {
                if t.wants_size(size) {
                    if let Some(n) = t.lookup(obj.hash(algo), size) {
                        if let Some(r) = self.report(&mut obj, n) {
                            return Some(r);
                        }
                        return None; // allow-listed file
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
                                return self.report(&mut obj, n);
                            }
                        }
                    }
                }
            }
        }

        // 3. content signatures
        let mut hits: Vec<u32> = Vec::new();
        let text_like = matches!(kind, Kind::Html | Kind::Mail | Kind::Text);
        let mut raw_targets = vec![0u32];
        if !text_like && kind != Kind::Any {
            raw_targets.push(kind as u32);
        }
        if let Some(sig) = self.scan_patterns(data, &raw_targets, &obj, &mut hits) {
            if let Some(r) = self.report(&mut obj, self.db.sig(sig).name_off()) {
                return Some(r);
            }
            return None;
        }
        if text_like {
            let norm = filetype::normalize_text(data);
            let mut t = vec![Kind::Text as u32];
            if kind != Kind::Text {
                t.push(kind as u32);
            }
            let nobj = Obj { data: &norm, exe: None, container, hashes: [None, None, None] };
            if let Some(sig) = self.scan_patterns(&norm, &t, &nobj, &mut hits) {
                return self.report(&mut obj, self.db.sig(sig).name_off());
            }
        }
        if let Some(sig) = self.eval_logical(&mut hits, &obj) {
            return self.report(&mut obj, self.db.sig(sig).name_off());
        }

        // 4. archives
        if depth < self.limits.max_recursion {
            if let Some(a) = filetype::archive(data) {
                return self.scan_archive(a, data, depth);
            }
        }
        None
    }

    fn scan_archive(&mut self, a: Archive, data: &[u8], depth: u32) -> Option<String> {
        let room = |s: &Self| s.limits.max_file_size.min(s.limits.max_scan_size.saturating_sub(s.scanned_bytes));
        match a {
            Archive::Gzip => {
                let mut out = Vec::new();
                let lim = room(self);
                let _ = flate2::read::MultiGzDecoder::new(data).take(lim + 1).read_to_end(&mut out);
                if out.is_empty() || out.len() as u64 > lim {
                    return None;
                }
                self.scan_obj(&out, depth + 1, CONT_OTHER)
            }
            Archive::Tar => {
                let mut off = 0usize;
                while off + 512 <= data.len() {
                    let h = &data[off..off + 512];
                    if h.iter().all(|&b| b == 0) {
                        break;
                    }
                    let sz = std::str::from_utf8(&h[124..136]).ok().and_then(|s| u64::from_str_radix(s.trim_matches(|c: char| c == '\0' || c == ' '), 8).ok());
                    let Some(sz) = sz else { break };
                    let start = off + 512;
                    let end = start.saturating_add(sz as usize).min(data.len());
                    if (h[156] == b'0' || h[156] == 0) && end > start {
                        if let Some(r) = self.scan_obj(&data[start..end], depth + 1, CONT_OTHER) {
                            return Some(r);
                        }
                    }
                    off = start + (sz as usize).div_ceil(512) * 512;
                }
                None
            }
            Archive::Zip => {
                let mut z = zip::ZipArchive::new(std::io::Cursor::new(data)).ok()?;
                let names: Vec<String> = z.file_names().filter_map(|s| s.ok().map(|c| c.to_string())).collect();
                let has = |n: &str| names.iter().any(|x| x == n);
                let cont = if has("word/document.xml") {
                    CONT_OOXML_WORD
                } else if has("xl/workbook.xml") {
                    CONT_OOXML_XL
                } else if has("ppt/presentation.xml") {
                    CONT_OOXML_PPT
                } else {
                    CONT_ZIP
                };
                for i in 0..z.len() {
                    let lim = room(self);
                    let mut buf = Vec::new();
                    {
                        let Ok(mut f) = z.by_index(i) else { continue };
                        if f.is_dir() || f.encrypted() || f.size() > lim {
                            continue;
                        }
                        buf.reserve(f.size() as usize);
                        if (&mut f).take(lim + 1).read_to_end(&mut buf).is_err() || buf.len() as u64 > lim {
                            continue;
                        }
                    }
                    if let Some(r) = self.scan_obj(&buf, depth + 1, cont) {
                        return Some(r);
                    }
                }
                None
            }
        }
    }

    fn offset_ok(&self, sp: &SubPat, start: usize, obj: &Obj) -> bool {
        let s = start as i64;
        let in_range = |base: i64| s >= base && s <= base + sp.off_b() as i64;
        let sections = || obj.exe.as_ref().map(|e| e.sections.as_slice()).unwrap_or(&[]);
        match sp.off_kind() {
            OFF_ANY => true,
            OFF_ABS => in_range(sp.off_a()),
            OFF_EOF => in_range(obj.data.len() as i64 - sp.off_a()),
            OFF_EP => obj.exe.as_ref().and_then(|e| e.ep).is_some_and(|ep| in_range(ep as i64 + sp.off_a())),
            OFF_SEC => sections().get(sp.off_sec() as usize).is_some_and(|x| in_range(x.raw_off as i64 + sp.off_a())),
            OFF_SL => sections().last().is_some_and(|x| in_range(x.raw_off as i64 + sp.off_a())),
            OFF_SE => sections().get(sp.off_sec() as usize).is_some_and(|x| s >= x.raw_off as i64 && s < x.raw_off as i64 + x.raw_size as i64),
            _ => false,
        }
    }

    /// Verify a candidate at an anchor hit; returns the match (start, end).
    ///
    /// Patterns with unbounded gaps use `cache`: if the part after the first
    /// gap failed from position p, it fails from any later position too
    /// (and mirrored for the part before the last gap), so repeated anchor
    /// hits do not search the rest of the file again.
    fn verify(&self, spid: u32, sp: &SubPat, buf: &[u8], anchor_pos: usize, obj: &Obj, cache: &mut HashMap<u32, (usize, Option<usize>)>) -> Option<(usize, usize)> {
        let evs = pattern::decode(self.db.prog(sp));
        let ei = sp.anchor_elem();
        let estart = anchor_pos.checked_sub(sp.anchor_byte())?;
        let nocase = sp.flags() & SP_NOCASE != 0;
        let fullword = sp.flags() & SP_FULLWORD != 0;
        let mut m = Matcher { buf, nocase, budget: VERIFY_BUDGET };
        let word = |b: u8| b.is_ascii_alphanumeric();
        let end_ok = |e: usize| !fullword || e >= buf.len() || !word(buf[e]);
        let start_ok = |st: usize| (!fullword || st == 0 || !word(buf[st - 1])) && self.offset_ok(sp, st, obj);
        let unbounded = |e: &EV| matches!(e, EV::Skip(_, pattern::UNBOUNDED));

        let mut end = 0;
        match (ei + 1..evs.len()).find(|&k| unbounded(&evs[k])) {
            None => {
                if !m.fwd(&evs, ei, estart, &mut |e| {
                    end = e;
                    end_ok(e)
                }) {
                    return None;
                }
            }
            Some(j) => {
                let mut local_end = 0;
                if !m.fwd(&evs[..j], ei, estart, &mut |e| {
                    local_end = e;
                    true
                }) {
                    return None;
                }
                let c = cache.entry(spid).or_insert((usize::MAX, None));
                if local_end >= c.0 {
                    return None;
                }
                if !m.fwd(&evs, j, local_end, &mut |e| {
                    end = e;
                    end_ok(e)
                }) {
                    c.0 = c.0.min(local_end);
                    return None;
                }
            }
        }
        let mut start = 0;
        match (0..ei).rev().find(|&k| unbounded(&evs[k])) {
            None => {
                if !m.bwd(&evs, ei, estart, &mut |st| {
                    start = st;
                    start_ok(st)
                }) {
                    return None;
                }
            }
            Some(k) => {
                let mut local_start = 0;
                if !m.bwd(&evs[k + 1..], ei - (k + 1), estart, &mut |st| {
                    local_start = st;
                    true
                }) {
                    return None;
                }
                let c = cache.entry(spid).or_insert((usize::MAX, None));
                if c.1.is_some_and(|f| local_start <= f) {
                    return None;
                }
                if !m.bwd(&evs, k + 1, local_start, &mut |st| {
                    start = st;
                    start_ok(st)
                }) {
                    c.1 = Some(c.1.map_or(local_start, |f| f.max(local_start)));
                    return None;
                }
            }
        }
        Some((start, end))
    }

    /// Scan `buf` against the anchor tables of `targets`. Logical-signature
    /// hits are appended to `hits`; a matching body signature is returned.
    fn scan_patterns(&self, buf: &[u8], targets: &[u32], obj: &Obj, hits: &mut Vec<u32>) -> Option<u32> {
        if buf.len() < 3 {
            return None;
        }
        // (table, nocase, 3-byte key) for every table that applies
        let mut tables = Vec::new();
        for &t in targets {
            for (nocase, short) in [(false, false), (true, false), (false, true), (true, true)] {
                if let Some(a) = self.db.anchor_table(t, nocase, short) {
                    tables.push((a, nocase, short));
                }
            }
        }
        if tables.is_empty() {
            return None;
        }
        let any_nocase = tables.iter().any(|t| t.1);
        // matches of parts of split patterns: (group, part, start, end)
        let mut partial: Vec<(u32, u16, usize, usize)> = Vec::new();
        let mut cands: Vec<u32> = Vec::new();
        let mut cache: HashMap<u32, (usize, Option<usize>)> = HashMap::new();
        let byte = |j: usize| buf.get(j).copied().unwrap_or(0);
        let mut k: u32 = u32::from_le_bytes([0, byte(0), byte(1), byte(2)]);
        let mut lk: u32 = u32::from_le_bytes([0, LOWER[byte(0) as usize], LOWER[byte(1) as usize], LOWER[byte(2) as usize]]);
        // the last position only has room for a 3-byte anchor
        for i in 0..=buf.len() - 3 {
            let full = i + 4 <= buf.len();
            let next = byte(i + 3);
            k = (k >> 8) | ((next as u32) << 24);
            if any_nocase {
                lk = (lk >> 8) | ((LOWER[next as usize] as u32) << 24);
            }
            for (t, nocase, short) in &tables {
                let key = if *nocase { lk } else { k };
                if *short {
                    t.probe(key & 0x00FF_FFFF, buf, i, *nocase, |sp| cands.push(sp));
                } else if full {
                    t.probe(key, buf, i, *nocase, |sp| cands.push(sp));
                }
            }
            if cands.is_empty() {
                continue;
            }
            for spid in cands.drain(..) {
                let sp = self.db.subpat(spid);
                let Some((st, en)) = self.verify(spid, &sp, buf, i, obj, &mut cache) else { continue };
                if sp.nparts() > 1 {
                    if partial.len() < MAX_PARTIAL {
                        partial.push((sp.group(), sp.part() as u16, st, en));
                    }
                    continue;
                }
                if let Some(sig) = self.record(&sp, hits) {
                    return Some(sig);
                }
            }
        }
        // split patterns: the parts must occur in order with their minimum gaps
        partial.sort_unstable();
        let mut i = 0;
        while i < partial.len() {
            let g = partial[i].0;
            let mut j = i;
            while j < partial.len() && partial[j].0 == g {
                j += 1;
            }
            let first = self.db.subpat(g);
            let nparts = first.nparts();
            let mut prev_end: Option<usize> = None;
            let mut ok = true;
            for p in 0..nparts {
                let gap = if p == 0 { 0 } else { self.db.subpat(g + p as u32).gap() as usize };
                let best = partial[i..j]
                    .iter()
                    .filter(|m| m.1 as usize == p && prev_end.is_none_or(|pe| m.2 >= pe + gap))
                    .map(|m| m.3)
                    .min();
                match best {
                    Some(e) => prev_end = Some(e),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                if let Some(sig) = self.record(&first, hits) {
                    return Some(sig);
                }
            }
            i = j;
        }
        None
    }

    /// Record a full pattern match; returns a body signature that matched outright.
    fn record(&self, sp: &SubPat, hits: &mut Vec<u32>) -> Option<u32> {
        for &r in self.db.refs(sp) {
            let sig = r >> 6;
            if self.db.sig(sig).kind() == KIND_NDB {
                return Some(sig);
            }
            hits.push(r);
        }
        None
    }

    fn cons_ok(&self, sig: &Sig, obj: &Obj) -> bool {
        let c = sig.cons();
        if c == u32::MAX {
            return true;
        }
        let c = self.db.cons(c);
        let within = |v: u64, (lo, hi): (u32, u32)| v >= lo as u64 && v <= hi as u64;
        let unconstrained = |(lo, hi): (u32, u32)| lo == 0 && hi == u32::MAX;
        if !within(obj.data.len() as u64, c.fsize) {
            return false;
        }
        if !unconstrained(c.ep) && !obj.exe.as_ref().and_then(|e| e.ep).is_some_and(|ep| within(ep, c.ep)) {
            return false;
        }
        if !unconstrained(c.nsect) && !obj.exe.as_ref().is_some_and(|e| !e.sections.is_empty() && within(e.sections.len() as u64, c.nsect)) {
            return false;
        }
        match c.container {
            CONT_NONE => true,
            CONT_ANY => obj.container != CONT_NONE,
            x => obj.container == x,
        }
    }

    fn eval_logical(&self, hits: &mut [u32], obj: &Obj) -> Option<u32> {
        hits.sort_unstable();
        let mut i = 0;
        let mut counts = [0u32; 64];
        while i < hits.len() {
            let sig = hits[i] >> 6;
            counts.fill(0);
            while i < hits.len() && hits[i] >> 6 == sig {
                counts[(hits[i] & 63) as usize] += 1;
                i += 1;
            }
            let s = self.db.sig(sig);
            if self.cons_ok(&s, obj) && eval_expr(self.db.expr(&s), &counts) {
                return Some(sig);
            }
        }
        None
    }
}

fn eval_expr(code: &[u8], counts: &[u32; 64]) -> bool {
    // Each value is (match count, number of distinct subsignatures matched).
    let mut st: Vec<(u32, u32)> = Vec::with_capacity(16);
    let mut i = 0;
    while i < code.len() {
        match code[i] {
            EX_SUB => {
                let c = counts[code[i + 1] as usize];
                st.push((c, (c > 0) as u32));
                i += 2;
            }
            EX_AND | EX_OR => {
                let (Some(b), Some(a)) = (st.pop(), st.pop()) else { return false };
                let v = if code[i] == EX_OR || (a.0 > 0 && b.0 > 0) { (a.0 + b.0, a.1 + b.1) } else { (0, 0) };
                st.push(v);
                i += 1;
            }
            EX_CMP => {
                let op = code[i + 1];
                let n = rd32(code, i + 2);
                let m = rd32(code, i + 6);
                let Some(x) = st.pop() else { return false };
                let ok = match op {
                    b'=' => x.0 == n && (m == u32::MAX || x.1 >= m),
                    b'>' => x.0 > n && (m == u32::MAX || x.1 > m),
                    _ => x.0 < n && (m == u32::MAX || x.1 < m),
                };
                st.push(if ok { (1, 1) } else { (0, 0) });
                i += 10;
            }
            _ => return false,
        }
    }
    st.pop().is_some_and(|v| v.0 > 0)
}
