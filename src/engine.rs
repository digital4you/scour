//! Scanning: file hashes, PE section hashes, fuzzy image hashes, PE icons & VersionInfo,
//! 64-bit blocked-Bloom trigger-indexed content scanning, fixed-offset fast path,
//! lazy short-circuiting logical + PCRE + ByteCmp evaluation, heuristic alerts,
//! and archive/MIME/OLE2+VBA/PDF/HTML-data-URI unpacking.

use crate::db::*;
use crate::filetype::{self, Archive, ExeInfo, Kind};
use crate::pattern::{self, is_word, Matcher, EV, LOWER};
use crate::url::extract::{Collector, Policy, UrlReport};
use aho_corasick::packed;
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::io::Read;

const VERIFY_BUDGET: u32 = 20_000;
const MAX_ZIP_RESERVE: usize = 1 << 20;
/// ClamAV's default normalisation limits (MaxHTMLNormalize, MaxHTMLNoTags, MaxScriptNormalize).
const HTML_NORMALIZE_MAX: usize = 40 << 20;
const HTML_NOTAGS_MAX: usize = 8 << 20;
const TEXT_NORMALIZE_MAX: usize = 20 << 20;

/// With `SCOUR_TRACE` set in the environment, one line per scanned object on stderr:
/// `TRACE obj|part|member depth=D kind=K size=N sha256=H` (`part` for disk image partitions,
/// which are scanned raw; `member` for the other objects a disk image yields, before they are
/// scanned), to compare what the unpackers produce with other tools. Never the content.
fn trace(what: &str, kind: Kind, data: &[u8], depth: u32) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::env::var_os("SCOUR_TRACE").is_some()) {
        let hex: String = crate::digests::md5_sha256(data).1.iter().map(|b| format!("{b:02x}")).collect();
        eprintln!("TRACE {what} depth={depth} kind={kind:?} size={} sha256={hex}", data.len());
    }
}

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_file_size: u64,
    pub max_scan_size: u64,
    pub max_recursion: u32,
    pub max_files: u32,
    /// Per-scan wall-clock budget in milliseconds (0 = unlimited).
    pub max_scan_ms: u64,
    pub alert_encrypted: bool,
    pub alert_exceeds_max: bool,
    pub alert_macros: bool,
    pub alert_pdf_js: bool,
    pub alert_svg_script: bool,
    pub alert_polyglot: bool,
    pub alert_lnk: bool,
    pub alert_prompt_injection: bool,
    /// Ignore file and PE section hash signatures with an unknown size (`*`), so whole-object
    /// hashing runs only for sizes that some hash signature names. Trades those detections for CPU.
    pub skip_unsized_hashes: bool,
    /// Skip the fuzzy image hash for images with more pixels than this (0 = no cap).
    pub max_image_pixels: u64,
    /// Phishing link check of mail (`.pdb` / `.wdb`, see `url::phish`): alert by default, as in ClamAV.
    pub phishing: Policy,
    /// Optional phishing checks for every link (ClamAV `--alert-phishing-ssl` / `-cloak`).
    pub phishing_opts: crate::url::phish::Options,
    /// File heuristics (`heur`): off here (nothing computed), report (the result is taken with
    /// [`Scanner::take_heur_report`]) or alert (the indicator name is added like a heuristic
    /// detection); `scan` and `serve` default to report.
    pub file_heuristics: Policy,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_size: 100 << 20,
            max_scan_size: 400 << 20,
            max_recursion: 17,
            max_files: 10_000,
            max_scan_ms: 0,
            alert_encrypted: false,
            alert_exceeds_max: false,
            alert_macros: false,
            alert_pdf_js: false,
            alert_svg_script: false,
            alert_polyglot: false,
            alert_lnk: false,
            alert_prompt_injection: false,
            skip_unsized_hashes: false,
            max_image_pixels: 0,
            phishing: Policy::Alert,
            phishing_opts: crate::url::phish::Options::default(),
            file_heuristics: Policy::Off,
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
    /// URL check result, when a URL database is loaded (see [`Scanner::check_urls`]).
    pub urls: Option<UrlReport>,
    /// Similarity check result, set by the caller from [`Scanner::take_sim_report`].
    pub similarity: Option<crate::sim::SimReport>,
    /// Phishing links found in mail (see [`Limits::phishing`]).
    pub phishing: Vec<crate::url::phish::Finding>,
    /// File heuristics result (see [`Limits::file_heuristics`]).
    pub heuristics: Option<crate::heur::Report>,
    /// Static ML zero-day classification result (highest-risk across top-level and unpacked objects).
    pub ml: Option<crate::ml::MlReport>,
    /// Unified conformal multi-signal threat assessment (ML + heuristics + similarity + signals).
    pub assessment: Option<crate::ml::fusion::ThreatAssessment>,
    /// AI / RAG prompt-injection and invisible steganography firewall report.
    pub prompt_shield: Option<crate::prompt_shield::PromptReport>,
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
    urls: Option<Collector<'a>>,
    url_report: Option<UrlReport>,
    phishing: Vec<crate::url::phish::Finding>,
    sim: Option<crate::sim::Matcher<'a>>,
    heur: Option<crate::heur::Collector>,
    heur_report: Option<crate::heur::Report>,
    ml: Option<(&'a crate::ml::MlBundle, Policy)>,
    ml_best: Option<crate::ml::MlReport>,
    ml_evals: u32,
    ml_last_member: Option<String>,
    deadline: Option<std::time::Instant>,
    timed_out: bool,
}

struct Obj<'b> {
    data: &'b [u8],
    kind: Kind,
    /// for HTML: the type the raw data is scanned as first (`filetype::detect_type`)
    raw_as: Option<Kind>,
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
            raw_as: None,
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

/// C `isspace` in the C locale.
fn is_c_space(c: u8) -> bool {
    c == b' ' || (b'\t'..=b'\r').contains(&c)
}

/// Read a number from the byte-compare window `w` in `radix` 10 or 16: leading white space, then
/// either a sign or (radix 16, when `prefix` allows it) a `0x`/`0X` before a hex digit, then
/// digits up to the first other byte. Returns the value (`None` when it does not fit an i64) and
/// the bytes used, 0 when there are no digits (the value is then 0).
fn bc_strtol(w: &[u8], radix: u32, prefix: bool) -> (Option<i64>, usize) {
    let mut i = w.iter().take_while(|&&c| is_c_space(c)).count();
    let sign = w.get(i).copied().filter(|&c| c == b'-' || c == b'+');
    if sign.is_some() { i += 1; }
    let neg = sign == Some(b'-');
    if radix == 16 && prefix && sign.is_none() && w.get(i) == Some(&b'0') && matches!(w.get(i + 1), Some(b'x' | b'X')) && w.get(i + 2).is_some_and(u8::is_ascii_hexdigit) {
        i += 2;
    }
    let digits = w[i..].iter().take_while(|&&c| (c as char).is_digit(radix)).count();
    if digits == 0 { return (Some(0), 0); }
    let mut mag: Option<u64> = Some(0);
    for &c in &w[i..i + digits] {
        mag = mag.and_then(|m| m.checked_mul(radix as u64)).and_then(|m| m.checked_add((c as char).to_digit(radix).unwrap_or(0) as u64));
    }
    let v = mag.and_then(|m| if neg { 0i64.checked_sub_unsigned(m) } else { i64::try_from(m).ok() });
    (v, i + digits)
}

/// A big-endian text number in the window, read from its start by `bc_strtol`; with `exact`
/// the window must not start with white space and the number must use all of it.
fn bc_text_value(w: &[u8], radix: u32, exact: bool) -> Option<i64> {
    if exact && w.first().is_some_and(|&c| is_c_space(c)) { return None; }
    let (v, used) = bc_strtol(w, radix, true);
    if exact && used != w.len() { return None; }
    v
}

/// A little-endian hexadecimal text number in the window. Without `exact`, leading white space
/// and a `0x` are skipped (with `exact` leading white space fails). The rest is cut into byte
/// pairs, a lone first digit when its length is odd (read as `0` and the digit), up to the first
/// pair holding a byte other than a hex digit or `x`; the pairs in reverse order are read as one
/// big-endian hex number, which may start with `0x` only when no pair was left out. With `exact`
/// that number must use every byte taken from the window.
fn bc_le_hex_value(w: &[u8], exact: bool) -> Option<i64> {
    let mut s = 0;
    if exact {
        if w.first().is_some_and(|&c| is_c_space(c)) { return None; }
    } else {
        s = w.iter().take_while(|&&c| is_c_space(c)).count();
        if w.get(s) == Some(&b'0') && matches!(w.get(s + 1), Some(b'x' | b'X')) { s += 2; }
    }
    let rest = &w[s..];
    let odd = rest.len() % 2;
    let ok = |c: u8| c.is_ascii_hexdigit() || c == b'x' || c == b'X';
    let mut pairs: Vec<[u8; 2]> = Vec::with_capacity(rest.len() / 2 + 1);
    let mut whole = odd == 0 || ok(rest[0]);
    if whole {
        if odd == 1 { pairs.push([b'0', rest[0]]); }
        for p in rest[odd..].chunks_exact(2) {
            if !ok(p[0]) || !ok(p[1]) { whole = false; break; }
            pairs.push([p[0], p[1]]);
        }
    }
    let text: Vec<u8> = pairs.iter().rev().flatten().copied().collect();
    let (v, used) = bc_strtol(&text, 16, whole);
    if exact && used + odd != text.len() { return None; }
    v
}

/// The value of the byte-compare field `w` (exactly `bc.byte_len` bytes of the buffer), or
/// `None` when it cannot be read as the record's numeric type. Hexadecimal, automatic and
/// binary fields need an endianness letter; decimal ones are big endian.
fn bytecmp_value(bc: &ByteCmpRec, w: &[u8]) -> Option<i64> {
    let exact = bc.flags & BC_EXACT != 0;
    let little = bc.flags & BC_LITTLE != 0;
    if bc.kind != BC_DEC && bc.flags & (BC_LITTLE | BC_BIG) == 0 { return None; }
    match bc.kind {
        BC_DEC => bc_text_value(w, 10, exact),
        BC_HEX if little => bc_le_hex_value(w, exact),
        BC_HEX => bc_text_value(w, 16, exact),
        BC_AUTO => {
            // at least 3 bytes after leading white space; hexadecimal when they start with 0x
            let s = w.iter().take_while(|&&c| is_c_space(c)).count();
            if w.len() - s < 3 { return None; }
            let hex = w[s] == b'0' && matches!(w[s + 1], b'x' | b'X');
            match (hex, little) {
                (true, true) => bc_le_hex_value(w, exact),
                (true, false) => bc_text_value(w, 16, exact),
                (false, true) => None,
                (false, false) => bc_text_value(w, 10, exact),
            }
        }
        BC_BIN if w.len() <= 8 => {
            let mut v = [0u8; 8];
            Some(if little {
                v[..w.len()].copy_from_slice(w);
                u64::from_le_bytes(v) as i64
            } else {
                v[8 - w.len()..].copy_from_slice(w);
                u64::from_be_bytes(v) as i64
            })
        }
        _ => None,
    }
}

/// Evaluate the byte-compare record `bc` against `buf`, its trigger matched at `start`: the
/// field is `bc.byte_len` bytes at `start + bc.rel_off`, all inside the buffer and not starting
/// at offset 0, and its value must pass every comparison.
fn bytecmp_matches(bc: &ByteCmpRec, buf: &[u8], start: usize) -> bool {
    let Some(pos) = i64::try_from(start).ok().and_then(|s| s.checked_add(bc.rel_off)) else { return false };
    let Ok(pos) = usize::try_from(pos) else { return false };
    let Ok(len) = usize::try_from(bc.byte_len) else { return false };
    if pos == 0 { return false; }
    let Some(w) = pos.checked_add(len).and_then(|end| buf.get(pos..end)) else { return false };
    let Some(v) = bytecmp_value(bc, w) else { return false };
    bc.comps[..(bc.ncomps as usize).min(2)].iter().all(|&(op, c)| match op {
        b'<' => v < c,
        b'>' => v > c,
        _ => v == c,
    })
}

/// Run the integer test program `code` (see `IT_NUM`) on `buf`: whether it leaves one value,
/// defined and non-zero. A malformed program (unknown operation, missing operand, too deep a
/// stack, truncated value) fails. Arithmetic wraps; the YARA translation only writes programs
/// whose values stay far inside the 64-bit range.
fn int_test(code: &[u8], buf: &[u8]) -> bool {
    let mut st = [None::<i64>; IT_STACK];
    let mut n = 0usize;
    let mut i = 0usize;
    while let Some(&op) = code.get(i) {
        i += 1;
        let v = match op {
            IT_NUM => {
                let Some(b) = code.get(i..i + 8) else { return false };
                i += 8;
                Some(rd64(b, 0) as i64)
            }
            IT_SIZE => i64::try_from(buf.len()).ok(),
            IT_READ => {
                let (Some(&spec), Some(off)) = (code.get(i), n.checked_sub(1).map(|k| st[k])) else { return false };
                i += 1;
                n -= 1;
                let w = usize::from(spec & 7);
                if !matches!(w, 1 | 2 | 4) { return false; }
                let bytes = off.and_then(|o| usize::try_from(o).ok()).and_then(|o| buf.get(o..o.checked_add(w)?));
                bytes.map(|b| {
                    let mut v = [0u8; 8];
                    let mut u = if spec & IT_BE != 0 {
                        v[8 - w..].copy_from_slice(b);
                        u64::from_be_bytes(v)
                    } else {
                        v[..w].copy_from_slice(b);
                        u64::from_le_bytes(v)
                    };
                    let bits = 8 * w as u32;
                    if spec & IT_SIGNED != 0 && u >> (bits - 1) & 1 == 1 {
                        u |= u64::MAX << bits;
                    }
                    u as i64
                })
            }
            IT_NEG | IT_NOT => {
                let Some(k) = n.checked_sub(1) else { return false };
                n = k;
                st[k].map(|a| if op == IT_NEG { a.wrapping_neg() } else { !a })
            }
            IT_PE_PROP => {
                let Some(&prop) = code.get(i) else { return false };
                i += 1;
                crate::sim::imphash::yara_pe_prop(buf, prop)
            }
            IT_PE_IMPHASH => {
                let Some(&neg) = code.get(i) else { return false };
                let Some(cnt_b) = code.get(i + 1..i + 3) else { return false };
                let cnt = u16::from_le_bytes([cnt_b[0], cnt_b[1]]) as usize;
                let Some(bytes_len) = cnt.checked_mul(16) else { return false };
                let Some(table) = code.get(i + 3..i + 3 + bytes_len) else { return false };
                i += 3 + bytes_len;
                crate::sim::imphash::yara_pe_imphash(buf).map(|h| {
                    let hit = table.chunks_exact(16).any(|x| x == h);
                    i64::from(if neg != 0 { !hit } else { hit })
                })
            }
            IT_PE_IMPORTS => {
                let Some(&dlen) = code.get(i) else { return false };
                let dlen = dlen as usize;
                let Some(dll) = code.get(i + 1..i + 1 + dlen) else { return false };
                let Some(&flen) = code.get(i + 1 + dlen) else { return false };
                let flen = flen as usize;
                let Some(func) = code.get(i + 2 + dlen..i + 2 + dlen + flen) else { return false };
                i += 2 + dlen + flen;
                crate::sim::imphash::yara_pe_imports(buf, dll, func).map(i64::from)
            }
            IT_PE_EXPORTS => {
                let Some(&flen) = code.get(i) else { return false };
                let flen = flen as usize;
                let Some(func) = code.get(i + 1..i + 1 + flen) else { return false };
                i += 1 + flen;
                crate::sim::imphash::yara_pe_exports(buf, func).map(i64::from)
            }
            IT_PE_SEC_IDX => {
                let Some(&nlen) = code.get(i) else { return false };
                let nlen = nlen as usize;
                let Some(name) = code.get(i + 1..i + 1 + nlen) else { return false };
                i += 1 + nlen;
                crate::sim::imphash::yara_pe_sec_idx(buf, name)
            }
            IT_DOTNET_IS => crate::sim::imphash::yara_dotnet_is(buf).map(i64::from),
            IT_ELF_PROP => {
                let Some(&prop) = code.get(i) else { return false };
                i += 1;
                crate::sim::imphash::yara_elf_prop(buf, prop)
            }
            _ => {
                let Some(k) = n.checked_sub(2) else { return false };
                let (a, b) = (st[k], st[k + 1]);
                n = k;
                let (Some(a), Some(b)) = (a, b) else {
                    if !matches!(op, IT_ADD..=IT_XOR | IT_EQ..=IT_GE) { return false; }
                    st[n] = None;
                    n += 1;
                    continue;
                };
                Some(match op {
                    IT_ADD => a.wrapping_add(b),
                    IT_SUB => a.wrapping_sub(b),
                    IT_MUL => a.wrapping_mul(b),
                    IT_AND => a & b,
                    IT_OR => a | b,
                    IT_XOR => a ^ b,
                    IT_EQ => i64::from(a == b),
                    IT_NE => i64::from(a != b),
                    IT_LT => i64::from(a < b),
                    IT_LE => i64::from(a <= b),
                    IT_GT => i64::from(a > b),
                    IT_GE => i64::from(a >= b),
                    _ => return false,
                })
            }
        };
        if n == IT_STACK { return false; }
        st[n] = v;
        n += 1;
    }
    n == 1 && st[0].is_some_and(|v| v != 0)
}

/// Whether `re` matches in `buf` at or after `from` with no word character beside the match
/// (YARA `fullword`, probed with YARA 4.5): an ASCII letter or digit, for a wide form (`wide`) one
/// followed by a NUL byte; a character cut off by the edge of the data is none. Each start is
/// judged by the match found there: the YARA translation loads only expressions that can match
/// in one way at a start.
fn yara_fullword_match(re: &regex::bytes::Regex, buf: &[u8], from: usize, wide: bool) -> bool {
    let word = |i: usize| buf.get(i).is_some_and(u8::is_ascii_alphanumeric) && (!wide || buf.get(i + 1) == Some(&0));
    let mut at = from;
    while at <= buf.len() {
        let Some(m) = re.find_at(buf, at) else { return false };
        let (s, e) = (m.start(), m.end());
        let before = if wide { s >= 2 && word(s - 2) } else { s >= 1 && word(s - 1) };
        if !before && !word(e) {
            return true;
        }
        at = s + 1;
    }
    false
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
            urls: None,
            phishing: Vec::new(),
            url_report: None,
            sim: None,
            heur: (limits.file_heuristics != Policy::Off).then(|| crate::heur::Collector::new(limits.file_heuristics)),
            heur_report: None,
            ml: None,
            ml_best: None,
            ml_evals: 0,
            ml_last_member: None,
            deadline: None,
            timed_out: false,
        }
    }

    /// File heuristics result of the last `scan` / `scan_all` (`None` when they are off).
    pub fn take_heur_report(&mut self) -> Option<crate::heur::Report> {
        self.heur_report.take()
    }

    /// Score the finished scan. An alert name is added only where it cannot displace a
    /// signature result: in all-match mode, or when nothing else matched.
    fn finish_heur(&mut self) {
        let Some(rep) = self.heur.as_mut().map(crate::heur::Collector::finish) else { return };
        if rep.policy == Policy::Alert && (self.allmatch || self.matches.is_empty())
            && let Some(name) = rep.name()
            && !self.matches.contains(&name)
        {
            self.matches.push(name);
        }
        self.heur_report = Some(rep);
    }

    #[inline]
    fn heur_member(&mut self, depth: u32, name: &str, container: u32) {
        if self.ml.is_some() {
            self.ml_last_member = Some(name.chars().take(120).collect());
        }
        if let Some(h) = self.heur.as_mut() {
            h.member(depth, name, container);
        }
    }

    /// Enable recursive Unpack-Then-Score ("X-Ray Vision") static ML across the file and every
    /// unpacked object (archives, UPX, NSIS, PDF streams, OLE2/VBA, MIME, embedded PEs).
    pub fn check_ml(&mut self, bundle: &'a crate::ml::MlBundle, policy: Policy) {
        self.ml = (policy != Policy::Off).then_some((bundle, policy));
    }

    pub fn take_ml_report(&mut self) -> Option<crate::ml::MlReport> {
        self.ml_best.take()
    }

    #[inline]
    fn heur_encrypted(&mut self, depth: u32) {
        if let Some(h) = self.heur.as_mut() {
            h.encrypted(depth);
        }
    }

    /// Compare the scanned file and the PE objects inside it with a similarity database
    /// (`sim`); the result is taken with [`Scanner::take_sim_report`] after each scan.
    pub fn check_similarity(&mut self, db: &'a crate::sim::db::SimDb, opts: crate::sim::MatchOptions) {
        self.sim = (opts.policy != Policy::Off).then(|| crate::sim::Matcher::new(db, opts));
    }

    pub fn take_sim_report(&mut self) -> Option<crate::sim::SimReport> {
        self.sim.as_mut().map(crate::sim::Matcher::finish)
    }

    /// Take URLs from every scanned object and look them up in `db` after each scan
    /// (`url::extract`). Findings never change signature results; with [`Policy::Alert`] their
    /// names are added to the matches like heuristic detections.
    pub fn check_urls(&mut self, db: &'a crate::url::db::UrlDb, policy: Policy) {
        self.urls = (policy != Policy::Off).then(|| Collector::new(db, policy));
    }

    /// What suspicious URLs (heuristics) do after [`Scanner::check_urls`]: report (default),
    /// alert (their names are added like listed names with [`Policy::Alert`]) or off.
    pub fn set_url_heuristics(&mut self, heuristics: Policy) {
        if let Some(c) = self.urls.as_mut() {
            c.set_heuristics(heuristics);
        }
    }

    /// URL check result of the last `scan` / `scan_all` (`None` without [`Scanner::check_urls`]).
    pub fn take_url_report(&mut self) -> Option<UrlReport> {
        self.url_report.take()
    }

    /// Look up the URLs of the finished scan. Alert names are added only where they cannot
    /// displace a signature result: in all-match mode, or when nothing else matched.
    fn finish_urls(&mut self) {
        let Some(rep) = self.urls.as_mut().map(Collector::finish) else { return };
        if self.allmatch || self.matches.is_empty() {
            for name in rep.alert_names() {
                if !self.matches.contains(name) {
                    self.matches.push(name.clone());
                }
                if !self.allmatch {
                    break;
                }
            }
        }
        self.url_report = Some(rep);
    }

    /// Phishing link findings of the finished scan: with [`Policy::Alert`], their names are added
    /// like the URL alerts, all distinct names in all-match mode, else the last one found and only
    /// when no signature matched (ClamAV's precedence).
    fn finish_phishing(&mut self) {
        if self.limits.phishing != Policy::Alert || !(self.allmatch || self.matches.is_empty()) {
            return;
        }
        if self.allmatch {
            for f in &self.phishing {
                if !self.matches.iter().any(|m| m == f.name) {
                    self.matches.push(f.name.to_string());
                }
            }
        } else if let Some(f) = self.phishing.last() {
            self.matches.push(f.name.to_string());
        }
    }

    /// Phishing link findings of the last scan (all of them; see [`Limits::phishing`]).
    pub fn take_phishing(&mut self) -> Vec<crate::url::phish::Finding> {
        std::mem::take(&mut self.phishing)
    }

    fn arm_deadline(&mut self) {
        self.timed_out = false;
        self.deadline = (self.limits.max_scan_ms > 0)
            .then(|| std::time::Instant::now() + std::time::Duration::from_millis(self.limits.max_scan_ms));
    }

    #[inline]
    fn check_deadline(&mut self) -> bool {
        if self.timed_out {
            return true;
        }
        if let Some(dl) = self.deadline
            && std::time::Instant::now() >= dl
        {
            self.timed_out = true;
            if self.limits.alert_exceeds_max {
                self.record_heuristic("Heuristics.Limits.Exceeded.MaxScanTime");
            }
            return true;
        }
        false
    }

    pub fn scan(&mut self, data: &[u8]) -> Option<String> {
        self.reporting = false;
        self.allmatch = false;
        self.matches.clear();
        self.signals = ScanSignals::default();
        self.phishing.clear();
        self.arm_deadline();
        self.scan_obj(data, 0, CONT_NONE);
        self.finish_phishing();
        self.finish_urls();
        self.finish_heur();
        self.matches.pop()
    }

    pub fn scan_all(&mut self, data: &[u8]) -> Vec<String> {
        self.reporting = false;
        self.allmatch = true;
        self.matches.clear();
        self.signals = ScanSignals::default();
        self.phishing.clear();
        self.arm_deadline();
        self.scan_obj(data, 0, CONT_NONE);
        self.finish_phishing();
        self.finish_urls();
        self.finish_heur();
        std::mem::take(&mut self.matches)
    }

    pub fn scan_report(&mut self, data: &[u8], allmatch: bool) -> ScanReport {
        self.reporting = true;
        self.allmatch = allmatch;
        self.matches.clear();
        self.signals = ScanSignals::default();
        let top_kind = filetype::detect_with(data, self.db.file_types());
        self.top_type = filetype::detected_label(data, top_kind);
        self.phishing.clear();
        self.arm_deadline();
        self.scan_obj(data, 0, CONT_NONE);
        self.finish_phishing();
        self.finish_urls();
        self.finish_heur();
        let entropy = crate::containers::shannon_entropy(data);
        let ml_rep = self.ml_best.take();
        if let (Some(rep), Some((_, ml_pol))) = (&ml_rep, self.ml) {
            crate::ml::apply_alerts(rep, ml_pol, &mut self.matches, self.allmatch);
        }
        let ps_rep = {
            let r = crate::prompt_shield::analyze(data);
            if r.has_signal() {
                if self.limits.alert_prompt_injection && r.alert {
                    let sig_name = "Heuristics.AI.PromptInjection".to_string();
                    if !self.matches.contains(&sig_name) {
                        self.matches.push(sig_name);
                    }
                }
                Some(r)
            } else {
                None
            }
        };
        let heur_rep = self.heur_report.take();
        let signals = std::mem::take(&mut self.signals);
        let assessment = Some(crate::ml::fusion::assess(
            self.matches.len(),
            ml_rep.as_ref(),
            heur_rep.as_ref(),
            None,
            &signals,
        ));
        ScanReport {
            matches: std::mem::take(&mut self.matches),
            detected_type: self.top_type,
            entropy,
            signals,
            urls: self.url_report.take(),
            similarity: None,
            phishing: std::mem::take(&mut self.phishing),
            heuristics: heur_rep,
            ml: ml_rep,
            assessment,
            prompt_shield: ps_rep,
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
        self.timed_out || (!self.allmatch && !self.matches.is_empty())
    }

    /// Whether the object's MD5, SHA-1 or SHA-256 is on the allow-list (`.fp` / `.sfp`), sized or `*`.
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

    /// A file or PE section hash table as the scan settings use it.
    fn detection_hashes(&self, kind: u32, algo: u32) -> Option<HashTable<'a>> {
        let t = self.db.hash_table(kind, algo)?;
        Some(if self.limits.skip_unsized_hashes { t.sized_only() } else { t })
    }

    fn record_hit_name(&mut self, name: String) -> bool {
        if !self.matches.contains(&name) {
            self.matches.push(name);
        }
        self.done()
    }

    fn record_hit(&mut self, name_off: u32) -> bool {
        let name = self.db.name(name_off).to_string();
        self.record_hit_name(name)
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
        if self.check_deadline() {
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

        let (kind, raw_as) = filetype::detect_type(data, self.db.file_types());
        trace("obj", kind, data, depth);
        if let Some(u) = self.urls.as_mut() {
            u.visit(data, kind, depth, container);
        }
        if let Some(s) = self.sim.as_mut() {
            s.visit(data, kind == Kind::Pe, depth);
        }
        if let Some(h) = self.heur.as_mut() {
            h.visit(data, kind, depth, container);
        }
        // Recursive Unpack-Then-Score ("X-Ray Vision"): score top-level + up to 16 unpacked inner objects
        if let Some((ml_bundle, _)) = self.ml
            && self.ml_evals < 16
        {
            if let Some(mut ml_rep) = crate::ml::evaluate_file(ml_bundle, data, Some(kind)) {
                self.ml_evals += 1;
                if depth > 0 {
                    ml_rep.object_path = Some(
                        self.ml_last_member
                            .take()
                            .unwrap_or_else(|| format!("unpacked@depth{depth}")),
                    );
                } else {
                    self.ml_last_member = None;
                }
                let replace = self.ml_best.as_ref().is_none_or(|prev| {
                    (ml_rep.malicious && !prev.malicious) || ml_rep.score > prev.score
                });
                if replace {
                    self.ml_best = Some(ml_rep);
                }
            }
        }
        // Mail parts belong to the mail they are in: `url::phish` walks the structure itself.
        if container != CONT_MAIL && self.limits.phishing != Policy::Off && crate::url::phish::is_mail(kind, data)
            && let Some(p) = self.db.phish()
        {
            p.check_mail(data, self.limits.phishing_opts, &mut self.phishing);
        }
        let exe = match kind {
            Kind::Pe => filetype::pe_info(data),
            Kind::Elf => filetype::elf_info(data),
            Kind::MachO => filetype::macho_info(data),
            _ => None,
        };
        let mut obj = Obj::new(data, kind, exe, container);
        obj.raw_as = raw_as;
        // ClamAV checks each detection against the allow-list (.fp / .sfp) hashes of the matched
        // object and of every object containing it, up to the scanned file. Dropping what this
        // object and its contents added is equivalent: the scan of its siblings goes on.
        let mark = self.matches.len();
        let findings_mark = self.attachment_findings.as_ref().map_or(0, Vec::len);
        self.scan_layer(&mut obj, depth);
        if self.matches.len() > mark && self.is_allowlisted(&mut obj) {
            self.matches.truncate(mark);
            if let Some(findings) = self.attachment_findings.as_mut() {
                findings.truncate(findings_mark);
            }
        }
    }

    /// Whole-buffer hash signatures (none below 5 bytes, as in ClamAV); true once scanning is done.
    fn scan_hashes(&mut self, obj: &mut Obj) -> bool {
    let size = obj.data.len() as u64;
    if size >= 5 {
        let want_md5 = self.detection_hashes(HK_FILE, HA_MD5).filter(|t| t.wants_size(size));
        let want_sha1 = self.detection_hashes(HK_FILE, HA_SHA1).filter(|t| t.wants_size(size));
        let want_sha256 = self.detection_hashes(HK_FILE, HA_SHA256).filter(|t| t.wants_size(size));
        if want_md5.is_some() && want_sha256.is_some() {
            let (md5, sha256) = crate::digests::md5_sha256(obj.data);
            obj.hashes[HA_MD5 as usize] = Some(md5.to_vec());
            obj.hashes[HA_SHA256 as usize] = Some(sha256.to_vec());
        }
        for (algo, tbl) in [(HA_MD5, want_md5), (HA_SHA1, want_sha1), (HA_SHA256, want_sha256)] {
            if let Some(t) = tbl {
                if let Some(n) = t.lookup(obj.hash(algo), size) {
                    if self.record_hit(n) { return true; }
                }
            }
        }
    }
        false
    }

    /// The text ClamAV writes for each VBA project of an OLE2 file (`vbaproject`), scanned before the
    /// streams as an object of its own: hashes, Target 0 and YARA rules, container CL_TYPE_MSOLE2. True
    /// once scanning is done.
    fn scan_vba_projects(&mut self, streams: &[crate::ole2::OleStream]) -> bool {
        if !streams.iter().any(|s| s.storage != u32::MAX && s.name.eq_ignore_ascii_case("dir")) { return false; }
        let max = self.limits.max_file_size.min(self.room()).min(usize::MAX as u64) as usize;
        let targets: &[u32] = if self.db.has_patterns_for(TARGET_YARA) { &[0, TARGET_YARA] } else { &[0] };
        for text in crate::vbaproject::project_texts(streams, max) {
            let mut obj = Obj::new(&text, Kind::Any, None, CONT_OLE2);
            if self.scan_hashes(&mut obj) || self.scan_content(&text, targets, &obj) { return true; }
        }
        false
    }

    /// Scan one object (`scan_obj` has applied the limits): hashes, content signatures, then the
    /// objects inside it.
    fn scan_layer(&mut self, obj: &mut Obj, depth: u32) {
        let (data, kind, container) = (obj.data, obj.kind, obj.container);

        // 1. whole-file hashes
        if self.scan_hashes(obj) { return; }

        // 2. PE section hashes
        if kind == Kind::Pe {
            let sections: Vec<_> = obj.exe.as_ref().map(|e| e.sections.clone()).unwrap_or_default();
            for s in sections {
                let (o, l) = (s.raw_off as usize, s.raw_size as usize);
                if l == 0 || o.checked_add(l).is_none_or(|e| e > data.len()) { continue; }
                for algo in [HA_MD5, HA_SHA1, HA_SHA256] {
                    if let Some(t) = self.detection_hashes(HK_PESECT, algo) {
                        if t.wants_size(l as u64) {
                            if let Some(n) = t.lookup(&hash_bytes(algo, &data[o..o + l]), l as u64) {
                                if self.record_hit(n) { return; }
                            }
                        }
                    }
                }
            }
        }

        // 2b. Fuzzy image hash (`fuzzy_img#...`) on graphics files
        let raw_kind = obj.raw_as.unwrap_or(kind);
        if raw_kind == Kind::Graphics && self.db.has_fuzzy_imgs() {
            if let Some(fhash) = crate::img::fuzzy_image_hash_with_budget(data, self.image_budget, self.limits.max_image_pixels) {
                let mut fhits = Vec::new();
                self.db.fuzzy_img_lookup(fhash, &mut fhits);
                for sig_id in fhits {
                    if let Some(sig) = self.db.sig(sig_id) {
                        if self.cons_ok(&sig, obj) && self.record_hit(sig.name_off()) {
                            return;
                        }
                    }
                }
            }
        }

        // 3. content signatures. YARA-derived signatures see the raw bytes of every object, once,
        // as YARA evaluates a rule on the data it is given. ClamAV scans an HTML file only in its
        // normalised forms (`nocomment`, `notags`, the script output), each like a file of its own
        // (hashes, Target 0 and 3, offsets and FileSize on that buffer), the script output also with
        // Target 7, and not at all above 40 MiB; `notags` is skipped above 8 MiB. Other files are
        // scanned raw; a text file then also as normalised text (Target 0 and 7, offsets and
        // FileSize on the normalised text, no hashes), up to 20 MiB of input. HTML that ClamAV finds
        // only while scanning another type (`Obj::raw_as`) is scanned raw as that type first.
        let yara = self.db.has_patterns_for(TARGET_YARA).then_some(TARGET_YARA);
        if kind == Kind::Html && obj.raw_as.is_none() {
            if let Some(y) = yara && self.scan_content(data, &[y], obj) { return; }
        } else {
            let raw_t1 = if raw_kind != Kind::Any && raw_kind != Kind::Text { Some(raw_kind as u32) } else { None };
            let extra_raw_t = match container {
                CONT_OLE2 if raw_t1 != Some(Kind::Ole2 as u32) => Some(Kind::Ole2 as u32),
                CONT_PDF if raw_t1 != Some(Kind::Pdf as u32) => Some(Kind::Pdf as u32),
                _ => None,
            };
            let (mut targets, mut n) = ([0u32; 4], 1);
            for t in [raw_t1, extra_raw_t, yara].into_iter().flatten() {
                targets[n] = t;
                n += 1;
            }
            if self.scan_content(data, &targets[..n], obj) { return; }
            // On normalised text, the Target 0 signatures that can match there; none when it is
            // the raw data again (the raw scan has found their matches).
            let text_rules = self.db.has_patterns_for(TARGET_TEXT_GENERIC) || self.db.has_patterns_for(Kind::Text as u32);
            if kind == Kind::Text && data.len() <= TEXT_NORMALIZE_MAX && text_rules {
                let norm = filetype::normalize_text(data);
                let targets: &[u32] = if norm[..] == data[..] { &[Kind::Text as u32] } else { &[TARGET_TEXT_GENERIC, Kind::Text as u32] };
                let nobj = Obj::new(&norm, Kind::Text, None, container);
                if self.scan_content(&norm, targets, &nobj) { return; }
            }
        }
        // the normalised HTML buffers only when a signature can match them
        let html_rules = [0, Kind::Html as u32, Kind::Text as u32].iter().any(|&t| self.db.has_patterns_for(t))
            || [HA_MD5, HA_SHA1, HA_SHA256].iter().any(|&a| self.detection_hashes(HK_FILE, a).is_some());
        if kind == Kind::Html && html_rules {
            if data.len() <= HTML_NORMALIZE_MAX {
                let norm = filetype::normalize_html(data);
                let notags = (norm.notags.len() <= HTML_NOTAGS_MAX).then_some(&norm.notags);
                let script = (!norm.script.is_empty()).then_some(&norm.script);
                for buf in std::iter::once(&norm.nocomment).chain(notags).chain(script) {
                    // the script output also as text (Target 7, not normalised again)
                    let targets: &[u32] = if std::ptr::eq(buf, &norm.script) { &[0, Kind::Html as u32, Kind::Text as u32] } else { &[0, Kind::Html as u32] };
                    let mut nobj = Obj::new(buf, Kind::Html, None, container);
                    if self.scan_hashes(&mut nobj) || self.scan_content(buf, targets, &nobj) { return; }
                }
            }
        }

        // 5. archives, deep containers, polyglots, overlays & script deobfuscation
        if depth < self.limits.max_recursion {
            if let Some(a) = filetype::archive(data) {
                self.scan_archive(a, data, depth);
            } else if crate::lzh::is_lzh(data) {
                self.scan_walked(crate::lzh::visit_lzh, data, depth);
            } else if crate::chm::is_chm(data) {
                self.scan_walked(crate::chm::visit_chm, data, depth);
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
                let lnk = crate::containers::extract_lnk_info(data, 64 << 10);
                if let Some(h) = self.heur.as_mut() {
                    h.lnk(&lnk, depth);
                }
                if lnk.suspicious {
                    self.signals.suspicious_lnk = true;
                    if self.limits.alert_lnk && self.record_heuristic("Heuristics.Policy.SuspiciousLnk") {
                        return;
                    }
                }
                if !lnk.text.is_empty() && self.scanned_files < self.limits.max_files {
                    self.scan_obj(lnk.text.as_bytes(), depth + 1, CONT_OTHER);
                }
            } else if kind == Kind::Ole2 {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                let streams = crate::ole2::extract_streams(data, max_one, max_tot);
                if self.scan_vba_projects(&streams) { return; }
                for st in streams {
                    if st.name.ends_with(".vba") || st.name.eq_ignore_ascii_case("vbaProject.bin") {
                        self.signals.has_macros = true;
                        if self.limits.alert_macros && self.record_heuristic("Heuristics.Policy.Macros") { return; }
                    }
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    self.heur_member(depth + 1, &st.name, CONT_OLE2);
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
                let pdf = crate::pdf::analyze_pdf_with(data, max_one, max_tot, self.heur.is_some());
                if let (Some(h), Some(a)) = (self.heur.as_mut(), pdf.actions.as_ref()) {
                    h.pdf(a, depth);
                }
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

            // Apple disk image: a UDIF trailer at the end, whatever the file starts with
            if !self.done() && crate::dmg::is_dmg(data) {
                self.scan_dmg(data, depth);
            }

            // Polyglot / SFX trailing ZIP detection (e.g. JPEG/PNG/PDF/PE/XZ with appended ZIP!)
            let outer_arc = filetype::archive(data);
            let mut found_trailing_zip = false;
            if !self.done() && !matches!(outer_arc, Some(Archive::Zip | Archive::Tar)) {
                if let Some(trailing_zip) = crate::containers::find_trailing_zip(data) {
                    found_trailing_zip = true;
                    self.signals.is_polyglot = true;
                    if kind != Kind::Pe && self.limits.alert_polyglot && self.record_heuristic("Heuristics.Policy.Polyglot") {
                        return;
                    }
                    self.scan_archive(Archive::Zip, trailing_zip, depth);
                }
            }
            // Short-prefix embedded archives (e.g. Linux `makeself` shell SFX + .tar.gz, or prefix + EOCD-less ZIP)
            if !self.done() && outer_arc.is_none() && !found_trailing_zip {
                if let Some((emb_arc, emb_slice)) = crate::containers::find_embedded_prefix_archive(data) {
                    self.scan_archive(emb_arc, emb_slice, depth);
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

    /// Members of an LHA/LZH archive or a compiled HTML help file (no container type for cdb rules).
    fn scan_walked(&mut self, walk: crate::containers::MemberWalker, data: &[u8], depth: u32) {
        let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
        let max_tot = self.room().min(usize::MAX as u64) as usize;
        let rem_files = self.limits.max_files.saturating_sub(self.scanned_files) as usize;
        walk(data, max_one, max_tot, rem_files, &mut |name: &str, bytes: &[u8], _| {
            self.signals.archive_entries = self.signals.archive_entries.saturating_add(1);
            if self.done() || self.scanned_files >= self.limits.max_files { return false; }
            self.heur_member(depth + 1, name, CONT_OTHER);
            self.scan_obj(bytes, depth + 1, CONT_OTHER);
            true
        });
    }

    /// An Apple disk image (`crate::dmg`): its property list as a file, then each partition
    /// (`scan_partition`).
    fn scan_dmg(&mut self, data: &[u8], depth: u32) {
        let max_part = self.limits.max_file_size.min(usize::MAX as u64) as usize;
        let max_tot = self.limits.max_scan_size.saturating_sub(self.scanned_bytes).min(usize::MAX as u64) as usize;
        crate::dmg::visit_dmg(data, max_part, max_tot, &mut |item| match item {
            crate::dmg::Item::Xml(xml) => {
                trace("member", Kind::Any, xml, depth + 1);
                self.scan_obj(xml, depth + 1, CONT_DMG);
                !self.done()
            }
            crate::dmg::Item::Fits(size) => size <= self.room() && self.scanned_files < self.limits.max_files,
            crate::dmg::Item::Partition(part) => {
                self.scan_partition(part, depth + 1);
                !self.done() && self.scanned_files < self.limits.max_files
            }
        });
    }

    /// A disk image partition as ClamAV scans one: the files of an HFS+ volume in it
    /// (`crate::hfs`), then the partition itself raw (hashes and Target 0 signatures, no type
    /// detection or unpacking).
    fn scan_partition(&mut self, part: &[u8], depth: u32) {
        if self.done() { return; }
        if part.len() as u64 > self.limits.max_file_size {
            if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize"); }
            return;
        }
        if self.check_deadline() {
            return;
        }
        if self.scanned_files >= self.limits.max_files {
            if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxFiles"); }
            return;
        }
        if self.scanned_bytes.saturating_add(part.len() as u64) > self.limits.max_scan_size {
            if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxScanSize"); }
            return;
        }
        self.scanned_files += 1;
        self.scanned_bytes = self.scanned_bytes.saturating_add(part.len() as u64);
        trace("part", Kind::Any, part, depth);
        let mark = self.matches.len();
        let findings_mark = self.attachment_findings.as_ref().map_or(0, Vec::len);
        if crate::hfs::is_hfsplus(part) && depth < self.limits.max_recursion {
            let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
            let max_tot = self.limits.max_scan_size.saturating_sub(self.scanned_bytes).min(usize::MAX as u64) as usize;
            let rem_files = self.limits.max_files.saturating_sub(self.scanned_files) as usize;
            crate::hfs::visit_hfsplus(part, max_one, max_tot, rem_files, &mut |name: &str, bytes: &[u8], _| {
                if self.done() || self.scanned_files >= self.limits.max_files { return false; }
                trace("member", Kind::Any, bytes, depth + 1);
                self.heur_member(depth + 1, name, CONT_OTHER);
                self.scan_obj(bytes, depth + 1, CONT_OTHER);
                true
            });
        }
        let mut obj = Obj::new(part, Kind::Any, None, CONT_DMG);
        if !self.done() && !self.scan_hashes(&mut obj) {
            let targets: &[u32] = if self.db.has_patterns_for(TARGET_YARA) { &[0, TARGET_YARA] } else { &[0] };
            self.scan_content(part, targets, &obj);
        }
        if self.matches.len() > mark && self.is_allowlisted(&mut obj) {
            self.matches.truncate(mark);
            if let Some(findings) = self.attachment_findings.as_mut() {
                findings.truncate(findings_mark);
            }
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
                let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    flate2::read::MultiGzDecoder::new(data).take(lim.saturating_add(1)).read_to_end(&mut out).is_ok()
                }))
                .unwrap_or(false);
                if out.len() as u64 > lim {
                    if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize"); }
                    return;
                }
                if !out.is_empty() { self.scan_obj(&out, depth + 1, CONT_OTHER); }
                // If an earlier GZIP member was truncated/corrupted, recover any subsequent valid
                // GZIP member (`\x1f\x8b\x08`) concatenated after it (evasion guard vs `7z`).
                if !ok && !self.done() && data.len() > 20 {
                    let mut pos = 10usize;
                    let mut tried = 0usize;
                    while pos + 18 <= data.len() && tried < 8 && !self.done() {
                        let Some(rel) = memchr::memmem::find(&data[pos..], b"\x1f\x8b\x08") else { break };
                        let off = pos + rel;
                        if off + 18 > data.len() {
                            break;
                        }
                        pos = off + 3;
                        if data[off + 3] <= 0x1f {
                            tried += 1;
                            let rlim = self.room();
                            let mut sub = Vec::new();
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                let _ = flate2::read::MultiGzDecoder::new(&data[off..])
                                    .take(rlim.saturating_add(1))
                                    .read_to_end(&mut sub);
                            }));
                            if !sub.is_empty() && sub.len() as u64 <= rlim {
                                self.scan_obj(&sub, depth + 1, CONT_OTHER);
                            }
                        }
                    }
                }
            }
            Archive::Bzip2 => {
                let lim = self.room();
                let mut out = Vec::new();
                let _ = crate::unpack::Bz2Reader::new(data).take(lim.saturating_add(1)).read_to_end(&mut out);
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
                // An xz file may hold several streams back to back, with zero padding between them; all of
                // them are decoded into one object (as the reference does), not only the first.
                // (The decoder reports data after a stream as an error, having written that stream's output
                // and stopped right behind its footer.)
                loop {
                    let start = cur.position() as usize;
                    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _ = lzma_rs::xz_decompress(&mut cur, &mut lw);
                    })).is_err() {
                        break;
                    }
                    if lw.exceeded { break; }
                    let mut pos = (cur.position() as usize).min(data.len());
                    while data.get(pos) == Some(&0) { pos += 1; }
                    if pos <= start || !data[pos..].starts_with(b"\xfd7zXZ\0") { break; }
                    cur.set_position(pos as u64);
                }
                if lw.exceeded {
                    if self.limits.alert_exceeds_max { self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize"); }
                    return;
                }
                if !out.is_empty() { self.scan_obj(&out, depth + 1, CONT_OTHER); }
            }
            Archive::Tar => {
                let mut off = 0usize;
                let mut long_name: Option<String> = None;
                while off.saturating_add(512) <= data.len() && !self.done() {
                    let h = &data[off..off + 512];
                    if h.iter().all(|&b| b == 0) { break; }
                    let sz = std::str::from_utf8(&h[124..136])
                        .ok()
                        .and_then(|s| u64::from_str_radix(s.trim_matches(|c: char| c == '\0' || c == ' '), 8).ok());
                    let Some(sz) = sz else { break };
                    let start = off + 512;
                    let end = if sz > (data.len() - start) as u64 { data.len() } else { start + sz as usize };
                    let tflag = h[156];
                    if tflag == b'L' && end > start && end - start <= 4096 {
                        // GNU longname extension: applies to the next regular member.
                        let raw = &data[start..end];
                        let cut = memchr::memchr(0, raw).unwrap_or(raw.len());
                        long_name = Some(String::from_utf8_lossy(&raw[..cut.min(1024)]).into_owned());
                    } else if tflag == b'x' && end > start && end - start <= 16_384 {
                        // PAX extended header: extract `path=...` if present.
                        for rec in data[start..end].split(|&b| b == b'\n') {
                            if let Some(sp) = memchr::memchr(b' ', rec) {
                                if let Some(val) = rec[sp + 1..].strip_prefix(b"path=") {
                                    long_name = Some(String::from_utf8_lossy(&val[..val.len().min(1024)]).into_owned());
                                }
                            }
                        }
                    } else if (tflag == b'0' || tflag == 0) && end > start {
                        if self.heur.is_some() {
                            let name = long_name.take().unwrap_or_else(|| {
                                let base = &h[..memchr::memchr(0, &h[..100]).unwrap_or(100)];
                                let pref = &h[345..345 + memchr::memchr(0, &h[345..500]).unwrap_or(155)];
                                if !pref.is_empty() && &h[257..262] == b"ustar" {
                                    format!("{}/{}", String::from_utf8_lossy(pref), String::from_utf8_lossy(base))
                                } else {
                                    String::from_utf8_lossy(base).into_owned()
                                }
                            });
                            self.heur_member(depth + 1, &name, CONT_OTHER);
                        } else {
                            long_name = None;
                        }
                        self.scan_obj(&data[start..end], depth + 1, CONT_OTHER);
                    } else {
                        long_name = None;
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
            Archive::Lz4 => {
                let lim = self.room().min(usize::MAX as u64) as usize;
                if let Some(out) = crate::containers::extract_lz4(data, lim) {
                    self.scan_obj(&out, depth + 1, CONT_OTHER);
                }
            }
            Archive::Rpm => {
                if let Some(payload) = crate::containers::extract_rpm_payload(data) {
                    self.scan_obj(payload, depth + 1, CONT_OTHER);
                }
            }
            Archive::Ar => {
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                let rem_files = self.limits.max_files.saturating_sub(self.scanned_files) as usize;
                crate::containers::visit_ar(data, max_one, max_tot, rem_files, |name, bytes, _| {
                    self.signals.archive_entries = self.signals.archive_entries.saturating_add(1);
                    if self.done() || self.scanned_files >= self.limits.max_files { return false; }
                    self.heur_member(depth + 1, name, CONT_OTHER);
                    self.scan_obj(bytes, depth + 1, CONT_OTHER);
                    true
                });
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
                    self.heur_member(depth + 1, name, container);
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
                    self.heur_member(depth + 1, &it.name, container);
                    if it.encrypted {
                        self.heur_encrypted(depth);
                    }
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
                    self.heur_encrypted(depth);
                }
            }
            Archive::Zip => {
                // Also extract BZip2-compressed (method 12) ZIP entries via the built-in bzip2 decoder (`unpack::Bz2Reader`)
                let max_one = self.limits.max_file_size.min(usize::MAX as u64) as usize;
                let max_tot = self.room().min(usize::MAX as u64) as usize;
                crate::containers::visit_zip_bzip2(data, max_one, max_tot, |bz_item| {
                    if self.done() || self.scanned_files >= self.limits.max_files { return false; }
                    self.scan_obj(&bz_item, depth + 1, CONT_ZIP);
                    !self.done() && self.scanned_files < self.limits.max_files
                });
                if self.done() { return; }
                // Support both standard ZIPs and single-segment split ZIPs (`PK\x07\x08PK\x03\x04` where CD offsets are from 0).
                // Isolate panics in the third-party `zip` crate; if the Central Directory / EOCD is missing or
                // corrupt, fall back to scanning Local File Headers (`PK\x03\x04`) directly so evasion ZIPs cannot bypass scanning.
                let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if let Ok(z) = zip::ZipArchive::new(std::io::Cursor::new(data)) {
                        Some((z, 0usize))
                    } else if let Some(d) = data.get(4..)
                        && let Ok(z) = zip::ZipArchive::new(std::io::Cursor::new(d))
                    {
                        Some((z, 4usize))
                    } else {
                        None
                    }
                }))
                .ok()
                .flatten();
                let Some((mut z, zip_base)) = opened else {
                    let rem_files = self.limits.max_files.saturating_sub(self.scanned_files) as usize;
                    crate::containers::visit_zip_orphan_lfh(data, &[], max_one, max_tot, rem_files, |name, bytes| {
                        self.signals.archive_entries = self.signals.archive_entries.saturating_add(1);
                        if self.done() || self.scanned_files >= self.limits.max_files { return false; }
                        self.heur_member(depth + 1, name, CONT_ZIP);
                        self.scan_obj(bytes, depth + 1, CONT_ZIP);
                        !self.done() && self.scanned_files < self.limits.max_files
                    });
                    return;
                };
                // OOXML as ClamAV types it: by the first entry whose name starts with `word/`, `xl/` or
                // `ppt/` (`.xlsb` too) among the first three, or among all when one of those three is
                // named `[Content_Types].xml` or `docProps/...`; its local header at most 30221 bytes
                // into the file.
                let mut cont = CONT_ZIP;
                let mut ooxml_parts = false;
                for i in 0..z.len() {
                    let Ok(f) = z.by_index_raw(i) else { continue };
                    if f.header_start() > 30221 || (i >= 3 && !ooxml_parts) { break; }
                    let name = f.name().map(|c| c.into_owned()).unwrap_or_default();
                    ooxml_parts |= name.starts_with("[Content_Types].xml") || name.starts_with("docProps/");
                    let (c, top) = match name.split_once('/') {
                        Some(("word", _)) => (CONT_OOXML_WORD, "ooxml_docx"),
                        Some(("xl", _)) => (CONT_OOXML_XL, "ooxml_xlsx"),
                        Some(("ppt", _)) => (CONT_OOXML_PPT, "ooxml_pptx"),
                        _ => continue,
                    };
                    cont = c;
                    if depth == 0 { self.top_type = top; }
                    break;
                }
                // A document whose parts come later in the archive (entries reordered or padded in front)
                // is not typed by that rule; Office still opens it, so its main part types it here.
                if cont == CONT_ZIP {
                    for name in z.file_names().flatten() {
                        match name.as_ref() {
                            "word/document.xml" => { cont = CONT_OOXML_WORD; if depth == 0 { self.top_type = "ooxml_docx"; } break; }
                            "xl/workbook.xml" | "xl/workbook.bin" => { cont = CONT_OOXML_XL; if depth == 0 { self.top_type = "ooxml_xlsx"; } break; }
                            "ppt/presentation.xml" => { cont = CONT_OOXML_PPT; if depth == 0 { self.top_type = "ooxml_pptx"; } break; }
                            _ => {}
                        }
                    }
                }
                let mut cdb_hits = Vec::new();
                let mut file_pos = 0u32;
                let mut covered: Vec<(usize, usize)> = Vec::with_capacity(z.len().min(1024));
                struct ZipMeta {
                    hstart: usize,
                    dend: usize,
                    is_dir: bool,
                    name: String,
                    comp_size: u64,
                    size: u64,
                    encrypted: bool,
                    crc32: u32,
                    size_over_lim: bool,
                    read_ok: bool,
                    buf: Vec<u8>,
                }
                for i in 0..z.len() {
                    if self.done() || self.scanned_files >= self.limits.max_files { break; }
                    let lim = self.room();
                    let meta = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Option<ZipMeta> {
                        if let Ok(mut f) = z.by_index(i) {
                            let hstart = zip_base.saturating_add(f.header_start() as usize);
                            let dstart = f.data_start().unwrap_or(f.header_start());
                            let dend = zip_base.saturating_add(dstart.saturating_add(f.compressed_size()) as usize).max(hstart + 4);
                            let is_dir = f.is_dir();
                            let name = f.name().map(|c| c.into_owned()).unwrap_or_default();
                            let comp_size = f.compressed_size();
                            let size = f.size();
                            let encrypted = f.encrypted();
                            let crc32 = f.crc32();
                            let mut buf = Vec::new();
                            let mut size_over_lim = false;
                            let mut read_ok = false;
                            if !is_dir && !encrypted {
                                if size > lim {
                                    size_over_lim = true;
                                } else {
                                    buf.reserve((size as usize).min(MAX_ZIP_RESERVE));
                                    if (&mut f).take(lim.saturating_add(1)).read_to_end(&mut buf).is_ok() {
                                        if buf.len() as u64 > lim {
                                            size_over_lim = true;
                                            buf.clear();
                                        } else {
                                            read_ok = true;
                                        }
                                    }
                                }
                            }
                            return Some(ZipMeta {
                                hstart, dend, is_dir, name, comp_size, size, encrypted, crc32,
                                size_over_lim, read_ok, buf,
                            });
                        }
                        // Pure-Rust fallback for ZIP method 12 (BZip2) using `unpack::Bz2Reader` (catches `clam.bz2.zip`!)
                        let mut raw = z.by_index_raw(i).ok()?;
                        let hstart = zip_base.saturating_add(raw.header_start() as usize);
                        let dstart = raw.data_start().unwrap_or(raw.header_start());
                        let dend = zip_base.saturating_add(dstart.saturating_add(raw.compressed_size()) as usize).max(hstart + 4);
                        let is_dir = raw.is_dir();
                        let name = raw.name().map(|c| c.into_owned()).unwrap_or_default();
                        let comp_size = raw.compressed_size();
                        let size = raw.size();
                        let encrypted = raw.encrypted();
                        let crc32 = raw.crc32();
                        let mut buf = Vec::new();
                        let mut read_ok = false;
                        if !is_dir && !encrypted && raw.compression() == zip::CompressionMethod::BZIP2 && size <= lim {
                            let mut comp = Vec::new();
                            if (&mut raw).take(lim.saturating_add(1)).read_to_end(&mut comp).is_ok() {
                                let _ = crate::unpack::Bz2Reader::new(comp.as_slice())
                                    .take(lim.saturating_add(1))
                                    .read_to_end(&mut buf);
                                if buf.len() as u64 <= lim {
                                    read_ok = true;
                                } else {
                                    buf.clear();
                                }
                            }
                        }
                        Some(ZipMeta {
                            hstart, dend, is_dir, name, comp_size, size, encrypted, crc32,
                            size_over_lim: false, read_ok, buf,
                        })
                    }))
                    .ok()
                    .flatten();
                    let Some(m) = meta else { continue };
                    covered.push((m.hstart, m.dend));
                    if m.is_dir { continue; }
                    file_pos += 1;
                    self.signals.archive_entries = self.signals.archive_entries.saturating_add(1);
                    let mut cd_lfh_mismatch: Option<String> = None;
                    if let Some(lfh_name) = crate::containers::zip_lfh_name(data, m.hstart) {
                        let norm = |s: &str| s.replace('\\', "/");
                        if !lfh_name.is_empty() && norm(lfh_name) != norm(&m.name) {
                            cd_lfh_mismatch = Some(lfh_name.to_string());
                        }
                    }
                    if let Some(h) = self.heur.as_mut() {
                        h.member(depth + 1, &m.name, CONT_ZIP);
                        if let Some(ref lfh_n) = cd_lfh_mismatch {
                            h.zip_name_mismatch(depth, &m.name, lfh_n);
                        }
                        if m.encrypted { h.encrypted(depth); }
                    }
                    let is_rels = m.name.ends_with(".rels");
                    if m.name.to_ascii_lowercase().ends_with("vbaproject.bin") {
                        self.signals.has_macros = true;
                        if self.limits.alert_macros && self.record_heuristic("Heuristics.Policy.Macros") { return; }
                    }
                    if self.db.has_cdbs() {
                        cdb_hits.clear();
                        self.db.match_cdb(CONT_ZIP, data.len() as u64, &m.name, m.comp_size, m.size, m.encrypted, file_pos, Some(m.crc32), &mut cdb_hits);
                        if let Some(ref lfh_n) = cd_lfh_mismatch {
                            self.db.match_cdb(CONT_ZIP, data.len() as u64, lfh_n, m.comp_size, m.size, m.encrypted, file_pos, Some(m.crc32), &mut cdb_hits);
                        }
                        for noff in &cdb_hits {
                            if self.record_heuristic(self.db.name(*noff)) { return; }
                        }
                    }
                    if m.encrypted {
                        self.signals.is_encrypted = true;
                        if self.limits.alert_encrypted && self.record_heuristic("Heuristics.Encrypted.Zip") { return; }
                        continue;
                    }
                    if m.size_over_lim {
                        if self.limits.alert_exceeds_max && self.record_heuristic("Heuristics.Limits.Exceeded.MaxFileSize") { return; }
                        continue;
                    }
                    if !m.read_ok { continue; }
                    if is_rels && memchr::memmem::find(&m.buf, b"TargetMode=\"External\"").is_some() {
                        self.signals.has_external_rels = true;
                    }
                    if !m.buf.is_empty() {
                        self.scan_obj(&m.buf, depth + 1, cont);
                    }
                }
                // Scan any orphaned `PK\x03\x04` Local File Headers omitted from the Central Directory (parser-evasion guard)
                if !self.done() && self.scanned_files < self.limits.max_files {
                    let rem_files = self.limits.max_files.saturating_sub(self.scanned_files) as usize;
                    let max_tot_rem = self.room().min(usize::MAX as u64) as usize;
                    crate::containers::visit_zip_orphan_lfh(data, &covered, max_one, max_tot_rem, rem_files, |name, bytes| {
                        self.signals.archive_entries = self.signals.archive_entries.saturating_add(1);
                        if self.done() || self.scanned_files >= self.limits.max_files { return false; }
                        self.heur_member(depth + 1, name, CONT_ZIP);
                        self.scan_obj(bytes, depth + 1, CONT_ZIP);
                        !self.done() && self.scanned_files < self.limits.max_files
                    });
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

    /// Verify the subpattern around an occurrence of its anchor at `anchor_pos`: offer every match
    /// through it to `each` as (start, end) until `each` takes one (returns true); the result is
    /// whether it did. The first match is offered again among the rest when `each` turns it down.
    /// The matches share one start, the earliest any chain of the pattern's parts leading to them
    /// has (ClamAV's match offset for a pattern split at its gaps), so neither the matches nor
    /// their start depend on which window of the pattern is its anchor. `memo` keeps
    /// what verifying other occurrences (in any order) found out about the parts beyond
    /// unbounded gaps.
    #[allow(clippy::too_many_arguments)]
    fn verify<'b>(
        &self,
        spid: u32,
        sp: &SubPat,
        buf: &'b [u8],
        anchor_pos: usize,
        obj: &Obj,
        progs: &mut ProgCache<'a>,
        memo: &mut HashMap<u32, VerifyMemo>,
        each: &mut dyn FnMut(usize, usize) -> bool,
    ) -> bool {
        let Some(evs) = progs.get(spid, self.db.prog(sp)) else { return false };
        let ei = sp.anchor_elem();
        if ei >= evs.len() { return false; }
        let Some(estart) = anchor_pos.checked_sub(sp.anchor_byte()) else { return false };
        let nocase = sp.flags() & SP_NOCASE != 0;
        let fullword = sp.flags() & SP_FULLWORD != 0;
        let wide = sp.flags() & SP_WIDE != 0;
        let mut m = Matcher { buf, nocase, budget: VERIFY_BUDGET, earliest: false };

        // Fullword: no word character next to the match. For a wide pattern the neighbour is the
        // two-byte character beside it (a word byte with a NUL high byte, a missing high byte
        // at the end of the buffer counting as NUL, or for YARA as no character); other
        // neighbours do not count.
        let half_free = sp.flags() & SP_HALF_CHAR_FREE != 0;
        let end_ok = |e: usize| {
            !fullword
                || e >= buf.len()
                || !is_word(buf[e])
                || (wide && buf.get(e + 1).map_or(half_free, |&hi| hi != 0))
        };
        let start_ok = |s: usize| {
            let free = !fullword
                || s == 0
                || if wide { s < 2 || buf[s - 1] != 0 || !is_word(buf[s - 2]) } else { !is_word(buf[s - 1]) };
            free && self.offset_ok(sp, s, obj)
        };
        let unbounded = |e: &EV| matches!(e, EV::Skip(_, pattern::UNBOUNDED));
        let new_memo = || VerifyMemo { tail_done: usize::MAX, head: Head::Unknown };

        // Forward from the anchor to the first end (the cheaper rejection comes first). With an
        // unbounded gap at `j` after the anchor: the anchor's segment up to it (its earliest end
        // leaves the most room), then all after the gap.
        let tail = (ei + 1..evs.len()).find(|&j| unbounded(&evs[j]));
        let (from_elem, from_pos) = match tail {
            None => (ei, estart),
            Some(j) => {
                let mut local_end = 0;
                if !m.fwd(&evs[..j], ei, estart, &mut |e| { local_end = e; true }) { return false; }
                if local_end >= memo.get(&spid).map_or(usize::MAX, |x| x.tail_done) { return false; }
                (j, local_end)
            }
        };
        let mut first_end = 0;
        if !m.fwd(evs, from_elem, from_pos, &mut |e| { first_end = e; end_ok(e) }) {
            if tail.is_some() { memo.entry(spid).or_insert_with(new_memo).tail_done = from_pos; }
            return false;
        }

        // Backward from the anchor to the start.
        let mut start = None;
        match (0..ei).rev().find(|&k| unbounded(&evs[k])) {
            None => {
                m.earliest = true;
                if !m.bwd(evs, ei, estart, &mut |st| { start = Some(st); start_ok(st) }) { return false; }
                m.earliest = false;
            }
            Some(k) => {
                // The anchor's segment back to the gap at `k`, then a match of the head (all
                // before the gap) that ends early enough for some start of the segment.
                let bounds = if matches!(sp.off_kind(), OFF_ANY | OFF_VI) { Some((0, buf.len())) } else { self.offset_bounds(sp, obj) };
                let Some(bounds) = bounds else { return false };
                let head = &mut memo.entry(spid).or_insert_with(new_memo).head;
                let mut hm = Matcher { buf, nocase, budget: VERIFY_BUDGET, earliest: false };
                let found = m.bwd(&evs[k + 1..], ei - (k + 1), estart, &mut |ls| {
                    start = head_start(head, &mut hm, &evs[..=k], ls, bounds, &start_ok);
                    start.is_some()
                });
                if !found { return false; }
            }
        }
        let Some(start) = start else { return false };
        if each(start, first_end) { return true; }

        // More matches wanted: every end this occurrence leads to (the first one again too).
        if m.fwd(evs, from_elem, from_pos, &mut |e| end_ok(e) && each(start, e)) { return true; }
        if tail.is_some() { memo.entry(spid).or_insert_with(new_memo).tail_done = from_pos; }
        false
    }

    /// Count matches of `spid` up to `limit`. The result depends only on the subpattern and the
    /// buffer, so it is kept in `ss` and reused by every other rule of the round that needs the
    /// same subpattern.
    fn count_subpat(
        &self,
        spid: u32,
        buf: &[u8],
        obj: &Obj,
        limit: u32,
        ss: &mut SubSearch,
    ) -> u32 {
        if limit == 0 { return 0; }
        match ss.counts.get(&spid) {
            // counted up to at least `limit`, or every match was counted
            Some(&(c, lim, _)) if limit <= lim || c < lim => c.min(limit),
            _ => {
                let mut last = None;
                // None: a wide search left out while planning the round
                let Some(c) = self.search_subpat(spid, buf, obj, limit, &mut last, ss) else { return 0 };
                ss.counts.insert(spid, (c, limit, last));
                c
            }
        }
    }

    /// The start of the subpattern's last match (the latest start among the matches counted, as
    /// ClamAV keeps it for byte compares), counting every match.
    fn last_subpat_start(&self, spid: u32, buf: &[u8], obj: &Obj, ss: &mut SubSearch) -> Option<usize> {
        // every match was counted
        if let Some(&(c, lim, last)) = ss.counts.get(&spid) && c < lim { return last; }
        let mut last = None;
        let c = self.search_subpat(spid, buf, obj, u32::MAX, &mut last, ss)?;
        ss.counts.insert(spid, (c, u32::MAX, last));
        last
    }

    /// The search behind `count_subpat`: verify each occurrence of the subpattern's anchor in its
    /// window, taking the occurrences from the round's anchor index when that covers it. None only
    /// while planning: a wide search that was noted instead of run.
    fn search_subpat(
        &self,
        spid: u32,
        buf: &[u8],
        obj: &Obj,
        limit: u32,
        last_start: &mut Option<usize>,
        ss: &mut SubSearch,
    ) -> Option<u32> {
        let Some(sp) = self.db.subpat(spid) else { return Some(0) };
        // Special handling for `VI:` (PE VersionInfo resource)
        let vi = sp.off_kind() == OFF_VI;
        let target_buf: &[u8] = if vi {
            match obj.version_info() {
                Some(v) => v,
                None => return Some(0),
            }
        } else {
            buf
        };
        let (min_st, max_st) = if vi {
            (0, target_buf.len())
        } else {
            let Some(b) = self.offset_bounds(&sp, obj) else { return Some(0) };
            b
        };
        let mut evs = Vec::new();
        if !pattern::decode_into(self.db.prog(&sp), &mut evs) { return Some(0); }
        let window = anchor_window(&sp, &evs, min_st, max_st, target_buf.len());

        // ClamAV splits a pattern at its gaps and counts each match of the last part that a chain
        // of the others leads to: with a gap of variable length the matches are told apart by
        // their ends (one start can lead to several), otherwise by their starts.
        let by_end = evs.iter().any(|e| matches!(e, EV::Skip(lo, hi) if lo != hi));
        let mut evs_v = ProgCache::new(1);
        let mut memo = HashMap::new();
        let mut count = 0u32;
        // the start, or the end, of the last match counted
        let mut last: Option<usize> = None;
        // Verify one candidate anchor position; true once `limit` distinct matches are counted.
        let mut hit = |pos: usize| -> bool {
            self.verify(spid, &sp, target_buf, pos, obj, &mut evs_v, &mut memo, &mut |st, end| {
                // Occurrences come in order, so an end not beyond the last one counted was
                // reached from an earlier occurrence already.
                let new = match last {
                    None => true,
                    Some(l) if by_end => end > l,
                    Some(l) => st != l,
                };
                if new {
                    *last_start = Some(last_start.map_or(st, |l| l.max(st)));
                    last = Some(if by_end { end } else { st });
                    count += 1;
                }
                !by_end || count >= limit
            });
            count >= limit
        };
        let (needle, lo, hi) = match window {
            Window::Empty => return Some(0),
            Window::Unanchored => {
                if let Some(wanted) = &mut ss.planning {
                    wanted.push(spid);
                    return None;
                }
                // Where the first element admits at most three byte values at a known distance from
                // the start, only the starts with one of them there can match.
                match start_bytes(&evs, sp.flags() & SP_NOCASE != 0) {
                    Some((d, set)) => {
                        let from = min_st.saturating_add(d).min(target_buf.len());
                        let to = max_st.saturating_add(d).saturating_add(1).min(target_buf.len()).max(from);
                        let hay = &target_buf[from..to];
                        let mut each = |i: usize| hit(from + i - d);
                        let _ = match set[..] {
                            [a] => memchr::memchr_iter(a, hay).any(&mut each),
                            [a, b] => memchr::memchr2_iter(a, b, hay).any(&mut each),
                            [a, b, c] => memchr::memchr3_iter(a, b, c, hay).any(&mut each),
                            _ => (min_st..=max_st).any(&mut hit),
                        };
                    }
                    None => {
                        for pos in min_st..=max_st {
                            if hit(pos) { break; }
                        }
                    }
                }
                return Some(count);
            }
            Window::Anchor(needle, lo, hi) => (needle, lo, hi),
        };
        let alen = needle.len();
        if hi - lo >= INDEX_MIN_WINDOW && !vi {
            // a wide search the round has not planned for yet: plan (again) from the current rule
            if ss.planning.is_none() && ss.waves_left > 0 && !ss.index.as_ref().is_some_and(|ix| ix.of_spid.contains_key(&spid)) {
                self.plan_round(buf, obj, ss);
            }
            if let Some(positions) = indexed_anchor(ss, spid, buf) {
                let from = positions.partition_point(|&p| (p as usize) < lo);
                for &p in &positions[from..] {
                    let p = p as usize;
                    if p + alen > hi || hit(p) { break; }
                }
                return Some(count);
            }
        }
        if hi - lo >= INDEX_MIN_WINDOW {
            // planning: noted, and taken to find nothing
            if let Some(wanted) = &mut ss.planning {
                wanted.push(spid);
                return None;
            }
        }
        let hay = &target_buf[lo..hi];
        if sp.flags() & SP_NOCASE == 0 {
            if alen >= 2 {
                // every (also overlapping) occurrence
                let finder = memchr::memmem::Finder::new(needle);
                let mut cur = 0usize;
                while let Some(rel) = finder.find(&hay[cur..]) {
                    let off = cur + rel;
                    cur = off + 1;
                    if hit(lo + off) { break; }
                }
            } else {
                for off in memchr::memchr_iter(needle[0], hay) {
                    if hit(lo + off) { break; }
                }
            }
        } else {
            let b0 = needle[0];
            let hay1 = &target_buf[lo..(hi - alen + 1).min(target_buf.len())];
            let rest_ok = |pos: usize| (1..alen).all(|j| LOWER[target_buf[pos + j] as usize] == needle[j]);
            if b0.is_ascii_alphabetic() {
                for off in memchr::memchr2_iter(b0, b0.to_ascii_uppercase(), hay1) {
                    if rest_ok(lo + off) && hit(lo + off) { break; }
                }
            } else {
                for off in memchr::memchr_iter(b0, hay1) {
                    if rest_ok(lo + off) && hit(lo + off) { break; }
                }
            }
        }
        Some(count)
    }

    /// Learn which anchors the rules from the current one on are going to search for, and index
    /// them: dry-run the rules with every wide search whose anchor positions are not known yet
    /// taken to find nothing (the usual outcome), noting those searches in the order the rules ask
    /// for them. Narrow searches run for real and their results are kept. Nothing wide is searched
    /// here: a group of anchors is scanned when the evaluation first needs one of them. When it
    /// needs one that was not foreseen (because an anchor did occur), the round plans again.
    fn plan_round(&self, buf: &[u8], obj: &Obj, ss: &mut SubSearch) {
        ss.waves_left -= 1;
        let rules = ss.rules;
        ss.planning = Some(Vec::new());
        for &(sig_id, spid) in &rules[ss.next.min(rules.len())..] {
            self.eval_ldb(sig_id, spid, buf, obj, ss);
        }
        let wanted = ss.planning.take().unwrap_or_default();
        let first = ss.index.is_none();
        let ix = ss.index.get_or_insert_with(AnchorIndex::default);
        let mut evs = Vec::new();
        for spid in wanted {
            if ix.of_spid.contains_key(&spid) { continue; }
            let nid = match self.floating_anchor(spid, buf, obj, &mut evs) {
                None => NOT_INDEXED,
                Some(key) => match ix.by_key.get(&key) {
                    Some(&nid) => nid,
                    None => match ix.add_needle(key) {
                        Some(nid) => nid,
                        // all groups full: the rest is searched directly
                        None => {
                            ss.waves_left = 0;
                            break;
                        }
                    },
                },
            };
            ix.of_spid.insert(spid, nid);
        }
        // a pass over one group costs a few direct searches
        if first && (ix.needles.len() < INDEX_MIN_NEEDLES || ix.needles.len() < 4 * ix.groups.len()) {
            ss.index = None;
            ss.waves_left = 0;
        }
    }

    /// The anchor `search_subpat` would look for over a wide window of `buf`; None when the
    /// subpattern is searched some other way (VersionInfo, no or short anchor, narrow window).
    fn floating_anchor(&self, spid: u32, buf: &[u8], obj: &Obj, evs: &mut Vec<EV<'a>>) -> Option<AnchorKey> {
        let sp = self.db.subpat(spid)?;
        if sp.off_kind() == OFF_VI { return None; }
        let (min_st, max_st) = self.offset_bounds(&sp, obj)?;
        if !pattern::decode_into(self.db.prog(&sp), evs) { return None; }
        let Window::Anchor(needle, lo, hi) = anchor_window(&sp, evs, min_st, max_st, buf.len()) else { return None };
        if !(3..=4).contains(&needle.len()) || hi - lo < INDEX_MIN_WINDOW { return None; }
        let mut bytes = [0u8; 4];
        bytes[..needle.len()].copy_from_slice(needle);
        Some((bytes, needle.len() as u8, sp.flags() & SP_NOCASE != 0))
    }

    fn eval_ldb(&self, sig_id: u32, trig_spid: u32, buf: &[u8], obj: &Obj, ss: &mut SubSearch) -> bool {
        let Some(sig) = self.db.sig(sig_id) else { return false };
        if !self.cons_ok(&sig, obj) { return false; }
        let nsub = sig.nsub().min(64);
        let mut memo: [(u32, u32); 64] = [(0, 0); 64];
        if trig_spid != u32::MAX {
            for idx in 0..nsub {
                match self.db.sig_sub(&sig, idx) {
                    Some(SigSub::Hex1(sp0)) if sp0 == trig_spid => memo[idx] = (1, 1),
                    Some(SigSub::Hex2(sp0, sp1)) if sp0 == trig_spid || sp1 == trig_spid => memo[idx] = (1, 1),
                    Some(SigSub::HexN(first, n)) if self.db.sub_list(first, n).contains(&trig_spid) => memo[idx] = (1, 1),
                    _ => {}
                }
            }
        }
        let expr = self.db.expr(&sig);
        self.eval_expr_lazy(expr, &sig, buf, obj, &mut memo, 0, ss)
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
            Some(SigSub::IntTest(..)) => 2,
            Some(SigSub::HexN(_, n)) => n.saturating_mul(40).min(5000),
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
        depth: u8,
        ss: &mut SubSearch,
    ) -> u32 {
        if idx >= 64 || need == 0 { return 0; }
        if memo[idx].1 >= need { return memo[idx].0; }
        let c = match self.db.sig_sub(sig, idx) {
            Some(SigSub::Hex1(sp0)) => self.count_subpat(sp0, buf, obj, need, ss),
            Some(SigSub::Hex2(sp0, sp1)) => {
                let c0 = self.count_subpat(sp0, buf, obj, need, ss);
                let rem = need.saturating_sub(c0);
                let c1 = if rem > 0 { self.count_subpat(sp1, buf, obj, rem, ss) } else { 0 };
                c0.saturating_add(c1)
            }
            Some(SigSub::ByteCmp(bcid)) => {
                // ClamAV compares once the whole object is matched, from the start of the
                // trigger subsignature's last match.
                let Some(bc) = self.db.bytecmp_rec(bcid) else { return 0 };
                let trig = bc.trig_sub as usize;
                let last = match self.db.sig_sub(sig, trig) {
                    Some(SigSub::Hex1(sp0)) => self.last_subpat_start(sp0, buf, obj, ss),
                    Some(SigSub::Hex2(sp0, sp1)) => {
                        let l0 = self.last_subpat_start(sp0, buf, obj, ss);
                        l0.max(self.last_subpat_start(sp1, buf, obj, ss))
                    }
                    // An earlier byte compare as trigger: offsets count from the start of the
                    // object once it holds. Later byte compares and PCREs never trigger.
                    Some(SigSub::ByteCmp(_)) if trig < idx => {
                        (self.eval_sub_count(sig, trig, 1, buf, obj, memo, depth + 1, ss) > 0).then_some(0)
                    }
                    _ => None,
                };
                last.is_some_and(|start| bytecmp_matches(&bc, buf, start)) as u32
            }
            Some(SigSub::IntTest(off, len)) => int_test(self.db.expr_slice(off as usize, len as usize), buf) as u32,
            Some(SigSub::HexN(first, n)) => {
                let mut c = 0u32;
                for &spid in self.db.sub_list(first, n) {
                    if c >= need { break; }
                    c = c.saturating_add(self.count_subpat(spid, buf, obj, need - c, ss));
                }
                c
            }
            Some(SigSub::Pcre(pid)) => {
                if depth > 8 {
                    0
                } else if let Some(pr) = self.db.pcre_rec(pid) {
                    let trig = self.db.expr_slice(pr.trig_off(), pr.trig_len());
                    if trig.is_empty() || self.eval_expr_lazy(trig, sig, buf, obj, memo, depth + 1, ss) {
                        if ss.planning.is_some() {
                            // planning the round: taken to find nothing, like wide searches
                            0
                        } else if let Some(cre) = self.db.pcre_regex(pid) {
                            let start_off = if pr.off_kind() == OFF_ANY {
                                Some(0usize)
                            } else {
                                self.offset_bounds_raw(pr.off_kind(), pr.off_sec(), pr.off_a(), pr.off_b(), obj).map(|(lo, _)| lo)
                            };
                            if let Some(so) = start_off {
                                let hay = &buf[so.min(buf.len())..];
                                let max_shift = pr.off_b() as usize;
                                match cre.as_ref() {
                                    CompiledRegex::Fast(re) if pr.yflags() & PCRE_YFULLWORD != 0 => {
                                        yara_fullword_match(re, buf, so, pr.yflags() & PCRE_YWIDE != 0) as u32
                                    }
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

    /// Evaluate a logical expression with the results clamscan gives (established with probes).
    /// Every part that holds passes a match count and a set of subsignatures on to the part around
    /// it; a part that does not hold passes on nothing:
    /// - a subsignature holds when it matched, and passes on its matches and itself;
    /// - `&` and `|` hold as usual, and pass on what their operands pass on;
    /// - `i<op>X` holds when the match count of subsignature `i` passes (a `,Y` is ignored), and
    ///   passes on that count and `i`, even when the count is 0;
    /// - `(...)<op>X,Y` holds when the count passed on from inside passes and, with Y > 0, at
    ///   least Y subsignatures were passed on; it passes on the count but no subsignatures.
    fn eval_expr_lazy(
        &self,
        code: &[u8],
        sig: &Sig,
        buf: &[u8],
        obj: &Obj,
        memo: &mut [(u32, u32); 64],
        depth: u8,
        ss: &mut SubSearch,
    ) -> bool {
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
                    let (Some(b), Some(a)) = (st.pop(), st.pop()) else { return false };
                    let id = nodes.len();
                    nodes.push(if code[i] == EX_AND { Node::And(a, b) } else { Node::Or(a, b) });
                    st.push(id);
                    i += 1;
                }
                EX_CMP if i + 10 <= code.len() => {
                    let Some(x) = st.pop() else { return false };
                    let id = nodes.len();
                    nodes.push(Node::Cmp(x, code[i + 1], rd32(code, i + 2), rd32(code, i + 6)));
                    st.push(id);
                    i += 10;
                }
                _ => return false,
            }
        }
        let Some(root) = st.pop() else { return false };

        /// What every node of one evaluation shares.
        struct Ctx<'c> {
            s: &'c Scanner<'c>,
            sig: &'c Sig<'c>,
            nodes: &'c [Node],
            buf: &'c [u8],
            obj: &'c Obj<'c>,
            depth: u8,
        }

        fn node_cost(cx: &Ctx, id: usize, memo: &[(u32, u32); 64]) -> u32 {
            match cx.nodes[id] {
                Node::Sub(idx) => cx.s.sub_cost(cx.sig, idx as usize, memo),
                Node::And(a, b) => node_cost(cx, a, memo).min(node_cost(cx, b, memo)),
                Node::Or(a, b) => node_cost(cx, a, memo).saturating_add(node_cost(cx, b, memo)),
                Node::Cmp(x, _, _, _) => node_cost(cx, x, memo).saturating_add(50),
            }
        }

        fn passes(op: u8, c: u32, n: u32) -> bool {
            match op {
                b'=' => c == n,
                b'>' => c > n,
                _ => c < n,
            }
        }

        /// (holds, count, subsignatures) of node `id`. Counts are exact up to `need` (larger
        /// ones may be cut to at least `need`); `need` 0 asks whether it holds only. With `ids`
        /// set an `|` evaluates both operands, for an enclosing group that counts subsignatures.
        fn eval_node(cx: &Ctx, id: usize, need: u32, ids: bool, memo: &mut [(u32, u32); 64], ss: &mut SubSearch) -> (bool, u32, u64) {
            const MAX_NEED: u32 = 100_000;
            let count = |idx: u8, need: u32, memo: &mut [(u32, u32); 64], ss: &mut SubSearch| {
                cx.s.eval_sub_count(cx.sig, idx as usize, need, cx.buf, cx.obj, memo, cx.depth, ss)
            };
            match cx.nodes[id] {
                Node::Sub(idx) => {
                    let c = count(idx, need.max(1), memo, ss);
                    if c > 0 && idx < 64 { (true, c, 1u64 << idx) } else { (false, 0, 0) }
                }
                Node::And(a, b) | Node::Or(a, b) => {
                    let and = matches!(cx.nodes[id], Node::And(..));
                    let (first, second) = if node_cost(cx, a, memo) <= node_cost(cx, b, memo) { (a, b) } else { (b, a) };
                    let va = eval_node(cx, first, need, ids, memo, ss);
                    if and && !va.0 { return (false, 0, 0); }
                    if !and && va.0 && !ids && va.1 >= need { return va; }
                    let vb = eval_node(cx, second, need, ids, memo, ss);
                    // (an `&` whose first operand is false returned above)
                    if !(vb.0 || (!and && va.0)) { return (false, 0, 0); }
                    (true, va.1.saturating_add(vb.1), va.2 | vb.2)
                }
                Node::Cmp(x, op, n, m) => {
                    let sub_need = n.saturating_add(1).max(need).min(MAX_NEED);
                    if let Node::Sub(idx) = cx.nodes[x] {
                        // one subsignature: `,Y` is ignored, and `i` is passed on even at 0
                        // matches
                        let c = count(idx, sub_need, memo, ss);
                        let bit = if idx < 64 { 1u64 << idx } else { 0 };
                        return if passes(op, c, n) { (true, c, bit) } else { (false, 0, 0) };
                    }
                    let distinct = if m == u32::MAX { 0 } else { m };
                    let vx = eval_node(cx, x, sub_need, distinct > 0, memo, ss);
                    let (c, set) = if vx.0 { (vx.1, vx.2) } else { (0, 0) };
                    if passes(op, c, n) && set.count_ones() >= distinct { (true, c, 0) } else { (false, 0, 0) }
                }
            }
        }

        let cx = Ctx { s: self, sig, nodes: &nodes, buf, obj, depth };
        eval_node(&cx, root, 0, false, memo, ss).0
    }

    /// Body signatures of `targets` on `buf`, which `obj` describes for offsets and conditions;
    /// the targets with patterns are scanned in order, two per pass. True once scanning is done.
    fn scan_content(&mut self, buf: &[u8], targets: &[u32], obj: &Obj) -> bool {
        let mut triggered_ldbs: Vec<(u32, u32)> = Vec::new();
        let mut matched_ndbs: Vec<u32> = Vec::new();
        let mut active = targets.iter().copied().filter(|&t| self.db.has_patterns_for(t));
        while let Some(t0) = active.next() {
            let t1 = active.next();
            self.scan_patterns(buf, t0, t1, obj, &mut matched_ndbs, &mut triggered_ldbs);
        }
        // tiny unanchorable fallback LDB list for the active targets
        for chunk in self.db.fallback_ldbs().chunks_exact(2) {
            if targets.contains(&chunk[0]) {
                triggered_ldbs.push((chunk[1], u32::MAX));
            }
        }
        for sig_id in matched_ndbs {
            if let Some(sig) = self.db.sig(sig_id) {
                if self.record_hit(sig.name_off()) { return true; }
            }
        }
        if !triggered_ldbs.is_empty() {
            self.eval_triggered_ldbs(&mut triggered_ldbs, buf, obj);
        }
        self.done()
    }

    fn eval_triggered_ldbs(&mut self, triggered: &mut Vec<(u32, u32)>, buf: &[u8], obj: &Obj) {
        triggered.sort_unstable_by_key(|&(sig_id, _)| sig_id);
        triggered.dedup_by_key(|&mut (sig_id, _)| sig_id);
        let mut ss = SubSearch::new(triggered, buf);
        for (i, &(sig_id, spid)) in triggered.iter().enumerate() {
            ss.next = i;
            if self.eval_ldb(sig_id, spid, buf, obj, &mut ss) {
                if let Some(sig) = self.db.sig(sig_id) {
                    if self.record_hit(sig.name_off()) { return; }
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
        evs: &mut ProgCache<'a>,
        memo: &mut HashMap<u32, VerifyMemo>,
        matched_ndbs: &mut Vec<u32>,
        triggered_ldbs: &mut Vec<(u32, u32)>,
    ) -> bool {
        let Some(ft) = self.db.fixed_table(tgt) else { return false };
        let len = buf.len() as i64;
        let sections = obj.exe.as_ref().map(|e| e.sections.as_slice()).unwrap_or(&[]);
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for g in ft.groups {
            let base: i64 = match g.kind {
                OFF_ABS => 0,
                OFF_EOF => len,
                OFF_EP => match obj.exe.as_ref().and_then(|e| e.ep) { Some(ep) => ep as i64, None => continue },
                OFF_SEC => match sections.get(g.sec as usize) { Some(s) => s.raw_off as i64, None => continue },
                OFF_SL => match sections.last() { Some(s) => s.raw_off as i64, None => continue },
                _ => continue,
            };
            // Windows are sorted and disjoint: skip those ending before the buffer, stop at the first past its end.
            // (The base can be any 64-bit value from an executable header, hence the saturating adds.)
            let first = g.wins.partition_point(|&(_, hi)| base.saturating_add(hi as i64) <= 0);
            for &(lo, hi) in &g.wins[first..] {
                let lo = base.saturating_add(lo as i64);
                if lo >= len { break; }
                ranges.push((lo.max(0) as usize, base.saturating_add(hi as i64).min(len) as usize));
            }
        }
        if ranges.is_empty() { return false; }
        // Each group's ranges are already in order; the stable sort merges those runs.
        ranges.sort();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
        for (lo, hi) in ranges {
            if let Some(last) = merged.last_mut() {
                if lo <= last.1 { last.1 = last.1.max(hi); continue; }
            }
            merged.push((lo, hi));
        }

        let l1 = Level1::new([ft.anchor4, None], [ft.short, None]);
        for (lo, hi) in merged {
            let hi = hi.min(buf.len().saturating_sub(1));
            if lo >= hi { continue; }
            // true: a signature matched and the scan is done
            let mut probe = |i: usize| -> bool {
                let full4 = i + 4 <= buf.len();
                let full3 = i + 3 <= buf.len();
                let k = if full4 {
                    u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]])
                } else {
                    u32::from_le_bytes([buf[i], buf[i + 1], if full3 { buf[i + 2] } else { 0 }, 0])
                };
                cands.clear();
                if full4 {
                    if let Some(t) = ft.anchor4 {
                        let h = anchor_hash(k);
                        if t.test_hash(h) { t.probe_bucket(k, h, buf, i, cands); }
                    }
                }
                if let Some(t) = ft.short { t.probe(k, full3, buf, i, cands); }
                for &spid in cands.iter() {
                    let Some(sp) = self.db.subpat(spid) else { continue };
                    if !self.verify(spid, &sp, buf, i, obj, evs, memo, &mut |_, _| true) { continue; }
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
            // the blocks of the window through the first-level filters, the rest position by position
            let mut slow = |j: usize| (lo + j..lo + j + LEVEL1_BLOCK).any(&mut probe);
            let Some(j) = l1.scan(&buf[lo..(hi + 3).min(buf.len())], &mut slow) else { return true };
            if (lo + j..hi).any(&mut probe) { return true; }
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
        let mut evs = ProgCache::new(PROG_CACHE_SLOTS);
        let mut memo: HashMap<u32, VerifyMemo> = HashMap::new();

        if self.scan_fixed(buf, t0, obj, &mut cands, &mut evs, &mut memo, matched_ndbs, triggered_ldbs) { return; }
        if let Some(t) = t1 {
            if self.scan_fixed(buf, t, obj, &mut cands, &mut evs, &mut memo, matched_ndbs, triggered_ldbs) { return; }
        }

        let mut a4_0 = self.db.anchor_table(t0);
        let mut a4_1 = t1.and_then(|t| self.db.anchor_table(t));
        if a4_0.is_none() { a4_0 = a4_1.take(); }
        let mut sh_0 = self.db.short_table(t0);
        let mut sh_1 = t1.and_then(|t| self.db.short_table(t));
        if sh_0.is_none() { sh_0 = sh_1.take(); }
        if a4_0.is_none() && sh_0.is_none() { return; }

        let mut verify_cands = |pos: usize, cands: &mut Vec<u32>, evs: &mut ProgCache<'a>, memo: &mut HashMap<u32, VerifyMemo>| -> bool {
            for &spid in cands.iter() {
                let Some(sp) = self.db.subpat(spid) else { continue };
                if !self.verify(spid, &sp, buf, pos, obj, evs, memo, &mut |_, _| true) { continue; }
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

        let mut probe = |pos: usize, k: u32, full3: bool, cands: &mut Vec<u32>, evs: &mut ProgCache<'a>, memo: &mut HashMap<u32, VerifyMemo>| -> bool {
            cands.clear();
            if pos + 4 <= buf.len() {
                let h = anchor_hash(k);
                if let Some(t) = a4_0 { if t.test_hash(h) { t.probe_bucket(k, h, buf, pos, cands); } }
                if let Some(t) = a4_1 { if t.test_hash(h) { t.probe_bucket(k, h, buf, pos, cands); } }
            }
            if let Some(t) = sh_0 { t.probe(k, full3, buf, pos, cands); }
            if let Some(t) = sh_1 { t.probe(k, full3, buf, pos, cands); }
            !cands.is_empty() && verify_cands(pos, cands, evs, memo)
        };
        // Blocks of LEVEL1_BLOCK positions through the first-level filters; a block in which some
        // position passes is probed position by position, in order.
        let mut slow = |i: usize| -> bool {
            for pos in i..i + LEVEL1_BLOCK {
                let k = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
                if probe(pos, k, true, &mut cands, &mut evs, &mut memo) { return true; }
            }
            false
        };
        let l1 = Level1::new([a4_0, a4_1], [sh_0, sh_1]);
        let Some(mut i) = l1.scan(buf, &mut slow) else { return };

        while i + 2 <= buf.len() {
            let full4 = i + 4 <= buf.len();
            let full3 = i + 3 <= buf.len();
            let k = u32::from_le_bytes([buf[i], buf[i + 1], if full3 { buf[i + 2] } else { 0 }, if full4 { buf[i + 3] } else { 0 }]);
            if probe(i, k, full3, &mut cands, &mut evs, &mut memo) { return; }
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
            // clamscan reports these only for files that are not inside a container (also on
            // the normalised HTML or text of such a file)
            CONT_ANY => if obj.container != CONT_NONE { return false; },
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

/// What `verify` found out about a subpattern from the occurrences of its anchor it verified
/// before in the same buffer; every entry holds whatever order the occurrences come in.
/// Slots of the decoded-program cache of one pass (`scan_patterns`).
const PROG_CACHE_SLOTS: usize = 64;

/// Decoded subpattern programs, direct-mapped by subpattern id: a pattern verified at many
/// positions is decoded once.
struct ProgCache<'a> {
    n: usize,
    slots: Vec<(u32, Vec<EV<'a>>)>,
}

impl<'a> ProgCache<'a> {
    fn new(n: usize) -> Self {
        ProgCache { n, slots: Vec::new() }
    }

    /// The decoded program `prog` of subpattern `spid`; None if it is malformed.
    fn get(&mut self, spid: u32, prog: &'a [u8]) -> Option<&[EV<'a>]> {
        if self.slots.is_empty() {
            self.slots.resize_with(self.n, || (u32::MAX, Vec::new()));
        }
        let slot = &mut self.slots[spid as usize % self.n];
        if slot.0 != spid {
            slot.0 = u32::MAX;
            if !pattern::decode_into(prog, &mut slot.1) { return None; }
            slot.0 = spid;
        }
        Some(&slot.1)
    }
}

struct VerifyMemo {
    /// The part after the first unbounded gap that follows the anchor was searched from this end
    /// of the anchor's segment on, and every match end it led to was offered: a segment ending
    /// here or later leads to no other end.
    tail_done: usize,
    /// The search for the head: all before the last unbounded gap that precedes the anchor.
    head: Head,
}

#[derive(Clone, Copy)]
enum Head {
    /// Not looked at yet.
    Unknown,
    /// No match of the head starts before this offset; the forward search goes on from it.
    From(usize),
    /// The match of the head that starts first, and its end (the earliest a match ends).
    Found(usize, usize),
    /// The head does not match anywhere.
    Absent,
    /// Checked backward from each segment start instead (the head cannot be searched forward
    /// cheaply, or the search ran out of budget), with the latest segment start for which that
    /// failed: no head match ends early enough for it or an earlier one.
    Backward(Option<usize>),
}

/// The start of the earliest match of a head that ends early enough for the segment after it to
/// start at `ls`: `head_gap` is the head followed by the unbounded gap, whose minimum must fit
/// between them. Matches start inside `bounds` (inclusive) and pass `start_ok`. None when no match
/// of the head ends early enough. The search goes on from where `state` says earlier calls left it.
/// Positions per block of the first-level loop (`Level1::scan`).
const LEVEL1_BLOCK: usize = 8;

/// No short anchors: a gate with no bit set.
static NO_GATE: [u64; 1024] = [0; 1024];

/// First-level filters of one pass: the 4-byte anchor filters and the short-anchor gates of up
/// to two targets.
struct Level1<'t> {
    a: [Option<AnchorTable<'t>>; 2],
    g: [Option<&'t [u64; 1024]>; 2],
    /// All 2-byte prefixes of the short anchors when there are at most `FEW_PREFIXES` (padded with
    /// copies of the first): tested by comparison instead of the gates.
    few: Option<(usize, [u16; FEW_PREFIXES])>,
}

/// Most short-anchor prefixes tested by comparison (`Level1::few`).
const FEW_PREFIXES: usize = 8;

impl<'t> Level1<'t> {
    fn new(a: [Option<AnchorTable<'t>>; 2], s: [Option<&'t ShortIndex>; 2]) -> Self {
        let mut few = [0u16; FEW_PREFIXES];
        let mut n = 0;
        for p in s.iter().flatten().flat_map(|t| t.prefixes()) {
            if few[..n.min(FEW_PREFIXES)].contains(p) { continue; }
            if n < FEW_PREFIXES { few[n] = *p; }
            n += 1;
        }
        for i in n..FEW_PREFIXES { few[i] = few[0]; }
        let few = (1..=FEW_PREFIXES).contains(&n).then_some((n, few));
        Level1 { a, g: s.map(|t| t.map(|t| t.gate())), few }
    }

    /// Run the blocks of `LEVEL1_BLOCK` positions that lie wholly in `buf` through the filters and
    /// call `slow` with the first position of each block in which some position passes. Returns
    /// the first position not covered, or `None` once `slow` returned true.
    fn scan(&self, buf: &[u8], slow: &mut dyn FnMut(usize) -> bool) -> Option<usize> {
        let na = self.a.iter().flatten().count();
        let ng = self.g.iter().flatten().count();
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("bmi1") && std::arch::is_x86_feature_detected!("bmi2") {
            // SAFETY: the CPU has the features the variant was built for.
            return unsafe { level1_x86::scan_bmi2(self, na, ng, buf, slow) };
        }
        self.scan_dispatch(na, ng, buf, slow)
    }

    #[inline(always)]
    fn scan_dispatch(&self, na: usize, ng: usize, buf: &[u8], slow: &mut dyn FnMut(usize) -> bool) -> Option<usize> {
        // NG: the number of gates, or 4 / 8 for up to that many prefixes compared
        let ng = match self.few { Some((n, _)) if n <= 4 => 4, Some(_) => 8, None => ng };
        match (na, ng) {
            (2, 8) => self.scan_n::<2, 8>(buf, slow),
            (2, 4) => self.scan_n::<2, 4>(buf, slow),
            (1, 8) => self.scan_n::<1, 8>(buf, slow),
            (1, 4) => self.scan_n::<1, 4>(buf, slow),
            (_, 8) => self.scan_n::<0, 8>(buf, slow),
            (_, 4) => self.scan_n::<0, 4>(buf, slow),
            (2, 2) => self.scan_n::<2, 2>(buf, slow),
            (2, 1) => self.scan_n::<2, 1>(buf, slow),
            (2, _) => self.scan_n::<2, 0>(buf, slow),
            (1, 2) => self.scan_n::<1, 2>(buf, slow),
            (1, 1) => self.scan_n::<1, 1>(buf, slow),
            (1, _) => self.scan_n::<1, 0>(buf, slow),
            (_, 2) => self.scan_n::<0, 2>(buf, slow),
            _ => self.scan_n::<0, 1>(buf, slow),
        }
    }

    /// The filters in use: `NA` anchor filters and `NG` gates (the first ones of `a` and `g`),
    /// absent ones replaced by filters that pass nothing.
    #[inline(always)]
    fn tables<const NA: usize, const NG: usize>(&self) -> ([AnchorTable<'_>; 2], [&[u64; 1024]; 2]) {
        let none = AnchorTable { word_shift: 63, bk_shift: 63, words: &[0, 0], starts: &[0, 0, 0], entries: &[] };
        ([self.a[0].unwrap_or(none), self.a[1].unwrap_or(none)], [self.g[0].unwrap_or(&NO_GATE), self.g[1].unwrap_or(&NO_GATE)])
    }

    /// `NA` anchor filters and `NG` gates.
    #[inline(always)]
    fn scan_n<const NA: usize, const NG: usize>(&self, buf: &[u8], slow: &mut dyn FnMut(usize) -> bool) -> Option<usize> {
        let ([a0, a1], [g0, g1]) = self.tables::<NA, NG>();
        let mut i = 0;
        let few = self.few.map_or([0; FEW_PREFIXES], |(_, p)| p);
        // with the gates: a block per step
        while (NG == 1 || NG == 2) && i + LEVEL1_BLOCK + 3 <= buf.len() {
            let blk: &[u8; LEVEL1_BLOCK + 3] = buf[i..i + LEVEL1_BLOCK + 3].try_into().unwrap();
            if block_hit::<NA, NG, { LEVEL1_BLOCK + 3 }>(blk, 0, [a0, a1], [g0, g1]) && slow(i) { return None; }
            i += LEVEL1_BLOCK;
        }
        // else two blocks per step, the prefixes compared over both at once
        while NG != 1 && NG != 2 && i + 2 * LEVEL1_BLOCK + 3 <= buf.len() {
            let blk: &[u8; 2 * LEVEL1_BLOCK + 3] = buf[i..i + 2 * LEVEL1_BLOCK + 3].try_into().unwrap();
            let m = if NG == 4 || NG == 8 { prefix_hits(blk[..2 * LEVEL1_BLOCK + 1].try_into().unwrap(), &few[..NG]) } else { 0 };
            let hit = [
                m & 0xFF != 0 || block_hit::<NA, NG, { 2 * LEVEL1_BLOCK + 3 }>(blk, 0, [a0, a1], [g0, g1]),
                m >> 8 != 0 || block_hit::<NA, NG, { 2 * LEVEL1_BLOCK + 3 }>(blk, LEVEL1_BLOCK, [a0, a1], [g0, g1]),
            ];
            if hit[0] && slow(i) { return None; }
            if hit[1] && slow(i + LEVEL1_BLOCK) { return None; }
            i += 2 * LEVEL1_BLOCK;
        }
        Some(i)
    }
}

/// Whether some position of the block at `blk[b..]` passes one of the first `NA` anchor filters or
/// (`NG` 1 or 2) gates.
#[inline(always)]
fn block_hit<const NA: usize, const NG: usize, const N: usize>(blk: &[u8; N], b: usize, [a0, a1]: [AnchorTable; 2], [g0, g1]: [&[u64; 1024]; 2]) -> bool {
    let mut hit = false;
    for j in b..b + LEVEL1_BLOCK {
        let k = u32::from_le_bytes(blk[j..j + 4].try_into().unwrap());
        if NA > 0 {
            let h = anchor_hash(k);
            hit |= a0.test_hash(h);
            if NA > 1 { hit |= a1.test_hash(h); }
        }
        if NG == 1 || NG == 2 {
            let k16 = k as u16 as usize;
            hit |= (g0[k16 >> 6] >> (k16 & 63)) & 1 != 0;
            if NG == 2 { hit |= (g1[k16 >> 6] >> (k16 & 63)) & 1 != 0; }
        }
    }
    hit
}

/// Which positions 0..16 of `b` start with one of the 2-byte prefixes `few`: bits 0..8 of the
/// result are set only if some position of 0..8 does, bits 8..16 only for 8..16.
#[inline(always)]
fn prefix_hits(b: &[u8; 2 * LEVEL1_BLOCK + 1], few: &[u16]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: SSE2 is part of x86_64; both loads read 16 of the 17 bytes of `b`.
    unsafe {
        use std::arch::x86_64::*;
        let (v0, v1) = (_mm_loadu_si128(b.as_ptr().cast()), _mm_loadu_si128(b.as_ptr().add(1).cast()));
        let (mut e, mut o) = (_mm_setzero_si128(), _mm_setzero_si128());
        for &p in few {
            let p = _mm_set1_epi16(p as i16);
            e = _mm_or_si128(e, _mm_cmpeq_epi16(v0, p));
            o = _mm_or_si128(o, _mm_cmpeq_epi16(v1, p));
        }
        // 16-bit lane l: position 2l in `e`, 2l + 1 in `o`; two mask bits per lane
        (_mm_movemask_epi8(e) | _mm_movemask_epi8(o)) as u32
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let mut m = 0u32;
        for p in 0..2 * LEVEL1_BLOCK {
            if few.contains(&u16::from_le_bytes([b[p], b[p + 1]])) { m |= 1 << p; }
        }
        m
    }
}

#[cfg(target_arch = "x86_64")]
mod level1_x86 {
    use super::Level1;

    #[target_feature(enable = "bmi1,bmi2")]
    pub(super) unsafe fn scan_bmi2(l: &Level1, na: usize, ng: usize, buf: &[u8], slow: &mut dyn FnMut(usize) -> bool) -> Option<usize> {
        l.scan_dispatch(na, ng, buf, slow)
    }
}

fn head_start(state: &mut Head, m: &mut Matcher, head_gap: &[EV], ls: usize, bounds: (usize, usize), start_ok: &dyn Fn(usize) -> bool) -> Option<usize> {
    let Some((&EV::Skip(gap, _), head)) = head_gap.split_last() else { return None };
    // the latest end the head can have
    let latest_end = ls.checked_sub(gap as usize);
    loop {
        match *state {
            Head::Unknown => *state = if forward_searchable(head) { Head::From(bounds.0) } else { Head::Backward(None) },
            Head::Found(s, e) => return latest_end.filter(|&x| e <= x).map(|_| s),
            Head::Absent => return None,
            Head::From(from) => {
                let x = latest_end?;
                let last = x.checked_sub(min_len(head))?.min(bounds.1);
                if from > last {
                    if from > bounds.1 { *state = Head::Absent; }
                    return None;
                }
                match first_head_match(m, head, from, last, start_ok) {
                    Ok(Some((s, e))) => *state = Head::Found(s, e),
                    Ok(None) => {
                        *state = if last >= bounds.1 { Head::Absent } else { Head::From(last + 1) };
                        return None;
                    }
                    Err(()) => {
                        // the backward check gets the budget the search used up
                        m.budget = VERIFY_BUDGET;
                        *state = Head::Backward(None);
                    }
                }
            }
            Head::Backward(failed) => {
                if failed.is_some_and(|f| ls <= f) { return None; }
                let mut st = None;
                if m.bwd(head_gap, head_gap.len(), ls, &mut |s| { st = Some(s); start_ok(s) }) { return st; }
                *state = Head::Backward(Some(failed.map_or(ls, |f| f.max(ls))));
                return None;
            }
        }
    }
}

/// Whether `first_head_match` can search for `head`: it starts with an exact byte (to look for),
/// and the match starting first ends first (no gap or alternative of variable length, except
/// unbounded gaps, after which the earliest continuation is the one taken).
fn forward_searchable(head: &[EV]) -> bool {
    let first_exact = match head.first() {
        Some(EV::Bytes(v, m)) => !v.is_empty() && m.is_none_or(|m| m.first() == Some(&0xFF)),
        _ => false,
    };
    first_exact
        && head.iter().all(|e| match e {
            EV::Skip(lo, hi) => lo == hi || *hi == pattern::UNBOUNDED,
            EV::Alt(false, alts) => alts.windows(2).all(|w| w[0].0.len() == w[1].0.len()),
            _ => true,
        })
}

/// The fewest bytes a match of `evs` spans.
fn min_len(evs: &[EV]) -> usize {
    evs.iter()
        .map(|e| match e {
            EV::Bytes(v, _) => v.len(),
            EV::Skip(lo, _) => *lo as usize,
            EV::Alt(true, alts) => alts.first().map_or(0, |(v, _)| v.len()),
            EV::Alt(false, alts) => alts.iter().map(|(v, _)| v.len()).min().unwrap_or(0),
            EV::B | EV::L => 0,
        })
        .fold(0usize, |a, b| a.saturating_add(b))
}

/// The first match of `head` (see `forward_searchable`) starting in `[from, last]` that passes
/// `start_ok`: its start and end. Err when the budget ran out first.
fn first_head_match(m: &mut Matcher, head: &[EV], from: usize, last: usize, start_ok: &dyn Fn(usize) -> bool) -> Result<Option<(usize, usize)>, ()> {
    let Some(EV::Bytes(v, mask)) = head.first() else { return Ok(None) };
    // the exact bytes the head starts with
    let run = mask.map_or(v.len(), |mk| mk.iter().take_while(|&&x| x == 0xFF).count()).max(1);
    let lit = &v[..run.min(v.len())];
    let buf = m.buf;
    let hay_end = last.saturating_add(lit.len()).min(buf.len());
    if from >= hay_end { return Ok(None); }
    let try_at = |m: &mut Matcher, s: usize| -> Result<Option<(usize, usize)>, ()> {
        if !m.bytes_at(s, lit, None) || !start_ok(s) { return Ok(None); }
        let mut end = 0;
        if m.fwd(head, 0, s, &mut |e| { end = e; true }) { return Ok(Some((s, end))); }
        if m.budget == 0 { Err(()) } else { Ok(None) }
    };
    if !m.nocase && lit.len() >= 2 {
        let finder = memchr::memmem::Finder::new(lit);
        let mut cur = from;
        while let Some(off) = finder.find(&buf[cur..hay_end]) {
            let s = cur + off;
            if let Some(found) = try_at(m, s)? { return Ok(Some(found)); }
            cur = s + 1;
        }
        return Ok(None);
    }
    let b0 = lit[0];
    let hay = &buf[from..(last + 1).min(buf.len())];
    if m.nocase && b0.is_ascii_alphabetic() {
        for off in memchr::memchr2_iter(b0, b0.to_ascii_uppercase(), hay) {
            if let Some(found) = try_at(m, from + off)? { return Ok(Some(found)); }
        }
    } else {
        for off in memchr::memchr_iter(b0, hay) {
            if let Some(found) = try_at(m, from + off)? { return Ok(Some(found)); }
        }
    }
    Ok(None)
}

/// How `search_subpat` looks for a subpattern whose match may start anywhere in `[min_st, max_st]`.
enum Window<'p> {
    /// nothing can match
    Empty,
    /// no anchor: every allowed start is verified
    Unanchored,
    /// occurrences of the anchor bytes lying entirely inside `[lo, hi)` are verified
    Anchor(&'p [u8], usize, usize),
}

/// The byte values (one to three) of which a match of `evs` has one `d` bytes after its start,
/// and `d`: the first exactly given byte of a leading byte run, or the first bytes of a leading
/// alternative whose branches all start with one. None when there is no such small set.
fn start_bytes(evs: &[EV], nocase: bool) -> Option<(usize, Vec<u8>)> {
    let (d, mut set) = match evs.first()? {
        EV::Bytes(v, m) => {
            let j = (0..v.len()).find(|&j| m.is_none_or(|m| m.get(j) == Some(&0xFF)))?;
            (j, vec![v[j]])
        }
        EV::Alt(false, alts) => {
            let mut set = Vec::new();
            for (v, m) in alts {
                if m.first() != Some(&0xFF) { return None; }
                set.push(*v.first()?);
            }
            (0, set)
        }
        _ => return None,
    };
    if nocase {
        let more: Vec<u8> = set.iter().filter(|b| b.is_ascii_alphabetic()).map(|b| b ^ 0x20).collect();
        set.extend(more);
    }
    set.sort_unstable();
    set.dedup();
    (set.len() <= 3).then_some((d, set))
}

fn anchor_window<'p>(sp: &SubPat, evs: &[EV<'p>], min_st: usize, max_st: usize, len: usize) -> Window<'p> {
    let (ei, ab, alen) = (sp.anchor_elem(), sp.anchor_byte(), sp.anchor_len());
    let (lo, hi) = if ei == 0 {
        (min_st.saturating_add(ab).min(len), max_st.saturating_add(ab).saturating_add(alen).min(len))
    } else {
        (0, len)
    };
    if lo > hi { return Window::Empty; }
    if alen == 0 { return Window::Unanchored; }
    match evs.get(ei) {
        Some(&EV::Bytes(v, _)) if ab + alen <= v.len() && lo + alen <= hi => Window::Anchor(&v[ab..ab + alen], lo, hi),
        _ => Window::Empty,
    }
}

/// Buffers at least this large get their round planned and an anchor index (in smaller ones the
/// direct per-subpattern search is cheap enough).
const INDEX_MIN_LEN: usize = 256 << 10;
/// Subpatterns whose anchor window is narrower than this are always searched directly.
const INDEX_MIN_WINDOW: usize = 64 << 10;
/// Fewer distinct anchors than this in the first dry run of a round: search each directly.
const INDEX_MIN_NEEDLES: usize = 8;
/// Dry runs per round at most.
const PLAN_WAVES: usize = 8;
/// A group is scanned only with at least this many anchors: one pass costs about as much as
/// that many direct searches.
const INDEX_MIN_GROUP_NEEDLES: usize = 4;
/// Patterns per Teddy searcher (Teddy's own limit) and searchers per index (one pass each).
const INDEX_GROUP_PATTERNS: usize = 64;
const INDEX_MAX_GROUPS: usize = 16;
/// Positions kept per anchor and per index: an anchor with more is dropped from the index (its
/// subpatterns are searched directly), an index with more is given up.
const INDEX_MAX_NEEDLE_POS: usize = 1 << 16;
const INDEX_MAX_POS: usize = 1 << 20;
/// `AnchorIndex::of_spid` value of a subpattern that is searched directly.
const NOT_INDEXED: u32 = u32::MAX;
/// `Needle::group` of an anchor that cannot occur anywhere.
const NO_GROUP: u32 = u32::MAX;

/// State of one round of logical-signature evaluation: the rules triggered on one buffer.
struct SubSearch<'t> {
    /// The round's rules, sorted and deduplicated; `next` is the one being evaluated.
    rules: &'t [(u32, u32)],
    next: usize,
    /// spid -> (matches counted, the limit they were counted up to, the latest start counted)
    counts: HashMap<u32, (u32, u32, Option<usize>)>,
    /// While `plan_round` dry-runs the rules: the wide searches they asked for.
    planning: Option<Vec<u32>>,
    /// Dry runs left (none for buffers too small to index).
    waves_left: usize,
    index: Option<AnchorIndex>,
}

impl<'t> SubSearch<'t> {
    fn new(rules: &'t [(u32, u32)], buf: &[u8]) -> Self {
        let indexable = (INDEX_MIN_LEN..=u32::MAX as usize).contains(&buf.len());
        SubSearch {
            rules,
            next: 0,
            counts: HashMap::new(),
            planning: None,
            waves_left: if indexable { PLAN_WAVES } else { 0 },
            index: None,
        }
    }
}

/// Anchor positions of `spid` from the round's index, scanning its group on first use (not while
/// planning). None: not indexed (or not known yet), search directly.
fn indexed_anchor<'s>(ss: &'s mut SubSearch, spid: u32, buf: &[u8]) -> Option<&'s [u32]> {
    let ix = ss.index.as_mut()?;
    if ss.planning.is_none() && !ix.prepare(spid, buf) {
        // outgrew its bounds: everything is searched directly from here on
        ss.index = None;
        ss.waves_left = 0;
        return None;
    }
    ss.index.as_ref()?.positions(spid)
}

/// Anchor bytes (padded to 4), length (3 or 4) and nocase flag.
type AnchorKey = ([u8; 4], u8, bool);

/// Where the floating anchors that a round's rules search for occur, found with one Teddy pass
/// per group of up to 64 patterns instead of one search per subpattern.
#[derive(Default)]
struct AnchorIndex {
    /// spid -> needle, or NOT_INDEXED
    of_spid: HashMap<u32, u32>,
    by_key: HashMap<AnchorKey, u32>,
    needles: Vec<Needle>,
    groups: Vec<Group>,
    /// group being filled, for 4-byte and 3-byte anchors (Teddy keys on the shortest pattern)
    open: [Option<usize>; 2],
    /// positions stored over all needles
    total: usize,
}

struct Needle {
    key: AnchorKey,
    group: u32,
    /// false: searched directly (too common, or its group too small for a pass)
    live: bool,
    /// ascending start offsets, complete once the group is scanned
    pos: Vec<u32>,
}

struct Group {
    members: Vec<u32>,
    patterns: usize,
    scanned: bool,
}

impl AnchorIndex {
    /// Add an anchor to a group with room for its variants; None when all groups are full.
    fn add_needle(&mut self, key: AnchorKey) -> Option<u32> {
        let nid = self.needles.len() as u32;
        let variants = anchor_variants(&key).len();
        let group = if variants == 0 {
            NO_GROUP
        } else {
            let class = (key.1 == 3) as usize;
            let g = match self.open[class] {
                // (a group already scanned takes no more anchors; members are bits of a u64)
                Some(g)
                    if !self.groups[g].scanned
                        && self.groups[g].patterns + variants <= INDEX_GROUP_PATTERNS
                        && self.groups[g].members.len() < 64 =>
                {
                    g
                }
                _ => {
                    if self.groups.len() == INDEX_MAX_GROUPS { return None; }
                    self.groups.push(Group { members: Vec::new(), patterns: 0, scanned: false });
                    self.open[class] = Some(self.groups.len() - 1);
                    self.groups.len() - 1
                }
            };
            self.groups[g].members.push(nid);
            self.groups[g].patterns += variants;
            g as u32
        };
        self.needles.push(Needle { key, group, live: true, pos: Vec::new() });
        self.by_key.insert(key, nid);
        Some(nid)
    }

    fn needle(&self, spid: u32) -> Option<&Needle> {
        self.of_spid.get(&spid).and_then(|&nid| self.needles.get(nid as usize))
    }

    /// Scan the group of `spid`'s anchor if that has not happened yet. False: the index outgrew
    /// its bounds (or Teddy is unavailable) and must be given up.
    fn prepare(&mut self, spid: u32, buf: &[u8]) -> bool {
        let Some(&nid) = self.of_spid.get(&spid) else { return true };
        let Some(n) = self.needles.get(nid as usize) else { return true };
        if !n.live || n.group == NO_GROUP || self.groups[n.group as usize].scanned { return true; }
        let g = n.group as usize;
        let live = self.groups[g].members.iter().filter(|&&m| self.needles[m as usize].live).count();
        if live < INDEX_MIN_GROUP_NEEDLES {
            // a pass would cost more than searching this anchor directly; the group stays open
            let n = &mut self.needles[nid as usize];
            n.live = false;
            self.groups[g].patterns -= anchor_variants(&n.key).len();
            return true;
        }
        self.scan_group(g, buf)
    }

    /// All start offsets of `spid`'s anchor, once `prepare` made them known.
    fn positions(&self, spid: u32) -> Option<&[u32]> {
        let n = self.needle(spid)?;
        let known = n.group == NO_GROUP || self.groups[n.group as usize].scanned;
        (n.live && known).then_some(n.pos.as_slice())
    }

    /// One pass of group `g` over `buf`, recording every start offset of each of its anchors.
    /// Teddy reports leftmost matches, so the search restarts one byte after each.
    fn scan_group(&mut self, g: usize, buf: &[u8]) -> bool {
        let Ok(mut cur) = self.group_searcher(g) else { return false };
        let mut at = 0;
        while at < buf.len() {
            let Some((searcher, first)) = &cur else { break };
            let Some(m) = searcher.find_in(buf, aho_corasick::Span::from(at..buf.len())) else { break };
            let p = m.start();
            let mut bits = first[buf[p] as usize];
            let mut dropped = false;
            while bits != 0 {
                let nid = self.groups[g].members[bits.trailing_zeros() as usize] as usize;
                bits &= bits - 1;
                let n = &mut self.needles[nid];
                if !anchor_at(&n.key, buf, p) { continue; }
                if n.pos.len() == INDEX_MAX_NEEDLE_POS {
                    // too common to be worth indexing: its subpatterns are searched directly
                    self.total -= n.pos.len();
                    n.live = false;
                    n.pos = Vec::new();
                    dropped = true;
                } else if self.total == INDEX_MAX_POS {
                    return false;
                } else {
                    n.pos.push(p as u32);
                    self.total += 1;
                }
            }
            if dropped {
                let Ok(next) = self.group_searcher(g) else { return false };
                cur = next;
            }
            at = p + 1;
        }
        self.groups[g].scanned = true;
        true
    }

    /// A Teddy searcher for the variants of the group's live anchors, and for each first byte the
    /// group members (bit k: `members[k]`) that can start with it. Ok(None): no live anchor left;
    /// Err: no Teddy on this CPU.
    #[allow(clippy::type_complexity)]
    fn group_searcher(&self, g: usize) -> Result<Option<(packed::Searcher, Box<[u64; 256]>)>, ()> {
        let mut builder = packed::Config::new().builder();
        let mut first = Box::new([0u64; 256]);
        let mut any = false;
        for (k, &nid) in self.groups[g].members.iter().enumerate() {
            let n = &self.needles[nid as usize];
            if !n.live { continue; }
            for v in anchor_variants(&n.key) {
                builder.add(&v[..n.key.1 as usize]);
            }
            for b in 0..=255u8 {
                if anchor_byte_ok(&n.key, 0, b) { first[b as usize] |= 1 << k; }
            }
            any = true;
        }
        if !any { return Ok(None); }
        builder.build().map(|s| Some((s, first))).ok_or(())
    }
}

/// Whether the direct anchor search of `search_subpat` accepts byte `b` at offset `j` of the
/// anchor: the anchor byte itself; for nocase anchors also the upper-cased first byte, and any
/// byte whose lower case is the anchor byte after that.
fn anchor_byte_ok(key: &AnchorKey, j: usize, b: u8) -> bool {
    let x = key.0[j];
    if !key.2 {
        b == x
    } else if j == 0 {
        b == x || (x.is_ascii_alphabetic() && b == x.to_ascii_uppercase())
    } else {
        LOWER[b as usize] == x
    }
}

fn anchor_at(key: &AnchorKey, buf: &[u8], p: usize) -> bool {
    let len = key.1 as usize;
    buf.get(p..p + len).is_some_and(|h| h.iter().enumerate().all(|(j, &b)| anchor_byte_ok(key, j, b)))
}

/// Every byte string `anchor_at` accepts: at most 16, none for a nocase anchor with an upper-case
/// letter after its first byte (which the direct search never finds either).
fn anchor_variants(key: &AnchorKey) -> Vec<[u8; 4]> {
    let mut out = vec![[0u8; 4]];
    for j in 0..key.1 as usize {
        let x = key.0[j];
        let opts = [x, x.to_ascii_uppercase()];
        let n = if opts[0] == opts[1] { 1 } else { 2 };
        let mut next = Vec::with_capacity(out.len() * 2);
        for &b in opts[..n].iter().filter(|&&b| anchor_byte_ok(key, j, b)) {
            next.extend(out.iter().map(|v| {
                let mut w = *v;
                w[j] = b;
                w
            }));
        }
        out = next;
    }
    out
}
