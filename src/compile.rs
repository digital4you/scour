//! Compile ClamAV databases (.cvd/.cld/.ndb/.ldb/.hdb/.hsb/.mdb/.msb/.idb/...),
//! YARA rules (.yar/.yara), and threat-intel hash lists (.sha256/.md5/.csv)
//! into a scour `.scdb` v7 database file, streaming sections directly to disk.

use crate::cvd;
use crate::db::*;
use crate::filetype::Kind;
use crate::pattern::{self, Elem, EV};
use crate::yara;
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Default, Clone)]
pub struct CompileOptions {
    pub include_pua: bool,
    /// Skip noisy informational YARA rules containing `_INDICATOR_` (e.g. `DITEKSHEN_INDICATOR_*`).
    pub skip_yara_indicators: bool,
    /// Additional signature names or `*`/`?` glob patterns to ignore (same semantics as `.ign2`).
    pub ignore_sigs: Vec<String>,
}

/// Fast iterative `*`/`?` glob matcher for `.ign2` and `--ignore-sig` patterns.
pub fn glob_match(pat: &str, text: &str) -> bool {
    let (p, t) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (usize::MAX, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = pi;
            star_ti = ti;
            pi += 1;
        } else if star_pi != usize::MAX {
            pi = star_pi + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Default)]
struct Stats {
    loaded: BTreeMap<&'static str, u64>,
    skipped: BTreeMap<String, u64>,
}

impl Stats {
    fn ok(&mut self, k: &'static str) {
        *self.loaded.entry(k).or_default() += 1;
    }
    fn skip(&mut self, why: impl Into<String>) {
        *self.skipped.entry(why.into()).or_default() += 1;
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Offset {
    kind: u8,
    sec: u8,
    a: i32,
    b: u32,
}

struct SubInfo {
    prog_off: u32,
    prog_len: u32,
    off: Offset,
    flags: u8,
    target: u8,
    indexed: bool,
    refs: Vec<u32>,
}

struct Anchor {
    elem: u16,
    byte: u16,
    len: u8,
    key: u32,
    conf_rel: i8,
    conf_val: u32,
    conf_mask: u32,
    max_anchor_end: Option<u32>,
}

static MODEL: &[u8; 256 + 65536] = include_bytes!("model.bin");

fn window_rarity(k: u32, width: usize) -> u32 {
    let b = k.to_le_bytes();
    let bi = |x: u8, y: u8| MODEL[256 + ((x as usize) << 8) + y as usize] as u32;
    let mut s = MODEL[b[0] as usize] as u32;
    if width >= 2 { s += bi(b[0], b[1]); }
    if width >= 3 { s += bi(b[1], b[2]); }
    if width >= 4 { s += bi(b[2], b[3]); }
    s
}

fn max_dist_to_anchor_end(evs: &[EV], ae: usize, ab: usize, awidth: usize) -> Option<u32> {
    let mut max_d: u64 = 0;
    for e in &evs[..ae] {
        match e {
            EV::Bytes(v, _) => max_d += v.len() as u64,
            EV::Skip(_, hi) => {
                if *hi == pattern::UNBOUNDED { return None; }
                max_d += *hi as u64;
            }
            EV::Alt(true, alts) => max_d += alts.first().map_or(1, |(v, _)| v.len() as u64),
            EV::Alt(false, alts) => max_d += alts.iter().map(|(v, _)| v.len() as u64).max().unwrap_or(0),
            EV::B | EV::L => {}
        }
        if max_d > 4096 { return None; }
    }
    max_d += (ab + awidth) as u64;
    if max_d <= 4096 { Some(max_d as u32) } else { None }
}

fn confirmation(evs: &[EV], ae: usize, ab: usize, awidth: usize) -> (i8, u32, u32, i64) {
    let mut fixed: HashMap<i64, (u8, u8)> = HashMap::new();
    let elem_start = -(ab as i64);
    let mut cur = elem_start;
    for e in &evs[ae..] {
        match e {
            EV::Bytes(v, m) => {
                for (j, &x) in v.iter().enumerate() {
                    fixed.insert(cur + j as i64, (x, m.map_or(0xFF, |m| m[j])));
                }
                cur += v.len() as i64;
            }
            EV::Skip(a, b) if a == b => cur += *a as i64,
            _ => break,
        }
        if cur > 200 { break; }
    }
    let mut cur = elem_start;
    for e in evs[..ae].iter().rev() {
        match e {
            EV::Bytes(v, m) => {
                cur -= v.len() as i64;
                for (j, &x) in v.iter().enumerate() {
                    fixed.insert(cur + j as i64, (x, m.map_or(0xFF, |m| m[j])));
                }
            }
            EV::Skip(a, b) if a == b => cur -= *a as i64,
            _ => break,
        }
        if cur < -200 { break; }
    }
    let min_fixed = fixed.keys().copied().min().unwrap_or(0);
    let max_fixed = fixed.keys().copied().max().unwrap_or(0);
    let aw = awidth as i64;
    let mut best = (0i8, 0u32, 0u32, 0i64);
    let lo_r = min_fixed.max(-128);
    let hi_r = (max_fixed - 3).min(124);
    for r in lo_r..=hi_r {
        let mut val = [0u8; 4];
        let mut mask = [0u8; 4];
        let mut score = 0i64;
        let mut prev: Option<u8> = None;
        for j in 0..4 {
            let pos = r + j;
            if pos >= 0 && pos < aw {
                prev = None;
                continue;
            }
            match fixed.get(&pos) {
                Some(&(v, m)) => {
                    val[j as usize] = v & m;
                    mask[j as usize] = m;
                    score += match (m, prev) {
                        (0xFF, Some(p)) => MODEL[256 + ((p as usize) << 8) + v as usize] as i64,
                        (0xFF, None) => MODEL[v as usize] as i64,
                        (0, _) => 0,
                        _ => 16,
                    };
                    prev = (m == 0xFF).then_some(v);
                }
                None => prev = None,
            }
        }
        if score > best.3 {
            best = (r as i8, u32::from_le_bytes(val), u32::from_le_bytes(mask), score);
        }
    }
    best
}

fn expand_case_keys(key: u32, width: usize) -> Vec<u32> {
    let b = key.to_le_bytes();
    let mut out = vec![[0u8; 4]];
    for i in 0..width {
        let c = b[i];
        if c.is_ascii_lowercase() {
            let up = c.to_ascii_uppercase();
            let cur_len = out.len();
            for j in 0..cur_len {
                let mut copy = out[j];
                out[j][i] = c;
                copy[i] = up;
                out.push(copy);
            }
        } else {
            for arr in &mut out { arr[i] = c; }
        }
    }
    out.into_iter().map(u32::from_le_bytes).collect()
}

enum HashVec {
    Md5(Vec<([u8; 16], u32, u32)>),
    Sha1(Vec<([u8; 20], u32, u32)>),
    Sha256(Vec<([u8; 32], u32, u32)>),
}

impl HashVec {
    fn new(algo: u32) -> Self {
        match algo {
            HA_MD5 => HashVec::Md5(Vec::new()),
            HA_SHA1 => HashVec::Sha1(Vec::new()),
            _ => HashVec::Sha256(Vec::new()),
        }
    }
    fn push(&mut self, hash: &[u8], size: u32, name: u32) {
        match self {
            HashVec::Md5(v) => v.push((hash[..16].try_into().unwrap(), size, name)),
            HashVec::Sha1(v) => v.push((hash[..20].try_into().unwrap(), size, name)),
            HashVec::Sha256(v) => v.push((hash[..32].try_into().unwrap(), size, name)),
        }
    }
}

fn hash_sub_key(prog: &[u8], off: Offset, flags: u8, target: u8) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mix = |h: &mut u64, b: u8| {
        *h ^= b as u64;
        *h = h.wrapping_mul(0x1000_0000_01b3);
    };
    for &b in prog { mix(&mut h, b); }
    for b in off.a.to_le_bytes() { mix(&mut h, b); }
    for b in off.b.to_le_bytes() { mix(&mut h, b); }
    mix(&mut h, off.kind);
    mix(&mut h, off.sec);
    mix(&mut h, flags);
    mix(&mut h, target);
    h
}

struct Builder {
    opts: CompileOptions,
    stats: Stats,
    ignore: HashSet<String>,
    ignore_patterns: Vec<String>,
    names: Vec<u8>,
    sigs: Vec<u8>,
    nsigs: u32,
    cons: Vec<u8>,
    ncons: u32,
    exprs: Vec<u8>,
    sig_subs_raw: Vec<(u32, u32)>,
    pcres: Vec<u8>,
    npcres: u32,
    pcre_data: Vec<u8>,
    bytecmps: Vec<u8>,
    nbytecmps: u32,
    fuzzy_imgs: Vec<(u64, u32)>,
    icons: Vec<u8>,
    nicons: u32,
    fallback_ldbs: Vec<(u32, u32)>,
    cdb_recs: Vec<u8>,
    cdb_data: Vec<u8>,
    ncdbs: u32,
    progs: Vec<u8>,
    sub_buckets: HashMap<u64, Vec<u32>>,
    subs: Vec<SubInfo>,
    hashes: Vec<HashVec>,
    infos: Vec<cvd::DbInfo>,
}

fn parse_offset(s: &str) -> Result<Offset> {
    let any = Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 };
    if s == "*" { return Ok(any); }
    if s == "VI" { return Ok(Offset { kind: OFF_VI, sec: 0, a: 0, b: 0 }); }
    let (main, range) = match s.split_once(',') {
        Some((m, r)) => (m, r.parse::<u32>().context("offset range")?),
        None => (s, 0),
    };
    let num = |t: &str| -> Result<i32> { t.parse::<i32>().map_err(|_| anyhow::anyhow!("bad offset {s:?}")) };
    let signed = |t: &str| -> Result<i32> {
        if let Some(r) = t.strip_prefix('+') { num(r) }
        else if let Some(r) = t.strip_prefix('-') { Ok(-num(r)?) }
        else { bail!("bad offset {s:?}") }
    };
    if let Some(r) = main.strip_prefix("EOF-") { return Ok(Offset { kind: OFF_EOF, sec: 0, a: num(r)?, b: range }); }
    if let Some(r) = main.strip_prefix("EP") { return Ok(Offset { kind: OFF_EP, sec: 0, a: signed(r)?, b: range }); }
    if let Some(r) = main.strip_prefix("SL") { return Ok(Offset { kind: OFF_SL, sec: 0, a: signed(r)?, b: range }); }
    if let Some(r) = main.strip_prefix("SE") { return Ok(Offset { kind: OFF_SE, sec: r.parse::<u8>().context("SE")?, a: 0, b: 0 }); }
    if let Some(r) = main.strip_prefix('S') {
        let p = r.find(['+', '-']).ok_or_else(|| anyhow::anyhow!("bad section offset"))?;
        let sec = r[..p].parse::<u8>().context("section index")?;
        return Ok(Offset { kind: OFF_SEC, sec, a: signed(&r[p..])?, b: range });
    }
    if main.bytes().all(|c| c.is_ascii_digit()) && !main.is_empty() {
        return Ok(Offset { kind: OFF_ABS, sec: 0, a: num(main)?, b: range });
    }
    bail!("unsupported offset {s:?}")
}

#[derive(Clone, Debug)]
enum ExprAst {
    Sub(usize),
    And(Box<ExprAst>, Box<ExprAst>),
    Or(Box<ExprAst>, Box<ExprAst>),
    Cmp(Box<ExprAst>, u8, u32, u32),
}

impl ExprAst {
    fn emit(&self, out: &mut Vec<u8>) {
        match self {
            ExprAst::Sub(n) => { out.push(EX_SUB); out.push(*n as u8); }
            ExprAst::And(a, b) => { a.emit(out); b.emit(out); out.push(EX_AND); }
            ExprAst::Or(a, b) => { a.emit(out); b.emit(out); out.push(EX_OR); }
            ExprAst::Cmp(x, op, n, m) => {
                x.emit(out);
                out.push(EX_CMP);
                out.push(*op);
                out.extend_from_slice(&n.to_le_bytes());
                out.extend_from_slice(&m.to_le_bytes());
            }
        }
    }
}

struct ExprParser<'a> {
    s: &'a [u8],
    i: usize,
    max_sub: usize,
}

impl ExprParser<'_> {
    fn peek(&self) -> Option<u8> { self.s.get(self.i).copied() }
    fn num(&mut self) -> Result<u32> {
        let st = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) { self.i += 1; }
        if st == self.i { bail!("expected number in expression"); }
        Ok(std::str::from_utf8(&self.s[st..self.i])?.parse()?)
    }
    fn or(&mut self) -> Result<ExprAst> {
        let mut node = self.and()?;
        while self.peek() == Some(b'|') {
            self.i += 1;
            let rhs = self.and()?;
            node = ExprAst::Or(Box::new(node), Box::new(rhs));
        }
        Ok(node)
    }
    fn and(&mut self) -> Result<ExprAst> {
        let mut node = self.cmp()?;
        while self.peek() == Some(b'&') {
            self.i += 1;
            let rhs = self.cmp()?;
            node = ExprAst::And(Box::new(node), Box::new(rhs));
        }
        Ok(node)
    }
    fn cmp(&mut self) -> Result<ExprAst> {
        let mut node = self.primary()?;
        if let Some(op @ (b'=' | b'>' | b'<')) = self.peek() {
            self.i += 1;
            let n = self.num()?;
            let m = if self.peek() == Some(b',') { self.i += 1; self.num()? } else { u32::MAX };
            node = ExprAst::Cmp(Box::new(node), op, n, m);
        }
        Ok(node)
    }
    fn primary(&mut self) -> Result<ExprAst> {
        if self.peek() == Some(b'(') {
            self.i += 1;
            let node = self.or()?;
            if self.peek() != Some(b')') { bail!("unbalanced parentheses"); }
            self.i += 1;
            return Ok(node);
        }
        let n = self.num()? as usize;
        if n >= 64 { bail!("subsignature index too large"); }
        self.max_sub = self.max_sub.max(n + 1);
        Ok(ExprAst::Sub(n))
    }
}

fn parse_expr(s: &str) -> Result<(ExprAst, usize)> {
    let compact: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut ep = ExprParser { s: compact.as_bytes(), i: 0, max_sub: 0 };
    let ast = ep.or()?;
    if ep.i != ep.s.len() { bail!("trailing characters in expression"); }
    Ok((ast, ep.max_sub))
}

fn parse_range(v: &str) -> Result<(u32, u32)> {
    let p = |t: &str| t.trim().parse::<u32>().map_err(|_| anyhow::anyhow!("bad range {v:?}"));
    Ok(match v.split_once('-') {
        Some((a, b)) => (p(a)?, p(b)?),
        None => { let x = p(v)?; (x, x) }
    })
}

fn parse_handler_type(v: &str) -> Option<u32> {
    if v == "CL_TYPE_ZIP" {
        return Some(100);
    }
    let k = match v {
        "CL_TYPE_MSEXE" => Kind::Pe,
        "CL_TYPE_MSOLE2" => Kind::Ole2,
        "CL_TYPE_HTML" => Kind::Html,
        "CL_TYPE_MAIL" => Kind::Mail,
        "CL_TYPE_GRAPHICS" => Kind::Graphics,
        "CL_TYPE_ELF" => Kind::Elf,
        "CL_TYPE_TEXT_ASCII" | "CL_TYPE_TEXT_UTF8" | "CL_TYPE_TEXT_UTF16LE" | "CL_TYPE_SCRIPT" => Kind::Text,
        "CL_TYPE_MACHO" | "CL_TYPE_MACHO_UNIBIN" => Kind::MachO,
        "CL_TYPE_PDF" => Kind::Pdf,
        "CL_TYPE_SWF" => Kind::Flash,
        "CL_TYPE_JAVA" => Kind::Java,
        _ => return None,
    };
    Some(k as u32 + 1)
}

struct Variant {
    elems: Vec<Elem>,
    off: Offset,
    flags: u8,
    trig_score: (u8, u8, u8, u32),
}

enum ParsedSub {
    Hex(Vec<Variant>),
    Pcre { trig_ast: ExprAst, trig_code: Vec<u8>, pat: String, flags: u8, off: Offset },
    ByteCmp { trig_sub: u8, nbytes: u8, big_endian: bool, op: u8, rel_off: i32, val: i64 },
}

fn variant_trigger_score(elems: &[Elem], off: Offset, flags: u8) -> (u8, u8, u8, u32) {
    if off.kind == OFF_VI {
        // VI: only runs on PE VersionInfo resources — never put in full-file anchor table unless needed
        return (0, 0, 0, 0);
    }
    let mut prog = Vec::new();
    pattern::serialize(elems, &mut prog);
    let evs = pattern::decode(&prog);
    let width = pattern::max_window_width(elems);
    if width < 2 { return (0, 0, 0, 0); }
    let cands = pattern::anchor_windows(&evs, width);
    let best_rarity = cands.iter().map(|&(_, _, k)| window_rarity(k, width)).max().unwrap_or(0);
    let total_exact: u32 = elems
        .iter()
        .map(|e| match e {
            Elem::Bytes(v, m) => m.iter().zip(v).filter(|&(&mm, _)| mm == 0xFF).count() as u32,
            _ => 0,
        })
        .sum();
    let len_bonus = total_exact.min(64) * 6;
    let not_magic_header = if off.kind == OFF_ABS && off.a <= 64 && total_exact <= 12 { 0 } else { 1 };
    let non_nocase = if flags & SP_NOCASE == 0 { 1 } else { 0 };
    (not_magic_header, width as u8, non_nocase, best_rarity + len_bonus)
}

/// Parse ClamAV byte-compare subsignature like `0(>>26#ib2#>512)`.
fn parse_bytecmp(raw: &str, max_subs: usize) -> Option<ParsedSub> {
    let open = raw.find('(')?;
    if !raw.ends_with(')') || !raw.contains('#') { return None; }
    let trig_sub: u8 = raw[..open].parse().ok()?;
    if trig_sub as usize >= max_subs { return None; }
    let inner = &raw[open + 1..raw.len() - 1];
    let parts: Vec<&str> = inner.split('#').collect();
    if parts.len() != 3 { return None; }
    let rel_off: i32 = if let Some(r) = parts[0].strip_prefix(">>") {
        r.parse().ok()?
    } else if let Some(r) = parts[0].strip_prefix("<<") {
        -(r.parse::<i32>().ok()?)
    } else {
        parts[0].parse().ok()?
    };
    let opts = parts[1];
    let big_endian = opts.contains('b');
    let nbytes: u8 = opts.chars().find(|c| c.is_ascii_digit())?.to_digit(10)? as u8;
    if !matches!(nbytes, 1 | 2 | 4 | 8) { return None; }
    let cmp_s = parts[2];
    let op = *cmp_s.as_bytes().first()?;
    if !matches!(op, b'>' | b'<' | b'=') { return None; }
    let val: i64 = cmp_s[1..].parse().ok()?;
    Some(ParsedSub::ByteCmp { trig_sub, nbytes, big_endian, op, rel_off, val })
}

fn parse_subsig(raw: &str, max_subs: usize) -> Result<ParsedSub> {
    if raw.starts_with("fuzzy_img#") {
        bail!("fuzzy image hash subsignature");
    }
    if raw.contains('$') && !raw.contains('/') {
        bail!("macro subsignature");
    }
    if let Some(bc) = parse_bytecmp(raw, max_subs) {
        return Ok(bc);
    }
    // PCRE subsignature: `[offset:]<trigger_expr>/<regex>/<flags>`
    if let Some(first_slash) = raw.find('/') {
        let last_slash = raw.rfind('/').unwrap();
        if last_slash <= first_slash { bail!("malformed pcre subsignature"); }
        let prefix = &raw[..first_slash];
        let pat = &raw[first_slash + 1..last_slash];
        let flag_str = &raw[last_slash + 1..];
        let (off, trig_str) = match prefix.split_once(':') {
            Some((o, t)) => (parse_offset(o).context("pcre offset")?, t),
            None => (Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 }, prefix),
        };
        let (trig_ast, trig_max) = parse_expr(trig_str).context("pcre trigger expression")?;
        if trig_max > max_subs { bail!("pcre trigger references missing subsignature"); }
        let mut flags = 0u8;
        for c in flag_str.bytes() {
            match c {
                b'i' => flags |= PCRE_I,
                b's' => flags |= PCRE_S,
                b'm' => flags |= PCRE_M,
                b'g' => flags |= PCRE_G,
                b'U' => flags |= PCRE_U,
                b'r' => flags |= PCRE_ROLLING,
                _ => bail!("unsupported pcre flag {:?}", c as char),
            }
        }
        // Try linear-time regex::bytes first; if it fails (backrefs/lookarounds), fall back to backtrack-bounded fancy-regex!
        if build_pcre_compiled(pat, flags).is_err() {
            flags |= PCRE_FANCY;
            build_pcre_compiled(pat, flags).map_err(|_| anyhow::anyhow!("unsupported pcre feature"))?;
        }
        let mut trig_code = Vec::new();
        trig_ast.emit(&mut trig_code);
        return Ok(ParsedSub::Pcre { trig_ast, trig_code, pat: pat.to_string(), flags, off });
    }

    let (body, mods) = match raw.split_once("::") {
        Some((b, m)) if m.bytes().all(|c| c.is_ascii_lowercase()) => (b, m),
        Some(_) => bail!("unsupported subsignature modifier"),
        None => (raw, ""),
    };
    let (off, hex) = match body.split_once(':') {
        Some((o, h)) => (parse_offset(o)?, h),
        None => (Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 }, body),
    };
    let mut nocase = false;
    let mut wide = false;
    let mut ascii = false;
    let mut fullword = false;
    for c in mods.bytes() {
        match c {
            b'i' => nocase = true,
            b'w' => wide = true,
            b'a' => ascii = true,
            b'f' => fullword = true,
            _ => bail!("unsupported subsignature modifier {:?}", c as char),
        }
    }
    let base = pattern::parse(hex)?;
    let base_flags = (if nocase { SP_NOCASE } else { 0 }) | (if fullword { SP_FULLWORD } else { 0 });
    let mut out = Vec::new();
    if !wide || ascii {
        let mut elems = base.clone();
        if nocase { pattern::lowercase(&mut elems); }
        let trig_score = variant_trigger_score(&elems, off, base_flags);
        out.push(Variant { elems, off, flags: base_flags, trig_score });
    }
    if wide {
        let mut elems = pattern::widen(&base);
        if nocase { pattern::lowercase(&mut elems); }
        let wflags = base_flags | SP_WIDE;
        let trig_score = variant_trigger_score(&elems, off, wflags);
        out.push(Variant { elems, off, flags: wflags, trig_score });
    }
    Ok(ParsedSub::Hex(out))
}

fn trigger_set_score(set: &[usize], subs: &[ParsedSub]) -> (u8, u8, std::cmp::Reverse<usize>, u8, u32) {
    let mut total_anchors = 0usize;
    let mut min_not_hdr = u8::MAX;
    let mut min_w = u8::MAX;
    let mut min_nc = u8::MAX;
    let mut min_r = u32::MAX;
    for &idx in set {
        if let ParsedSub::Hex(vs) = &subs[idx] {
            total_anchors += vs.len();
            for v in vs {
                min_not_hdr = min_not_hdr.min(v.trig_score.0);
                min_w = min_w.min(v.trig_score.1);
                min_nc = min_nc.min(v.trig_score.2);
                min_r = min_r.min(v.trig_score.3);
            }
        }
    }
    let hdr_ok = if total_anchors <= 32 { min_not_hdr } else { 0 };
    let width_ok = if total_anchors <= 32 { min_w } else { 0 };
    (hdr_ok, width_ok, std::cmp::Reverse(total_anchors), min_nc, min_r)
}

fn required_triggers(ast: &ExprAst, subs: &[ParsedSub], depth: u8) -> Option<Vec<usize>> {
    if depth > 64 { return None; }
    match ast {
        ExprAst::Sub(idx) => match subs.get(*idx)? {
            ParsedSub::Hex(vs) => {
                if vs.iter().all(|v| v.trig_score.1 >= 2) { Some(vec![*idx]) } else { None }
            }
            ParsedSub::Pcre { trig_ast, .. } => required_triggers(trig_ast, subs, depth + 1),
            ParsedSub::ByteCmp { trig_sub, .. } => required_triggers(&ExprAst::Sub(*trig_sub as usize), subs, depth + 1),
        },
        ExprAst::And(a, b) => {
            let ta = required_triggers(a, subs, depth + 1);
            let tb = required_triggers(b, subs, depth + 1);
            match (ta, tb) {
                (Some(va), Some(vb)) => {
                    if trigger_set_score(&va, subs) >= trigger_set_score(&vb, subs) { Some(va) } else { Some(vb) }
                }
                (Some(va), None) => Some(va),
                (None, Some(vb)) => Some(vb),
                (None, None) => None,
            }
        }
        ExprAst::Or(a, b) => {
            let mut ta = required_triggers(a, subs, depth + 1)?;
            let tb = required_triggers(b, subs, depth + 1)?;
            for x in tb { if !ta.contains(&x) { ta.push(x); } }
            Some(ta)
        }
        ExprAst::Cmp(x, op, n, m) => {
            if *op == b'>' || (*op == b'=' && (*n > 0 || (*m != u32::MAX && *m > 0))) {
                required_triggers(x, subs, depth + 1)
            } else {
                None
            }
        }
    }
}

fn build_anchor_section(mut ents: Vec<[u32; 4]>) -> Vec<u8> {
    let n = ents.len();
    let ceil_log2 = |x: usize| usize::BITS - x.max(1).saturating_sub(1).leading_zeros();
    let word_bits = ceil_log2(n).clamp(6, 19);
    let bk_bits = ceil_log2(n).clamp(8, 26);
    let bucket = |k: u32| (mix32(k) >> (32 - bk_bits)) as usize;
    ents.sort_unstable_by_key(|e| (bucket(e[0]), e[0], e[1]));
    let mut words = vec![0u64; 1usize << word_bits];
    let mut starts = vec![0u32; (1usize << bk_bits) + 1];
    let word_shift = 32 - word_bits;
    for e in &ents {
        let h = mix32(e[0]);
        words[(h >> word_shift) as usize] |= bloom_word_mask(h);
        starts[(h >> (32 - bk_bits)) as usize + 1] += 1;
    }
    for i in 1..starts.len() { starts[i] += starts[i - 1]; }
    let mut b = Vec::with_capacity(16 + words.len() * 8 + starts.len() * 4 + n * 16);
    for x in [word_bits, bk_bits, n as u32, 0] { b.extend_from_slice(&x.to_le_bytes()); }
    for w in words { b.extend_from_slice(&w.to_le_bytes()); }
    for s in starts { b.extend_from_slice(&s.to_le_bytes()); }
    for e in ents { for x in e { b.extend_from_slice(&x.to_le_bytes()); } }
    b
}

fn build_short_section(mut ents: Vec<[u32; 4]>) -> Vec<u8> {
    let n = ents.len();
    let ceil_log2 = |x: usize| usize::BITS - x.max(1).saturating_sub(1).leading_zeros();
    let bk_bits = ceil_log2(n).clamp(6, 18);
    let bucket = |ek: u32| (mix32(ek & 0xFFFF) >> (32 - bk_bits)) as usize;
    ents.sort_unstable_by_key(|e| (bucket(e[0]), e[0], e[1]));
    let mut bitmap = vec![0u8; 8192];
    let mut starts = vec![0u32; (1usize << bk_bits) + 1];
    for e in &ents {
        let k16 = (e[0] & 0xFFFF) as usize;
        bitmap[k16 >> 3] |= 1 << (k16 & 7);
        starts[bucket(e[0]) + 1] += 1;
    }
    for i in 1..starts.len() { starts[i] += starts[i - 1]; }
    let mut b = Vec::with_capacity(16 + 8192 + starts.len() * 4 + n * 16);
    for x in [16u32, bk_bits, n as u32, 0] { b.extend_from_slice(&x.to_le_bytes()); }
    b.extend_from_slice(&bitmap);
    for s in starts { b.extend_from_slice(&s.to_le_bytes()); }
    for e in ents { for x in e { b.extend_from_slice(&x.to_le_bytes()); } }
    b
}

impl Builder {
    fn new(opts: CompileOptions) -> Self {
        let mut b = Builder {
            opts: opts.clone(),
            stats: Stats::default(),
            ignore: HashSet::new(),
            ignore_patterns: Vec::new(),
            names: vec![0],
            sigs: Vec::new(),
            nsigs: 0,
            cons: Vec::new(),
            ncons: 0,
            exprs: Vec::new(),
            sig_subs_raw: Vec::new(),
            pcres: Vec::new(),
            npcres: 0,
            pcre_data: Vec::new(),
            bytecmps: Vec::new(),
            nbytecmps: 0,
            fuzzy_imgs: Vec::new(),
            icons: Vec::new(),
            nicons: 0,
            fallback_ldbs: Vec::new(),
            cdb_recs: Vec::new(),
            cdb_data: Vec::new(),
            ncdbs: 0,
            progs: Vec::new(),
            sub_buckets: HashMap::new(),
            subs: Vec::new(),
            hashes: (0..9).map(|i| HashVec::new((i % 3) as u32)).collect(),
            infos: Vec::new(),
        };
        for pat in &opts.ignore_sigs {
            b.add_ignore(pat);
        }
        b
    }

    fn add_ignore(&mut self, raw: &str) {
        let pat = raw.trim();
        if pat.is_empty() || pat.starts_with('#') {
            return;
        }
        if pat.contains('*') || pat.contains('?') {
            self.ignore_patterns.push(pat.to_string());
        } else {
            self.ignore.insert(pat.to_string());
        }
    }

    fn add_name(&mut self, name: &str) -> u32 {
        let off = self.names.len() as u32;
        self.names.extend_from_slice(name.as_bytes());
        self.names.push(0);
        off
    }

    fn ignored(&self, name: &str) -> bool {
        if self.ignore.contains(name) {
            return true;
        }
        let bare = name.strip_prefix("Yara.");
        if let Some(b) = bare && self.ignore.contains(b) {
            return true;
        }
        if !self.ignore_patterns.is_empty() {
            for pat in &self.ignore_patterns {
                if glob_match(pat, name) || bare.is_some_and(|b| glob_match(pat, b)) {
                    return true;
                }
            }
        }
        false
    }

    fn add_hash(&mut self, kind: u32, hex: &str, size: &str, name: &str, what: &'static str) {
        let algo = match hex.len() {
            32 => HA_MD5,
            40 => HA_SHA1,
            64 => HA_SHA256,
            _ => return self.stats.skip(format!("{what}: bad hash length")),
        };
        let mut hash = [0u8; 32];
        for i in 0..hex.len() / 2 {
            match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                Ok(b) => hash[i] = b,
                Err(_) => return self.stats.skip(format!("{what}: bad hash")),
            }
        }
        let size = if size == "*" {
            u32::MAX
        } else {
            match size.parse::<u32>() {
                Ok(s) if s != u32::MAX => s,
                _ => return self.stats.skip(format!("{what}: bad size")),
            }
        };
        if kind != HK_FP && self.ignored(name) {
            return self.stats.skip("ignored by .ign/.ign2");
        }
        let name = if kind == HK_FP { 0 } else { self.add_name(name) };
        self.hashes[(kind * 3 + algo) as usize].push(&hash, size, name);
        self.stats.ok(what);
    }

    fn add_idb(&mut self, line: &str) {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 4 || f[3].len() != 124 {
            self.stats.skip("idb: malformed");
            return;
        }
        let g1 = fnv1a_32(f[1]);
        let g2 = fnv1a_32(f[2]);
        let mut sig = [0u8; 62];
        for i in 0..62 {
            match u8::from_str_radix(&f[3][i * 2..i * 2 + 2], 16) {
                Ok(b) => sig[i] = b,
                Err(_) => {
                    self.stats.skip("idb: bad hex");
                    return;
                }
            }
        }
        self.icons.extend_from_slice(&g1.to_le_bytes());
        self.icons.extend_from_slice(&g2.to_le_bytes());
        self.icons.extend_from_slice(&sig);
        self.icons.extend_from_slice(&[0u8; 2]);
        self.nicons += 1;
        self.stats.ok("PE icon signature (idb)");
    }

    fn add_cdb(&mut self, line: &str) {
        // Format: Name:ContainerType:ContainerSize:FileNameREGEX:FileSizeInContainer:FileSizeReal:IsEncrypted:FilePos:Res1:Res2
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 9 {
            self.stats.skip("cdb: malformed");
            return;
        }
        let name = f[0];
        if self.ignored(name) {
            self.stats.skip("cdb: ignored by .ign/.ign2");
            return;
        }
        let cont = match f[1] {
            "*" | "CL_TYPE_ANY" => CONT_NONE,
            "CL_TYPE_ZIP" => CONT_ZIP,
            "CL_TYPE_7Z" => CONT_7Z,
            "CL_TYPE_RAR" => CONT_RAR,
            "CL_TYPE_MSCAB" => CONT_CAB,
            "CL_TYPE_ISO9660" | "CL_TYPE_ISO" => CONT_ISO,
            "CL_TYPE_POSIX_TAR" | "CL_TYPE_OLD_TAR" | "CL_TYPE_TAR" => CONT_TAR,
            _ => {
                self.stats.skip(format!("cdb: unsupported container {}", f[1]));
                return;
            }
        };
        let parse_opt_range = |s: &str| -> Result<(u32, u32)> {
            if s == "*" || s.is_empty() { Ok((0, u32::MAX)) } else { parse_range(s) }
        };
        let Ok((cs_lo, cs_hi)) = parse_opt_range(f[2]) else { self.stats.skip("cdb: bad container size"); return; };
        let Ok((fc_lo, fc_hi)) = parse_opt_range(f[4]) else { self.stats.skip("cdb: bad compressed size"); return; };
        let Ok((fr_lo, fr_hi)) = parse_opt_range(f[5]) else { self.stats.skip("cdb: bad real size"); return; };
        let Ok((fp_lo, fp_hi)) = parse_opt_range(f[7]) else { self.stats.skip("cdb: bad file pos"); return; };

        let mut flags = 0u32;
        match f[6] {
            "*" | "" => {}
            "0" => flags |= CDB_FLAG_ENC,
            "1" => flags |= CDB_FLAG_ENC | CDB_FLAG_ENC_WANT,
            _ => { self.stats.skip("cdb: bad encrypted flag"); return; }
        }
        let mut crc32 = 0u32;
        if f[8] != "*" && !f[8].is_empty() {
            match u32::from_str_radix(f[8], 16) {
                Ok(c) => { crc32 = c; flags |= CDB_FLAG_CRC; }
                Err(_) => { self.stats.skip("cdb: bad crc32"); return; }
            }
        }
        let (roff, rlen) = if f[3] == "*" || f[3].is_empty() {
            (0u32, 0u32)
        } else {
            if regex::bytes::RegexBuilder::new(f[3]).unicode(false).size_limit(1 << 20).build().is_err() {
                self.stats.skip("cdb: unsupported regex");
                return;
            }
            let off = self.cdb_data.len() as u32;
            self.cdb_data.extend_from_slice(f[3].as_bytes());
            (off, f[3].len() as u32)
        };
        let name_off = self.add_name(name);
        for x in [name_off, cont, cs_lo, cs_hi, fc_lo, fc_hi, fr_lo, fr_hi, fp_lo, fp_hi, crc32, flags, roff, rlen] {
            self.cdb_recs.extend_from_slice(&x.to_le_bytes());
        }
        self.ncdbs += 1;
        self.stats.ok("container rule (cdb)");
    }

    fn register_sub(&mut self, v: &Variant, target: u8, trigger_sig: Option<u32>) -> u32 {
        let prog_start = self.progs.len();
        pattern::serialize(&v.elems, &mut self.progs);
        let prog_slice = &self.progs[prog_start..];
        let h = hash_sub_key(prog_slice, v.off, v.flags, target);
        if let Some(bucket) = self.sub_buckets.get(&h) {
            for &id in bucket {
                let existing = &self.subs[id as usize];
                if existing.off == v.off
                    && existing.flags == v.flags
                    && existing.target == target
                    && &self.progs[existing.prog_off as usize..(existing.prog_off + existing.prog_len) as usize] == prog_slice
                {
                    self.progs.truncate(prog_start);
                    if let Some(sig_id) = trigger_sig {
                        let s = &mut self.subs[id as usize];
                        s.indexed = true;
                        if s.refs.last() != Some(&sig_id) {
                            s.refs.push(sig_id);
                        }
                    }
                    return id;
                }
            }
        }
        let id = self.subs.len() as u32;
        let prog_len = (self.progs.len() - prog_start) as u32;
        let mut refs = Vec::new();
        let indexed = trigger_sig.is_some();
        if let Some(sig_id) = trigger_sig { refs.push(sig_id); }
        self.subs.push(SubInfo { prog_off: prog_start as u32, prog_len, off: v.off, flags: v.flags, target, indexed, refs });
        self.sub_buckets.entry(h).or_default().push(id);
        id
    }

    fn push_pcre(&mut self, trig_code: &[u8], pat: &str, flags: u8, off: Offset) -> u32 {
        let id = self.npcres;
        self.npcres += 1;
        let trig_off = self.exprs.len() as u32;
        self.exprs.extend_from_slice(trig_code);
        let pat_off = self.pcre_data.len() as u32;
        self.pcre_data.extend_from_slice(pat.as_bytes());
        self.pcres.extend_from_slice(&trig_off.to_le_bytes());
        self.pcres.extend_from_slice(&(trig_code.len() as u16).to_le_bytes());
        self.pcres.push(flags);
        self.pcres.push(off.kind);
        self.pcres.extend_from_slice(&pat_off.to_le_bytes());
        self.pcres.extend_from_slice(&(pat.len() as u32).to_le_bytes());
        self.pcres.extend_from_slice(&off.a.to_le_bytes());
        self.pcres.extend_from_slice(&off.b.to_le_bytes());
        self.pcres.push(off.sec);
        self.pcres.extend_from_slice(&[0u8; 3]);
        id
    }

    fn push_bytecmp(&mut self, trig_sub: u8, nbytes: u8, big_endian: bool, op: u8, rel_off: i32, val: i64) -> u32 {
        let id = self.nbytecmps;
        self.nbytecmps += 1;
        self.bytecmps.push(trig_sub);
        self.bytecmps.push(nbytes);
        self.bytecmps.push(big_endian as u8);
        self.bytecmps.push(op);
        self.bytecmps.extend_from_slice(&rel_off.to_le_bytes());
        self.bytecmps.extend_from_slice(&val.to_le_bytes());
        self.bytecmps.extend_from_slice(&[0u8; 8]);
        id
    }

    fn push_sig(&mut self, name: &str, kind: u8, nsub: usize, expr: &[u8], cons: Option<[u32; 10]>, subs_off: u32) -> u32 {
        let id = self.nsigs;
        self.nsigs += 1;
        let name_off = self.add_name(name);
        let expr_off = self.exprs.len() as u32;
        self.exprs.extend_from_slice(expr);
        let cons_idx = match cons {
            Some(c) => {
                for x in c { self.cons.extend_from_slice(&x.to_le_bytes()); }
                self.ncons += 1;
                self.ncons - 1
            }
            None => u32::MAX,
        };
        self.sigs.extend_from_slice(&name_off.to_le_bytes());
        self.sigs.extend_from_slice(&expr_off.to_le_bytes());
        self.sigs.extend_from_slice(&(expr.len() as u16).to_le_bytes());
        self.sigs.push(kind);
        self.sigs.push(nsub as u8);
        self.sigs.extend_from_slice(&cons_idx.to_le_bytes());
        self.sigs.extend_from_slice(&subs_off.to_le_bytes());
        id
    }

    fn add_ndb(&mut self, line: &str) -> Result<()> {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 4 { bail!("ndb: too few fields"); }
        let (name, target, off, hex) = (f[0], f[1], f[2], f[3]);
        if self.ignored(name) { bail!("ignored by .ign/.ign2"); }
        let target: u8 = target.parse().context("ndb target")?;
        if target > 12 { bail!("ndb: unknown target"); }
        let off = parse_offset(off)?;
        let elems = pattern::parse(hex)?;
        if pattern::max_window_width(&elems) < 2 { bail!("no 2-byte literal to anchor on"); }
        let id = self.push_sig(name, KIND_NDB, 0, &[], None, 0);
        let v = Variant { elems, off, flags: 0, trig_score: (1, 0, 0, 0) };
        self.register_sub(&v, target, Some(id));
        Ok(())
    }

    fn add_ldb(&mut self, line: &str) -> Result<()> {
        // Split `;` while preserving literal `;` inside PCRE subsignatures (`trigger/.../flags`)
        let raw_fields: Vec<&str> = line.split(';').collect();
        if raw_fields.len() < 4 { bail!("ldb: too few fields"); }
        let mut owned_subs: Vec<String> = Vec::with_capacity(raw_fields.len() - 3);
        let mut i = 3;
        while i < raw_fields.len() {
            let mut cur = raw_fields[i].to_string();
            // If a PCRE subsig opened with `/` (not fuzzy_img) and doesn't have a closing unescaped `/` yet, rejoin `;`
            if !cur.starts_with("fuzzy_img#") && cur.contains('/') {
                let first = cur.find('/').unwrap();
                let mut closed = cur[first + 1..].rfind('/').is_some();
                while !closed && i + 1 < raw_fields.len() {
                    i += 1;
                    cur.push(';');
                    cur.push_str(raw_fields[i]);
                    closed = cur[first + 1..].rfind('/').is_some();
                }
            }
            owned_subs.push(cur);
            i += 1;
        }
        let name = raw_fields[0];
        let tdb = raw_fields[1];
        let expr_str = raw_fields[2];
        if self.ignored(name) { bail!("ignored by .ign/.ign2"); }
        let mut target: Option<u8> = None;
        // [fsize_lo, fsize_hi, ep_lo, ep_hi, nsect_lo, nsect_hi, container, handler_type, icon_g1, icon_g2]
        let mut cons = [0, u32::MAX, 0, u32::MAX, 0, u32::MAX, CONT_NONE, 0, 0, 0];
        let mut has_cons = false;
        for kv in tdb.split(',') {
            let (k, v) = kv.split_once(':').ok_or_else(|| anyhow::anyhow!("bad TDB"))?;
            match k {
                "Target" => target = Some(v.parse().context("Target")?),
                "Engine" | "Intermediates" => {}
                "FileSize" => { (cons[0], cons[1]) = parse_range(v)?; has_cons = true; }
                "EntryPoint" => { (cons[2], cons[3]) = parse_range(v)?; has_cons = true; }
                "NumberOfSections" => { (cons[4], cons[5]) = parse_range(v)?; has_cons = true; }
                "HandlerType" => {
                    cons[7] = parse_handler_type(v).ok_or_else(|| anyhow::anyhow!("HandlerType {v} not supported"))?;
                    has_cons = true;
                }
                "IconGroup1" => { cons[8] = fnv1a_32(v); has_cons = true; }
                "IconGroup2" => { cons[9] = fnv1a_32(v); has_cons = true; }
                "Container" => {
                    cons[6] = match v {
                        "CL_TYPE_ZIP" => CONT_ZIP,
                        "CL_TYPE_OOXML_WORD" => CONT_OOXML_WORD,
                        "CL_TYPE_OOXML_XL" => CONT_OOXML_XL,
                        "CL_TYPE_OOXML_PPT" => CONT_OOXML_PPT,
                        "CL_TYPE_ANY" => CONT_ANY,
                        "CL_TYPE_MSOLE2" => CONT_OLE2,
                        "CL_TYPE_MAIL" => CONT_MAIL,
                        "CL_TYPE_PDF" => CONT_PDF,
                        "CL_TYPE_HTML" => CONT_HTML,
                        "CL_TYPE_MSCAB" => CONT_CAB,
                        "CL_TYPE_RAR" => CONT_RAR,
                        "CL_TYPE_7Z" => CONT_7Z,
                        "CL_TYPE_XML_WORD" => CONT_XML_WORD,
                        "CL_TYPE_XML_XL" => CONT_XML_XL,
                        "CL_TYPE_RTF" => CONT_RTF,
                        "CL_TYPE_MSEXE" => CONT_MSEXE,
                        "CL_TYPE_DMG" => CONT_DMG,
                        "CL_TYPE_AUTOIT" => CONT_AUTOIT,
                        "CL_TYPE_NULSFT" => CONT_NULSFT,
                        _ => bail!("container type {v} not supported"),
                    };
                    has_cons = true;
                }
                other => bail!("TDB key {other} not supported"),
            }
        }
        let target = target.ok_or_else(|| anyhow::anyhow!("ldb without Target"))?;
        if target > 12 { bail!("ldb: unknown target"); }
        let subs_raw: Vec<&str> = owned_subs.iter().map(|s| s.as_str()).collect();

        // Special fast path: fuzzy image hash signature (`0;fuzzy_img#<16hex>[#0]`)
        if subs_raw.len() == 1 && subs_raw[0].starts_with("fuzzy_img#") && expr_str.trim() == "0" {
            let parts: Vec<&str> = subs_raw[0].split('#').collect();
            if parts.len() >= 2 && parts[1].len() == 16 {
                let hash = u64::from_str_radix(parts[1], 16).context("bad fuzzy_img hex")?;
                let id = self.push_sig(name, KIND_LDB, 0, &[], has_cons.then_some(cons), 0);
                self.fuzzy_imgs.push((hash, id));
                self.stats.ok("fuzzy image hash (fuzzy_img)");
                return Ok(());
            }
            bail!("malformed fuzzy_img");
        }

        let (ast, max_sub) = parse_expr(expr_str)?;
        if max_sub > subs_raw.len() || subs_raw.len() > 64 {
            bail!("expression references missing subsignature");
        }
        let mut parsed_subs = Vec::with_capacity(subs_raw.len());
        for s in &subs_raw {
            parsed_subs.push(parse_subsig(s, subs_raw.len())?);
        }
        let triggers = required_triggers(&ast, &parsed_subs, 0);
        let mut expr_code = Vec::new();
        ast.emit(&mut expr_code);

        let subs_off = self.sig_subs_raw.len() as u32;
        let id = self.push_sig(name, KIND_LDB, parsed_subs.len(), &expr_code, has_cons.then_some(cons), subs_off);

        let trig_list = match triggers {
            Some(t) => t,
            None => {
                // Unanchorable fallback (e.g. VI:-only or pure-wildcard): checked in tiny SEC_FALLBACK_LDB!
                self.fallback_ldbs.push((target as u32, id));
                Vec::new()
            }
        };

        for (idx, ps) in parsed_subs.iter().enumerate() {
            let is_trig = trig_list.contains(&idx);
            let trig_arg = is_trig.then_some(id);
            match ps {
                ParsedSub::Hex(vs) => {
                    if vs.len() == 1 {
                        let sp0 = self.register_sub(&vs[0], target, trig_arg);
                        self.sig_subs_raw.push(((SUB_HEX1 << 30) | sp0, 0));
                    } else {
                        let sp0 = self.register_sub(&vs[0], target, trig_arg);
                        let sp1 = self.register_sub(&vs[1], target, trig_arg);
                        self.sig_subs_raw.push(((SUB_HEX2 << 30) | sp0, sp1));
                    }
                }
                ParsedSub::Pcre { trig_code, pat, flags, off, .. } => {
                    let pid = self.push_pcre(trig_code, pat, *flags, *off);
                    self.sig_subs_raw.push(((SUB_PCRE << 30) | pid, 0));
                }
                ParsedSub::ByteCmp { trig_sub, nbytes, big_endian, op, rel_off, val } => {
                    let bcid = self.push_bytecmp(*trig_sub, *nbytes, *big_endian, *op, *rel_off, *val);
                    self.sig_subs_raw.push(((SUB_BYTECMP << 30) | bcid, 0));
                }
            }
        }
        Ok(())
    }

    fn add_yara_rule(&mut self, rule: yara::YaraRule) -> Result<()> {
        if self.ignored(&rule.name) { bail!("ignored by .ign/.ign2"); }
        if self.opts.skip_yara_indicators {
            let up = rule.name.to_ascii_uppercase();
            if up.contains("_INDICATOR_") || up.starts_with("YARA.INDICATOR_") {
                bail!("yara: informational indicator (pass --include-indicators to load)");
            }
        }
        let (ast, max_sub) = parse_expr(&rule.clam_expr)?;
        if max_sub > rule.strings.len() || rule.strings.len() > 64 {
            bail!("yara expr out of bounds");
        }
        let mut parsed_subs = Vec::with_capacity(rule.strings.len());
        for ys in &rule.strings {
            match &ys.kind {
                yara::YaraStringKind::Hex(h) => {
                    let base = pattern::parse(h)?;
                    let base_flags = (if ys.nocase { SP_NOCASE } else { 0 }) | (if ys.fullword { SP_FULLWORD } else { 0 });
                    let off = Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 };
                    let mut vs = Vec::new();
                    if !ys.wide || ys.ascii {
                        let mut elems = base.clone();
                        if ys.nocase { pattern::lowercase(&mut elems); }
                        let trig_score = variant_trigger_score(&elems, off, base_flags);
                        vs.push(Variant { elems, off, flags: base_flags, trig_score });
                    }
                    if ys.wide {
                        let mut elems = pattern::widen(&base);
                        if ys.nocase { pattern::lowercase(&mut elems); }
                        let wflags = base_flags | SP_WIDE;
                        let trig_score = variant_trigger_score(&elems, off, wflags);
                        vs.push(Variant { elems, off, flags: wflags, trig_score });
                    }
                    parsed_subs.push(ParsedSub::Hex(vs));
                }
                yara::YaraStringKind::Regex { pat, flags } => {
                    let mut fl = *flags;
                    if ys.nocase { fl |= PCRE_I; }
                    if build_pcre_compiled(pat, fl).is_err() {
                        fl |= PCRE_FANCY;
                        build_pcre_compiled(pat, fl)?;
                    }
                    // YARA regex has no hex trigger expr — create an always-true empty trigger or depend on first hex subsig
                    let trig_ast = ExprAst::Sub(0);
                    let mut trig_code = Vec::new();
                    trig_ast.emit(&mut trig_code);
                    parsed_subs.push(ParsedSub::Pcre {
                        trig_ast,
                        trig_code,
                        pat: pat.clone(),
                        flags: fl,
                        off: Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 },
                    });
                }
            }
        }
        let triggers = required_triggers(&ast, &parsed_subs, 0);
        let mut expr_code = Vec::new();
        ast.emit(&mut expr_code);
        let has_cons = rule.min_fsize > 0 || rule.max_fsize < u32::MAX;
        let cons = [rule.min_fsize, rule.max_fsize, 0, u32::MAX, 0, u32::MAX, CONT_NONE, 0, 0, 0];
        let subs_off = self.sig_subs_raw.len() as u32;
        let id = self.push_sig(&rule.name, KIND_LDB, parsed_subs.len(), &expr_code, has_cons.then_some(cons), subs_off);
        let trig_list = match triggers {
            Some(t) => t,
            None => {
                self.fallback_ldbs.push((rule.target as u32, id));
                Vec::new()
            }
        };
        for (idx, ps) in parsed_subs.iter().enumerate() {
            let is_trig = trig_list.contains(&idx);
            let trig_arg = is_trig.then_some(id);
            match ps {
                ParsedSub::Hex(vs) => {
                    if vs.len() == 1 {
                        let sp0 = self.register_sub(&vs[0], rule.target, trig_arg);
                        self.sig_subs_raw.push(((SUB_HEX1 << 30) | sp0, 0));
                    } else {
                        let sp0 = self.register_sub(&vs[0], rule.target, trig_arg);
                        let sp1 = self.register_sub(&vs[1], rule.target, trig_arg);
                        self.sig_subs_raw.push(((SUB_HEX2 << 30) | sp0, sp1));
                    }
                }
                ParsedSub::Pcre { trig_code, pat, flags, off, .. } => {
                    let pid = self.push_pcre(trig_code, pat, *flags, *off);
                    self.sig_subs_raw.push(((SUB_PCRE << 30) | pid, 0));
                }
                ParsedSub::ByteCmp { .. } => {}
            }
        }
        Ok(())
    }

    /// Import flat threat-intel hash feeds (`.sha256`, `.md5`, `.sha1`, `.txt`, `.csv` — e.g. MalwareBazaar).
    fn add_hash_feed_line(&mut self, line: &str, source: &str) {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with("\"first_seen") || l.starts_with("sha256") {
            return;
        }
        // Supports: `<hash>`, `<hash> <name>`, `<hash>,<name>`, or MalwareBazaar CSV (`"date","sha256","md5","sha1",...,"sig"`)
        let cols: Vec<&str> = if l.contains(',') {
            l.split(',').map(|c| c.trim().trim_matches('"')).collect()
        } else {
            l.split_whitespace().collect()
        };
        for (idx, col) in cols.iter().enumerate() {
            if matches!(col.len(), 32 | 40 | 64) && col.bytes().all(|b| b.is_ascii_hexdigit()) {
                let sig_label = if cols.len() >= 9 && !cols[8].is_empty() && !cols[8].eq_ignore_ascii_case("n/a") {
                    Some(cols[8])
                } else {
                    cols.get(idx + 1)
                        .copied()
                        .filter(|s| !s.is_empty() && !matches!(s.len(), 32 | 40 | 64))
                };
                let name = sig_label
                    .map(|s| format!("Feed.{source}.{s}"))
                    .unwrap_or_else(|| format!("Feed.{source}.{}", &col[..12]));
                self.add_hash(HK_FILE, col, "*", &name, "threat-intel hash feed");
                return;
            }
        }
    }

    fn member_stream(&mut self, name: &str, reader: &mut dyn BufRead, pass: u8) -> Result<()> {
        let ext = Path::new(name).extension().and_then(|e| e.to_str()).unwrap_or("").to_string();
        if pass == 0 {
            if matches!(ext.as_str(), "ign" | "ign2") {
                let mut line_buf = Vec::new();
                while reader.read_until(b'\n', &mut line_buf)? > 0 {
                    let s = String::from_utf8_lossy(&line_buf);
                    let l = s.trim_end_matches(['\r', '\n']);
                    if !l.is_empty() && !l.starts_with('#') {
                        if ext == "ign2" {
                            self.add_ignore(l.split(':').next().unwrap_or(""));
                        } else if let Some(n) = l.split(':').nth(2) {
                            self.add_ignore(n);
                        }
                    }
                    line_buf.clear();
                }
            }
            return Ok(());
        }
        let is_pua = matches!(ext.as_str(), "hdu" | "hsu" | "mdu" | "msu" | "ndu" | "ldu");
        if is_pua && !self.opts.include_pua {
            self.stats.skip(format!("PUA database .{ext} (pass --include-pua to load)"));
            return Ok(());
        }
        match ext.as_str() {
            "hdb" | "hsb" | "hdu" | "hsu" | "mdb" | "msb" | "mdu" | "msu" | "fp" | "sfp" | "ndb" | "ndu" | "ldb" | "ldu" | "idb" | "cdb" => {
                let mut line_buf = Vec::new();
                while reader.read_until(b'\n', &mut line_buf)? > 0 {
                    let s = String::from_utf8_lossy(&line_buf);
                    let l = s.trim_end_matches(['\r', '\n']);
                    if !l.is_empty() && !l.starts_with('#') {
                        match ext.as_str() {
                            "hdb" | "hsb" | "hdu" | "hsu" => {
                                let f: Vec<&str> = l.split(':').collect();
                                if f.len() >= 3 { self.add_hash(HK_FILE, f[0], f[1], f[2], "file hash (hdb/hsb)"); }
                                else { self.stats.skip("hdb/hsb: malformed"); }
                            }
                            "mdb" | "msb" | "mdu" | "msu" => {
                                let f: Vec<&str> = l.split(':').collect();
                                if f.len() >= 3 { self.add_hash(HK_PESECT, f[1], f[0], f[2], "PE section hash (mdb/msb)"); }
                                else { self.stats.skip("mdb/msb: malformed"); }
                            }
                            "fp" | "sfp" => {
                                let f: Vec<&str> = l.split(':').collect();
                                if f.len() >= 2 { self.add_hash(HK_FP, f[0], f[1], "", "allow-list hash (fp/sfp)"); }
                            }
                            "ndb" | "ndu" => match self.add_ndb(l) {
                                Ok(()) => self.stats.ok("body signature (ndb)"),
                                Err(e) => self.stats.skip(format!("ndb: {e}")),
                            },
                            "ldb" | "ldu" => match self.add_ldb(l) {
                                Ok(()) => self.stats.ok("logical signature (ldb)"),
                                Err(e) => self.stats.skip(format!("ldb: {e}")),
                            },
                            "idb" => self.add_idb(l),
                            "cdb" => self.add_cdb(l),
                            _ => {}
                        }
                    }
                    line_buf.clear();
                }
            }
            "yar" | "yara" => {
                let mut src = String::new();
                reader.read_to_string(&mut src)?;
                let (rules, skipped) = yara::parse_yara_file(&src);
                for _ in 0..skipped { self.stats.skip("yara: unsupported syntax"); }
                for r in rules {
                    match self.add_yara_rule(r) {
                        Ok(()) => self.stats.ok("YARA rule (yar)"),
                        Err(e) => self.stats.skip(format!("yara: {e}")),
                    }
                }
            }
            "sha256" | "md5" | "sha1" | "csv" | "txt" => {
                let stem = Path::new(name).file_stem().and_then(|s| s.to_str()).unwrap_or("feed").to_string();
                let mut line_buf = Vec::new();
                while reader.read_until(b'\n', &mut line_buf)? > 0 {
                    let s = String::from_utf8_lossy(&line_buf);
                    self.add_hash_feed_line(&s, &stem);
                    line_buf.clear();
                }
            }
            "ign" | "ign2" | "info" | "cfg" | "COPYING" | "" => {}
            other => self.stats.skip(format!("unsupported database .{other}")),
        }
        Ok(())
    }

    fn load_path(&mut self, p: &Path, pass: u8) -> Result<()> {
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        match ext {
            "cvd" | "cld" => {
                if p.file_stem().is_some_and(|s| s == "bytecode") {
                    if pass == 1 { self.stats.skip("bytecode database (not supported)"); }
                    return Ok(());
                }
                let info = cvd::read_container_stream(p, pass == 1, &mut |name, r| self.member_stream(name, r, pass))?;
                if pass == 1 { self.infos.push(info); }
            }
            "cud" | "sign" | "dat" => {}
            _ => {
                let f = std::fs::File::open(p)?;
                let mut br = BufReader::with_capacity(64 << 10, f);
                let name = p.file_name().unwrap().to_string_lossy().to_string();
                self.member_stream(&name, &mut br, pass)?;
            }
        }
        Ok(())
    }

    fn choose_anchors(&self) -> Vec<Anchor> {
        let prog = |s: &SubInfo| &self.progs[s.prog_off as usize..(s.prog_off + s.prog_len) as usize];
        let best_width_cands = |evs: &[EV]| -> (Vec<(u16, u16, u32)>, usize) {
            for w in [4usize, 3, 2, 1] {
                let c = pattern::anchor_windows(evs, w);
                if !c.is_empty() { return (c, w); }
            }
            (Vec::new(), 0)
        };
        let mut freq: HashMap<(u8, u32), u32> = HashMap::new();
        let mut evs_buf = Vec::new();
        for s in &self.subs {
            if !s.indexed { continue; }
            pattern::decode_into(prog(s), &mut evs_buf);
            let (cands, _) = best_width_cands(&evs_buf);
            let mut seen = HashSet::new();
            for (_, _, k) in cands {
                if seen.insert(k) { *freq.entry((s.target, k)).or_default() += 1; }
            }
        }
        self.subs
            .iter()
            .map(|s| {
                let evs = pattern::decode(prog(s));
                let (mut cands, width) = best_width_cands(&evs);
                if width == 0 {
                    return Anchor { elem: 0, byte: 0, len: 0, key: 0, conf_rel: 0, conf_val: 0, conf_mask: 0, max_anchor_end: None };
                }
                // For narrow fixed-offset indexed signatures (e.g. `0:wget -O*/tmp/...`), always prefer an
                // anchor within the bounded prefix before any unbounded `*` so it goes into `SEC_FIXED`
                // instead of scanning the entire file on a common post-wildcard token.
                if s.indexed && matches!(s.off.kind, OFF_ABS | OFF_EOF | OFF_EP | OFF_SEC | OFF_SL) && s.off.b <= 4096 {
                    let bounded: Vec<_> = cands
                        .iter()
                        .copied()
                        .filter(|&(el, by, _)| max_dist_to_anchor_end(&evs, el as usize, by as usize, width).is_some())
                        .collect();
                    if !bounded.is_empty() {
                        cands = bounded;
                    }
                }
                let (elem, byte, key) = if s.indexed {
                    cands
                        .into_iter()
                        .max_by_key(|&(_, _, k)| {
                            let f = freq.get(&(s.target, k)).copied().unwrap_or(1);
                            (window_rarity(k, width), std::cmp::Reverse(f.min(64)))
                        })
                        .unwrap()
                } else {
                    cands.into_iter().max_by_key(|&(_, _, k)| window_rarity(k, width)).unwrap()
                };
                let (conf_rel, conf_val, conf_mask) = if s.indexed {
                    let (r, v, m, _) = confirmation(&evs, elem as usize, byte as usize, width);
                    (r, v, m)
                } else {
                    (0, 0, 0)
                };
                let max_anchor_end = if s.indexed { max_dist_to_anchor_end(&evs, elem as usize, byte as usize, width) } else { None };
                Anchor { elem, byte, len: width as u8, key, conf_rel, conf_val, conf_mask, max_anchor_end }
            })
            .collect()
    }

    /// Stream sections directly to the temporary output file and free each memory
    /// buffer immediately after writing to keep peak compiler RAM low!
    fn write(mut self, out: &Path) -> Result<()> {
        self.sub_buckets = HashMap::new();
        self.ignore = HashSet::new();
        self.ignore_patterns = Vec::new();

        // Reserve space for directory header at offset 0 (max MAX_SECTION entries)
        let tmp: PathBuf = out.with_extension("tmp");
        let dir_reserve = (16 + MAX_SECTION * 24 + 7) & !7;
        let mut f = std::io::BufWriter::with_capacity(256 << 10, std::fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?);
        f.write_all(&vec![0u8; dir_reserve])?;
        let mut cur_off = dir_reserve as u64;
        let mut dir_entries: Vec<(u32, u64, u64)> = Vec::new();

        let mut emit_section = |id: u32, data: &[u8]| -> Result<()> {
            if data.is_empty() { return Ok(()); }
            let start = cur_off;
            f.write_all(data)?;
            let pad = (8 - data.len() % 8) % 8;
            if pad > 0 { f.write_all(&[0u8; 8][..pad])?; }
            cur_off += (data.len() + pad) as u64;
            dir_entries.push((id, start, data.len() as u64));
            Ok(())
        };

        // 1. Write & immediately drop large standalone sections FIRST to slash peak RAM!
        let mut meta = String::new();
        for i in &self.infos { meta.push_str(&format!("{}:{}:{}\n", i.name, i.version, i.date)); }
        emit_section(SEC_META, meta.as_bytes())?;
        drop(meta);

        let names_buf = std::mem::take(&mut self.names);
        emit_section(SEC_NAMES, &names_buf)?;
        drop(names_buf);

        for (i, hv) in std::mem::take(&mut self.hashes).into_iter().enumerate() {
            if let Some(b) = build_hash_section(hv) {
                emit_section(SEC_HASH + i as u32, &b)?;
            }
        }
        emit_section(SEC_SIGS, &std::mem::take(&mut self.sigs))?;
        emit_section(SEC_CONS, &std::mem::take(&mut self.cons))?;
        emit_section(SEC_EXPRS, &std::mem::take(&mut self.exprs))?;
        emit_section(SEC_PCRES, &std::mem::take(&mut self.pcres))?;
        emit_section(SEC_PCRE_DATA, &std::mem::take(&mut self.pcre_data))?;
        emit_section(SEC_BYTECMP, &std::mem::take(&mut self.bytecmps))?;
        emit_section(SEC_ICONS, &std::mem::take(&mut self.icons))?;
        emit_section(SEC_CDB, &std::mem::take(&mut self.cdb_recs))?;
        emit_section(SEC_CDB_DATA, &std::mem::take(&mut self.cdb_data))?;

        // Fuzzy image hashes (sorted by 64-bit hash)
        let mut fimgs = std::mem::take(&mut self.fuzzy_imgs);
        if !fimgs.is_empty() {
            fimgs.sort_unstable();
            let mut b = Vec::with_capacity(fimgs.len() * 16);
            for (h, sid) in &fimgs {
                b.extend_from_slice(&h.to_le_bytes());
                b.extend_from_slice(&sid.to_le_bytes());
                b.extend_from_slice(&0u32.to_le_bytes());
            }
            emit_section(SEC_FUZZY_IMG, &b)?;
        }
        let nfuzzy = fimgs.len();
        drop(fimgs);

        let fls = std::mem::take(&mut self.fallback_ldbs);
        if !fls.is_empty() {
            let mut b = Vec::with_capacity(fls.len() * 8);
            for (t, sid) in &fls {
                b.extend_from_slice(&t.to_le_bytes());
                b.extend_from_slice(&sid.to_le_bytes());
            }
            emit_section(SEC_FALLBACK_LDB, &b)?;
        }
        let nfallback = fls.len();
        drop(fls);

        // 2. Reorder SubPats by `(indexed desc, target asc)` & pack `progs`
        let nsubs = self.subs.len();
        let mut order: Vec<usize> = (0..nsubs).collect();
        order.sort_by_key(|&i| (!self.subs[i].indexed, self.subs[i].target));
        let mut old_to_new = vec![0u32; nsubs];
        for (new_id, &old_id) in order.iter().enumerate() { old_to_new[old_id] = new_id as u32; }
        let old_subs = std::mem::take(&mut self.subs);
        let old_progs = std::mem::take(&mut self.progs);
        let mut new_subs = Vec::with_capacity(nsubs);
        let mut new_progs = Vec::with_capacity(old_progs.len());
        let mut slots: Vec<Option<SubInfo>> = old_subs.into_iter().map(Some).collect();
        for old_id in order {
            let mut s = slots[old_id].take().unwrap();
            let po = new_progs.len() as u32;
            new_progs.extend_from_slice(&old_progs[s.prog_off as usize..(s.prog_off + s.prog_len) as usize]);
            s.prog_off = po;
            new_subs.push(s);
        }
        drop(old_progs);
        self.subs = new_subs;
        self.progs = new_progs;

        // Remap and stream SEC_SIG_SUBS immediately
        let mut sig_subs = Vec::with_capacity(self.sig_subs_raw.len() * 8);
        for (w0, w1) in std::mem::take(&mut self.sig_subs_raw) {
            let tag = w0 >> 30;
            let id0 = w0 & 0x3FFF_FFFF;
            match tag {
                SUB_HEX1 => {
                    let nw0 = (SUB_HEX1 << 30) | old_to_new[id0 as usize];
                    sig_subs.extend_from_slice(&nw0.to_le_bytes());
                    sig_subs.extend_from_slice(&0u32.to_le_bytes());
                }
                SUB_HEX2 => {
                    let nw0 = (SUB_HEX2 << 30) | old_to_new[id0 as usize];
                    let nw1 = old_to_new[w1 as usize];
                    sig_subs.extend_from_slice(&nw0.to_le_bytes());
                    sig_subs.extend_from_slice(&nw1.to_le_bytes());
                }
                _ => {
                    sig_subs.extend_from_slice(&w0.to_le_bytes());
                    sig_subs.extend_from_slice(&w1.to_le_bytes());
                }
            }
        }
        drop(old_to_new);
        emit_section(SEC_SIG_SUBS, &sig_subs)?;
        drop(sig_subs);

        // 3. Choose anchors, stream SUBPATS / REFS / PROGS, then stream anchor tables
        let anchors = self.choose_anchors();
        let mut subrecs = Vec::with_capacity(self.subs.len() * SUBPAT_SIZE);
        let mut refs: Vec<u8> = Vec::new();
        let mut anchor4_tables: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();
        let mut short_tables: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();
        let mut fixed_regions: BTreeMap<u32, BTreeMap<(u8, u8), (i32, i32)>> = BTreeMap::new();
        let mut fixed_a4: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();
        let mut fixed_short: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();

        let mut indexed_cnt = 0usize;
        let mut fixed_cnt = 0usize;
        for (rec_id, (s, a)) in self.subs.iter().zip(&anchors).enumerate() {
            let rec_id = rec_id as u32;
            let refs_off = (refs.len() / 4) as u32;
            let nrefs = s.refs.len() as u32;
            for &r in &s.refs { refs.extend_from_slice(&r.to_le_bytes()); }
            subrecs.extend_from_slice(&s.prog_off.to_le_bytes());
            subrecs.extend_from_slice(&s.prog_len.to_le_bytes());
            subrecs.extend_from_slice(&refs_off.to_le_bytes());
            subrecs.extend_from_slice(&nrefs.to_le_bytes());
            subrecs.extend_from_slice(&s.off.a.to_le_bytes());
            subrecs.extend_from_slice(&s.off.b.to_le_bytes());
            subrecs.extend_from_slice(&a.elem.to_le_bytes());
            subrecs.extend_from_slice(&a.byte.to_le_bytes());
            subrecs.push(s.off.kind);
            subrecs.push(s.off.sec);
            subrecs.push(s.flags);
            subrecs.push(a.len);
            if s.indexed {
                indexed_cnt += 1;
                let nocase = s.flags & SP_NOCASE != 0;
                let nc_bit = if nocase { ENT_NOCASE_BIT } else { 0 };
                let ent_meta = rec_id | nc_bit | ((a.conf_rel as u8 as u32) << 24);
                let keys = if nocase { expand_case_keys(a.key, a.len as usize) } else { vec![a.key] };
                let is_fixed = matches!(s.off.kind, OFF_ABS | OFF_EOF | OFF_EP | OFF_SEC | OFF_SL)
                    && s.off.b <= 256
                    && a.max_anchor_end.is_some();
                let tgt = s.target as u32;
                if is_fixed {
                    fixed_cnt += 1;
                    let max_end = a.max_anchor_end.unwrap() as i32;
                    let (lo_d, hi_d) = if s.off.kind == OFF_EOF {
                        (-s.off.a, -s.off.a + s.off.b as i32 + max_end)
                    } else {
                        (s.off.a, s.off.a + s.off.b as i32 + max_end)
                    };
                    let reg = fixed_regions.entry(tgt).or_default().entry((s.off.kind, s.off.sec)).or_insert((lo_d, hi_d));
                    reg.0 = reg.0.min(lo_d);
                    reg.1 = reg.1.max(hi_d);
                    for k in keys {
                        if a.len == 4 { fixed_a4.entry(tgt).or_default().push([k, ent_meta, a.conf_val, a.conf_mask]); }
                        else {
                            let ek = if a.len == 2 { k | SHORT_IS2_BIT } else { k };
                            fixed_short.entry(tgt).or_default().push([ek, ent_meta, a.conf_val, a.conf_mask]);
                        }
                    }
                } else {
                    for k in keys {
                        if a.len == 4 { anchor4_tables.entry(tgt).or_default().push([k, ent_meta, a.conf_val, a.conf_mask]); }
                        else {
                            let ek = if a.len == 2 { k | SHORT_IS2_BIT } else { k };
                            short_tables.entry(tgt).or_default().push([ek, ent_meta, a.conf_val, a.conf_mask]);
                        }
                    }
                }
            }
        }
        assert!(self.subs.len() < (1 << 23), "too many subpatterns for anchor table format");
        let nrefs = refs.len() / 4;
        self.subs = Vec::new();
        drop(anchors);

        emit_section(SEC_SUBPATS, &subrecs)?;
        drop(subrecs);
        emit_section(SEC_REFS, &refs)?;
        drop(refs);
        emit_section(SEC_PROGS, &std::mem::take(&mut self.progs))?;

        let mut table_stats = Vec::new();
        for (tgt, ents) in anchor4_tables {
            let n = ents.len();
            let b = build_anchor_section(ents);
            table_stats.push(format!("target {tgt} (4-byte full): {n} entries, {} KiB", b.len() / 1024));
            emit_section(SEC_ANCHOR + tgt, &b)?;
        }
        for (tgt, ents) in short_tables {
            let n = ents.len();
            let b = build_short_section(ents);
            table_stats.push(format!("target {tgt} (2/3-byte full): {n} entries, {} KiB", b.len() / 1024));
            emit_section(SEC_SHORT + tgt, &b)?;
        }
        for (tgt, regs) in fixed_regions {
            let a4_ents = fixed_a4.remove(&tgt).unwrap_or_default();
            let sh_ents = fixed_short.remove(&tgt).unwrap_or_default();
            let n_total = a4_ents.len() + sh_ents.len();
            let a4_sec = if a4_ents.is_empty() { Vec::new() } else { build_anchor_section(a4_ents) };
            let sh_sec = if sh_ents.is_empty() { Vec::new() } else { build_short_section(sh_ents) };
            let mut b = Vec::with_capacity(16 + regs.len() * 16 + a4_sec.len() + sh_sec.len() + 8);
            for x in [regs.len() as u32, a4_sec.len() as u32, sh_sec.len() as u32, 0] { b.extend_from_slice(&x.to_le_bytes()); }
            for ((kind, sec), (lo_d, hi_d)) in &regs {
                let tag = (*kind as u32) | ((*sec as u32) << 8);
                b.extend_from_slice(&tag.to_le_bytes());
                b.extend_from_slice(&lo_d.to_le_bytes());
                b.extend_from_slice(&hi_d.to_le_bytes());
                b.extend_from_slice(&0u32.to_le_bytes());
            }
            b.extend_from_slice(&a4_sec);
            while b.len() % 8 != 0 { b.push(0); }
            b.extend_from_slice(&sh_sec);
            table_stats.push(format!("target {tgt} (fixed-offset, {} regions): {n_total} entries, {} KiB", regs.len(), b.len() / 1024));
            emit_section(SEC_FIXED + tgt, &b)?;
        }

        // Write directory at offset 0 and sync
        f.flush()?;
        let mut file = f.into_inner()?;
        file.seek(SeekFrom::Start(0))?;
        let mut dir = Vec::with_capacity(dir_reserve);
        dir.extend_from_slice(MAGIC);
        dir.extend_from_slice(&(dir_entries.len() as u32).to_le_bytes());
        dir.extend_from_slice(&0u32.to_le_bytes());
        for (id, off, len) in &dir_entries {
            dir.extend_from_slice(&id.to_le_bytes());
            dir.extend_from_slice(&0u32.to_le_bytes());
            dir.extend_from_slice(&off.to_le_bytes());
            dir.extend_from_slice(&len.to_le_bytes());
        }
        file.write_all(&dir)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, out)?;

        let size = std::fs::metadata(out)?.len();
        eprintln!("Loaded:");
        for (k, v) in &self.stats.loaded { eprintln!("  {v:>9}  {k}"); }
        let total_skip: u64 = self.stats.skipped.values().sum();
        eprintln!("Skipped ({total_skip}):");
        let mut sk: Vec<_> = self.stats.skipped.iter().collect();
        sk.sort_by(|a, b| b.1.cmp(a.1));
        for (k, v) in sk { eprintln!("  {v:>9}  {k}"); }
        eprintln!(
            "Unique subpatterns: {nsubs} ({indexed_cnt} triggers: {} full + {fixed_cnt} fixed -> {nrefs} refs; {} PCREs, {nfuzzy} fuzzy_img, {} icons, {} cdbs, {nfallback} fallback LDBs, {} total sigs)",
            indexed_cnt - fixed_cnt, self.npcres, self.nicons, self.ncdbs, self.nsigs
        );
        for t in table_stats { eprintln!("  {t}"); }
        eprintln!("Wrote {} ({:.1} MiB)", out.display(), size as f64 / 1048576.0);
        Ok(())
    }
}

fn build_hash_section_typed<const N: usize>(mut ents: Vec<([u8; N], u32, u32)>) -> Option<Vec<u8>> {
    if ents.is_empty() { return None; }
    ents.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    ents.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    let wild = ents.iter().any(|e| e.1 == u32::MAX);
    let mut sizes: Vec<u32> = ents.iter().map(|e| e.1).filter(|&s| s != u32::MAX).collect();
    sizes.sort_unstable();
    sizes.dedup();
    let mut index = vec![0u32; 65537];
    for e in &ents { index[(((e.0[0] as usize) << 8) | e.0[1] as usize) + 1] += 1; }
    for j in 1..index.len() { index[j] += index[j - 1]; }
    let mut b = Vec::with_capacity(16 + sizes.len() * 4 + index.len() * 4 + ents.len() * (N + 8));
    for x in [ents.len() as u32, N as u32, wild as u32, sizes.len() as u32] { b.extend_from_slice(&x.to_le_bytes()); }
    for s in sizes { b.extend_from_slice(&s.to_le_bytes()); }
    for x in index { b.extend_from_slice(&x.to_le_bytes()); }
    for e in &ents {
        b.extend_from_slice(&e.0);
        b.extend_from_slice(&e.1.to_le_bytes());
        b.extend_from_slice(&e.2.to_le_bytes());
    }
    Some(b)
}

fn build_hash_section(hv: HashVec) -> Option<Vec<u8>> {
    match hv {
        HashVec::Md5(v) => build_hash_section_typed(v),
        HashVec::Sha1(v) => build_hash_section_typed(v),
        HashVec::Sha256(v) => build_hash_section_typed(v),
    }
}

#[allow(dead_code)]
pub fn compile(inputs: &[PathBuf], out: &Path) -> Result<()> {
    compile_with_opts(inputs, out, CompileOptions::default())
}

/// Write a valid empty `.scdb` v7 database (used to bootstrap `scour agent` before the first feed download).
pub fn write_empty_db(out: &Path) -> Result<()> {
    if let Some(parent) = out.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating DB directory {}", parent.display()))?;
    }
    Builder::new(CompileOptions::default()).write(out)
}

fn collect_input_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let mut dirs = Vec::new();
    let mut v: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if p.is_dir() {
            dirs.push(p);
        } else if p.is_file() {
            v.push(p);
        }
    }
    v.sort();
    dirs.sort();
    let stems_with_cld: HashSet<_> = v
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "cld"))
        .filter_map(|p| p.file_stem().map(|s| s.to_owned()))
        .collect();
    v.retain(|p| !(p.extension().is_some_and(|e| e == "cvd") && p.file_stem().is_some_and(|s| stems_with_cld.contains(s))));
    out.extend(v);
    for d in dirs {
        collect_input_files(&d, out)?;
    }
    Ok(())
}

pub fn compile_with_opts(inputs: &[PathBuf], out: &Path, opts: CompileOptions) -> Result<()> {
    let mut files: Vec<PathBuf> = Vec::new();
    for p in inputs {
        if p.is_dir() {
            collect_input_files(p, &mut files)?;
        } else {
            files.push(p.clone());
        }
    }
    if files.is_empty() { bail!("no database files found"); }
    let mut b = Builder::new(opts);
    for pass in 0..2 {
        for f in &files {
            b.load_path(f, pass).with_context(|| format!("loading {}", f.display()))?;
        }
    }
    b.write(out)
}
