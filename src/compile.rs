//! Compile ClamAV signature databases into a clamlite v5 database file.
//!
//! Optimizations:
//! - Trigger-only LDB indexing (~4.5x fewer anchors).
//! - 64-bit word-blocked 3-bit Bloom filter (~0.07% FPR, 45x fewer bucket probes).
//! - Folds nocase anchors directly into exact tables (zero nocase work in hot loop!).
//! - Separates narrow fixed-offset triggers (0, EP, EOF, S0..Sn, SL) into SEC_FIXED
//!   so they only scan ~1 KB of a file instead of polluting the full-file scan.
//! - Orders SubPat records by (indexed desc, target asc) for tight RSS & cache locality.

use crate::cvd;
use crate::db::*;
use crate::pattern::{self, Elem, EV};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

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
    /// Maximum distance from pattern start to anchor end (if bounded & <= 4096), else None.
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

/// Compute maximum byte offset of the end of the anchor relative to the start of the pattern.
/// Returns None if any unbounded skip or large skip sits before the anchor element.
fn max_dist_to_anchor_end(evs: &[EV], ae: usize, ab: usize, awidth: usize) -> Option<u32> {
    let mut max_d: u64 = 0;
    for e in &evs[..ae] {
        match e {
            EV::Bytes(v, _) => max_d += v.len() as u64,
            EV::Skip(_, hi) => {
                if *hi == pattern::UNBOUNDED {
                    return None;
                }
                max_d += *hi as u64;
            }
            EV::Alt(true, _) => max_d += 1,
            EV::Alt(false, alts) => {
                max_d += alts.iter().map(|(v, _)| v.len() as u64).max().unwrap_or(0);
            }
            EV::B | EV::L => {}
        }
        if max_d > 4096 {
            return None;
        }
    }
    max_d += (ab + awidth) as u64;
    if max_d <= 4096 {
        Some(max_d as u32)
    } else {
        None
    }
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
    // Constrain `r..r+4` strictly inside `[min_fixed..=max_fixed]` so a genuine
    // match at offset 0 or EOF can NEVER be rejected by bounds checks in probe_bucket!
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
                prev = None; // already checked by the anchor key itself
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

/// Expand a lowercase key of `width` (2, 3, or 4) bytes into all ASCII case variants (at most 16).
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
            for arr in &mut out {
                arr[i] = c;
            }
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
    stats: Stats,
    ignore: HashSet<String>,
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
    progs: Vec<u8>,
    sub_buckets: HashMap<u64, Vec<u32>>,
    subs: Vec<SubInfo>,
    hashes: Vec<HashVec>,
    infos: Vec<cvd::DbInfo>,
}

fn parse_offset(s: &str) -> Result<Offset> {
    let any = Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 };
    if s == "*" {
        return Ok(any);
    }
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
    if let Some(r) = main.strip_prefix("EOF-") {
        return Ok(Offset { kind: OFF_EOF, sec: 0, a: num(r)?, b: range });
    }
    if let Some(r) = main.strip_prefix("EP") {
        return Ok(Offset { kind: OFF_EP, sec: 0, a: signed(r)?, b: range });
    }
    if let Some(r) = main.strip_prefix("SL") {
        return Ok(Offset { kind: OFF_SL, sec: 0, a: signed(r)?, b: range });
    }
    if let Some(r) = main.strip_prefix("SE") {
        return Ok(Offset { kind: OFF_SE, sec: r.parse::<u8>().context("SE")?, a: 0, b: 0 });
    }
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
    let mut ep = ExprParser { s: s.as_bytes(), i: 0, max_sub: 0 };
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

struct Variant {
    elems: Vec<Elem>,
    off: Offset,
    flags: u8,
    /// Selectivity score for trigger selection:
    /// (not_magic_header: 0..=1, width: 0..=4, non_nocase: 0..=1, rarity + len_bonus)
    trig_score: (u8, u8, u8, u32),
}

enum ParsedSub {
    Hex(Vec<Variant>),
    Pcre { trig_ast: ExprAst, trig_code: Vec<u8>, pat: String, flags: u8, off: Offset },
}

fn variant_trigger_score(elems: &[Elem], off: Offset, flags: u8) -> (u8, u8, u8, u32) {
    let mut prog = Vec::new();
    pattern::serialize(elems, &mut prog);
    let evs = pattern::decode(&prog);
    let width = pattern::max_window_width(elems);
    if width < 2 {
        return (0, 0, 0, 0);
    }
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
    // Flag short file-header magic checks (e.g. `0:7f454c46`, `0:4d5a`, `0:504b0304`, `0:25504446`, `0:cffaedfe`)
    // so AND expressions NEVER trigger on universal file headers when a real payload branch exists!
    let not_magic_header = if off.kind == OFF_ABS && off.a <= 64 && total_exact <= 12 { 0 } else { 1 };
    let non_nocase = if flags & SP_NOCASE == 0 { 1 } else { 0 };
    (not_magic_header, width as u8, non_nocase, best_rarity + len_bonus)
}

fn parse_subsig(raw: &str, max_subs: usize) -> Result<ParsedSub> {
    if raw.starts_with("fuzzy_img#") {
        bail!("fuzzy image hash subsignature");
    }
    if raw.contains('$') && !raw.contains('/') {
        bail!("macro subsignature");
    }
    // PCRE subsignature: `[offset:]<trigger_expr>/<regex>/<flags>`
    if let Some(first_slash) = raw.find('/') {
        let last_slash = raw.rfind('/').unwrap();
        if last_slash <= first_slash {
            bail!("malformed pcre subsignature");
        }
        let prefix = &raw[..first_slash];
        let pat = &raw[first_slash + 1..last_slash];
        let flag_str = &raw[last_slash + 1..];
        let (off, trig_str) = match prefix.split_once(':') {
            Some((o, t)) => (parse_offset(o).context("pcre offset")?, t),
            None => (Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 }, prefix),
        };
        let (trig_ast, trig_max) = parse_expr(trig_str).context("pcre trigger expression")?;
        if trig_max > max_subs {
            bail!("pcre trigger references missing subsignature");
        }
        let mut flags = 0u8;
        for c in flag_str.bytes() {
            match c {
                b'i' => flags |= PCRE_I,
                b's' => flags |= PCRE_S,
                b'm' => flags |= PCRE_M,
                b'g' => flags |= PCRE_G,
                b'U' => flags |= PCRE_U,
                _ => bail!("unsupported pcre flag {:?}", c as char),
            }
        }
        build_pcre_regex(pat, flags).map_err(|_| anyhow::anyhow!("unsupported pcre feature"))?;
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
    if hex.bytes().next().is_some_and(|c| c.is_ascii_digit()) && hex.contains('(') && (hex.contains('#') || hex.contains(">>") || hex.contains("<<")) {
        bail!("byte-compare subsignature");
    }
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
    // Strongly prefer avoiding file-magic headers and 2-byte anchors (unless set explodes > 32 anchors)
    let hdr_ok = if total_anchors <= 32 { min_not_hdr } else { 0 };
    let width_ok = if total_anchors <= 32 { min_w } else { 0 };
    (hdr_ok, width_ok, std::cmp::Reverse(total_anchors), min_nc, min_r)
}

fn required_triggers(ast: &ExprAst, subs: &[ParsedSub], depth: u8) -> Option<Vec<usize>> {
    if depth > 16 { return None; }
    match ast {
        ExprAst::Sub(idx) => match subs.get(*idx)? {
            ParsedSub::Hex(vs) => {
                if vs.iter().all(|v| v.trig_score.1 >= 2) { Some(vec![*idx]) } else { None }
            }
            ParsedSub::Pcre { trig_ast, .. } => required_triggers(trig_ast, subs, depth + 1),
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
            for x in tb {
                if !ta.contains(&x) { ta.push(x); }
            }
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

/// Build a 64-bit word-blocked 3-bit Bloom filter anchor table (4-byte keys).
fn build_anchor_section(mut ents: Vec<[u32; 4]>) -> Vec<u8> {
    let n = ents.len();
    let ceil_log2 = |x: usize| usize::BITS - x.max(1).saturating_sub(1).leading_zeros();
    // Target ~1 key per 64-bit word (~64 bits/key -> ~0.07% FPR), clamped to [64 words (512B) .. 2^19 words (4 MiB)]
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
    for i in 1..starts.len() {
        starts[i] += starts[i - 1];
    }
    let mut b = Vec::with_capacity(16 + words.len() * 8 + starts.len() * 4 + n * 16);
    for x in [word_bits, bk_bits, n as u32, 0] {
        b.extend_from_slice(&x.to_le_bytes());
    }
    for w in words {
        b.extend_from_slice(&w.to_le_bytes());
    }
    for s in starts {
        b.extend_from_slice(&s.to_le_bytes());
    }
    for e in ents {
        for x in e {
            b.extend_from_slice(&x.to_le_bytes());
        }
    }
    b
}

/// Build a unified 2-byte + 3-byte short anchor table with a direct 8 KiB u16 bitmap.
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
    for i in 1..starts.len() {
        starts[i] += starts[i - 1];
    }
    let mut b = Vec::with_capacity(16 + 8192 + starts.len() * 4 + n * 16);
    for x in [16u32, bk_bits, n as u32, 0] {
        b.extend_from_slice(&x.to_le_bytes());
    }
    b.extend_from_slice(&bitmap);
    for s in starts {
        b.extend_from_slice(&s.to_le_bytes());
    }
    for e in ents {
        for x in e {
            b.extend_from_slice(&x.to_le_bytes());
        }
    }
    b
}

impl Builder {
    fn new() -> Self {
        Builder {
            stats: Stats::default(),
            ignore: HashSet::new(),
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
            progs: Vec::new(),
            sub_buckets: HashMap::new(),
            subs: Vec::new(),
            hashes: (0..9).map(|i| HashVec::new((i % 3) as u32)).collect(),
            infos: Vec::new(),
        }
    }

    fn add_name(&mut self, name: &str) -> u32 {
        let off = self.names.len() as u32;
        self.names.extend_from_slice(name.as_bytes());
        self.names.push(0);
        off
    }

    fn ignored(&self, name: &str) -> bool { self.ignore.contains(name) }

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

    fn push_sig(&mut self, name: &str, kind: u8, nsub: usize, expr: &[u8], cons: Option<[u32; 7]>, subs_off: u32) -> u32 {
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
        let f: Vec<&str> = line.split(';').collect();
        if f.len() < 4 { bail!("ldb: too few fields"); }
        let name = f[0];
        if self.ignored(name) { bail!("ignored by .ign/.ign2"); }
        let mut target: Option<u8> = None;
        let mut cons = [0, u32::MAX, 0, u32::MAX, 0, u32::MAX, CONT_NONE];
        let mut has_cons = false;
        for kv in f[1].split(',') {
            let (k, v) = kv.split_once(':').ok_or_else(|| anyhow::anyhow!("bad TDB"))?;
            match k {
                "Target" => target = Some(v.parse().context("Target")?),
                "Engine" => {}
                "FileSize" => { (cons[0], cons[1]) = parse_range(v)?; has_cons = true; }
                "EntryPoint" => { (cons[2], cons[3]) = parse_range(v)?; has_cons = true; }
                "NumberOfSections" => { (cons[4], cons[5]) = parse_range(v)?; has_cons = true; }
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
                        _ => bail!("container type {v} not supported"),
                    };
                    has_cons = true;
                }
                other => bail!("TDB key {other} not supported"),
            }
        }
        let target = target.ok_or_else(|| anyhow::anyhow!("ldb without Target"))?;
        if target > 12 { bail!("ldb: unknown target"); }
        let (ast, max_sub) = parse_expr(f[2])?;
        let subs_raw = &f[3..];
        if max_sub > subs_raw.len() || subs_raw.len() > 64 {
            bail!("expression references missing subsignature");
        }
        let mut parsed_subs = Vec::with_capacity(subs_raw.len());
        for s in subs_raw {
            parsed_subs.push(parse_subsig(s, subs_raw.len())?);
        }
        let Some(triggers) = required_triggers(&ast, &parsed_subs, 0) else {
            bail!("no anchorable trigger subsignature");
        };
        let mut expr_code = Vec::new();
        ast.emit(&mut expr_code);

        let subs_off = self.sig_subs_raw.len() as u32;
        let id = self.push_sig(name, KIND_LDB, parsed_subs.len(), &expr_code, has_cons.then_some(cons), subs_off);

        for (idx, ps) in parsed_subs.iter().enumerate() {
            let is_trig = triggers.contains(&idx);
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
            }
        }
        Ok(())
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
                            self.ignore.insert(l.split(':').next().unwrap_or("").to_string());
                        } else if let Some(n) = l.split(':').nth(2) {
                            self.ignore.insert(n.to_string());
                        }
                    }
                    line_buf.clear();
                }
            }
            return Ok(());
        }
        match ext.as_str() {
            "hdb" | "hsb" | "mdb" | "msb" | "fp" | "sfp" | "ndb" | "ldb" => {
                let mut line_buf = Vec::new();
                while reader.read_until(b'\n', &mut line_buf)? > 0 {
                    let s = String::from_utf8_lossy(&line_buf);
                    let l = s.trim_end_matches(['\r', '\n']);
                    if !l.is_empty() && !l.starts_with('#') {
                        match ext.as_str() {
                            "hdb" | "hsb" => {
                                let f: Vec<&str> = l.split(':').collect();
                                if f.len() >= 3 { self.add_hash(HK_FILE, f[0], f[1], f[2], "file hash (hdb/hsb)"); }
                                else { self.stats.skip("hdb/hsb: malformed"); }
                            }
                            "mdb" | "msb" => {
                                let f: Vec<&str> = l.split(':').collect();
                                if f.len() >= 3 { self.add_hash(HK_PESECT, f[1], f[0], f[2], "PE section hash (mdb/msb)"); }
                                else { self.stats.skip("mdb/msb: malformed"); }
                            }
                            "fp" | "sfp" => {
                                let f: Vec<&str> = l.split(':').collect();
                                if f.len() >= 2 { self.add_hash(HK_FP, f[0], f[1], "", "allow-list hash (fp/sfp)"); }
                            }
                            "ndb" => match self.add_ndb(l) {
                                Ok(()) => self.stats.ok("body signature (ndb)"),
                                Err(e) => self.stats.skip(format!("ndb: {e}")),
                            },
                            "ldb" => match self.add_ldb(l) {
                                Ok(()) => self.stats.ok("logical signature (ldb)"),
                                Err(e) => self.stats.skip(format!("ldb: {e}")),
                            },
                            _ => {}
                        }
                    }
                    line_buf.clear();
                }
            }
            "ign" | "ign2" | "info" | "cfg" | "COPYING" | "" => {}
            "hdu" | "hsu" | "mdu" | "msu" | "ndu" | "ldu" => self.stats.skip(format!("PUA database .{ext} (not loaded)")),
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
                if seen.insert(k) {
                    *freq.entry((s.target, k)).or_default() += 1;
                }
            }
        }

        self.subs
            .iter()
            .map(|s| {
                let evs = pattern::decode(prog(s));
                let (cands, width) = best_width_cands(&evs);
                if width == 0 {
                    return Anchor { elem: 0, byte: 0, len: 0, key: 0, conf_rel: 0, conf_val: 0, conf_mask: 0, max_anchor_end: None };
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
                let max_anchor_end = if s.indexed {
                    max_dist_to_anchor_end(&evs, elem as usize, byte as usize, width)
                } else {
                    None
                };
                Anchor { elem, byte, len: width as u8, key, conf_rel, conf_val, conf_mask, max_anchor_end }
            })
            .collect()
    }

    fn write(mut self, out: &Path) -> Result<()> {
        self.sub_buckets = HashMap::new();
        self.ignore = HashSet::new();

        // Reorder `self.subs` by `(indexed desc, target asc)` AND pack `self.progs` in the same order
        // so active targets sit contiguously on disk -> minimal RSS and superior cache locality!
        let nsubs = self.subs.len();
        let mut order: Vec<usize> = (0..nsubs).collect();
        order.sort_by_key(|&i| (!self.subs[i].indexed, self.subs[i].target));
        let mut old_to_new = vec![0u32; nsubs];
        for (new_id, &old_id) in order.iter().enumerate() {
            old_to_new[old_id] = new_id as u32;
        }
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

        // Remap `sig_subs_raw` to new subpat IDs and serialize SEC_SIG_SUBS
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

        let mut sections: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut meta = String::new();
        for i in &self.infos {
            meta.push_str(&format!("{}:{}:{}\n", i.name, i.version, i.date));
        }
        sections.push((SEC_META, meta.into_bytes()));

        let anchors = self.choose_anchors();
        let mut subrecs = Vec::with_capacity(self.subs.len() * SUBPAT_SIZE);
        let mut refs: Vec<u8> = Vec::new();
        // Per-target full-file anchor tables (nocase folded into exact!)
        let mut anchor4_tables: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();
        let mut short_tables: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();
        // Per-target fixed-offset tables: (regions_map, anchor4_ents, short_ents)
        let mut fixed_regions: BTreeMap<u32, BTreeMap<(u8, u8), (i32, i32)>> = BTreeMap::new();
        let mut fixed_a4: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();
        let mut fixed_short: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();

        let mut indexed_cnt = 0usize;
        let mut fixed_cnt = 0usize;
        for (rec_id, (s, a)) in self.subs.iter().zip(&anchors).enumerate() {
            let rec_id = rec_id as u32;
            let refs_off = (refs.len() / 4) as u32;
            let nrefs = s.refs.len() as u32;
            for &r in &s.refs {
                refs.extend_from_slice(&r.to_le_bytes());
            }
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

                // Check if this trigger qualifies as a narrow fixed-offset trigger!
                let is_fixed = matches!(s.off.kind, OFF_ABS | OFF_EOF | OFF_EP | OFF_SEC | OFF_SL)
                    && s.off.b <= 256
                    && a.max_anchor_end.is_some();

                let tgt = s.target as u32;
                if is_fixed {
                    fixed_cnt += 1;
                    let max_end = a.max_anchor_end.unwrap() as i32;
                    // For OFF_EOF, base is `len - off_a`, so anchor sits in `[len - off_a .. len - off_a + off_b + max_end]`.
                    // Store relative signed interval `(lo_delta, hi_delta)` relative to the anchor base!
                    let (lo_d, hi_d) = if s.off.kind == OFF_EOF {
                        (-s.off.a, -s.off.a + s.off.b as i32 + max_end)
                    } else {
                        (s.off.a, s.off.a + s.off.b as i32 + max_end)
                    };
                    let reg = fixed_regions.entry(tgt).or_default().entry((s.off.kind, s.off.sec)).or_insert((lo_d, hi_d));
                    reg.0 = reg.0.min(lo_d);
                    reg.1 = reg.1.max(hi_d);
                    for k in keys {
                        if a.len == 4 {
                            fixed_a4.entry(tgt).or_default().push([k, ent_meta, a.conf_val, a.conf_mask]);
                        } else {
                            let ek = if a.len == 2 { k | SHORT_IS2_BIT } else { k };
                            fixed_short.entry(tgt).or_default().push([ek, ent_meta, a.conf_val, a.conf_mask]);
                        }
                    }
                } else {
                    for k in keys {
                        if a.len == 4 {
                            anchor4_tables.entry(tgt).or_default().push([k, ent_meta, a.conf_val, a.conf_mask]);
                        } else {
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

        sections.push((SEC_SUBPATS, subrecs));
        sections.push((SEC_REFS, refs));
        sections.push((SEC_PROGS, std::mem::take(&mut self.progs)));
        sections.push((SEC_SIGS, std::mem::take(&mut self.sigs)));
        sections.push((SEC_CONS, std::mem::take(&mut self.cons)));
        sections.push((SEC_EXPRS, std::mem::take(&mut self.exprs)));
        sections.push((SEC_SIG_SUBS, sig_subs));
        sections.push((SEC_PCRES, std::mem::take(&mut self.pcres)));
        sections.push((SEC_PCRE_DATA, std::mem::take(&mut self.pcre_data)));

        let mut table_stats = Vec::new();
        for (tgt, ents) in anchor4_tables {
            let n = ents.len();
            let b = build_anchor_section(ents);
            table_stats.push(format!("target {tgt} (4-byte full): {n} entries, {} KiB", b.len() / 1024));
            sections.push((SEC_ANCHOR + tgt, b));
        }
        for (tgt, ents) in short_tables {
            let n = ents.len();
            let b = build_short_section(ents);
            table_stats.push(format!("target {tgt} (2/3-byte full): {n} entries, {} KiB", b.len() / 1024));
            sections.push((SEC_SHORT + tgt, b));
        }
        for (tgt, regs) in fixed_regions {
            let a4_ents = fixed_a4.remove(&tgt).unwrap_or_default();
            let sh_ents = fixed_short.remove(&tgt).unwrap_or_default();
            let n_total = a4_ents.len() + sh_ents.len();
            let a4_sec = if a4_ents.is_empty() { Vec::new() } else { build_anchor_section(a4_ents) };
            let sh_sec = if sh_ents.is_empty() { Vec::new() } else { build_short_section(sh_ents) };
            let mut b = Vec::with_capacity(16 + regs.len() * 16 + a4_sec.len() + sh_sec.len() + 8);
            for x in [regs.len() as u32, a4_sec.len() as u32, sh_sec.len() as u32, 0] {
                b.extend_from_slice(&x.to_le_bytes());
            }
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
            sections.push((SEC_FIXED + tgt, b));
        }

        for (i, hv) in std::mem::take(&mut self.hashes).into_iter().enumerate() {
            if let Some(b) = build_hash_section(hv) {
                sections.push((SEC_HASH + i as u32, b));
            }
        }
        sections.push((SEC_NAMES, std::mem::take(&mut self.names)));

        let tmp: PathBuf = out.with_extension("tmp");
        {
            let mut f = std::io::BufWriter::new(std::fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?);
            let dir_len = 16 + sections.len() * 24;
            let mut off = (dir_len + 7) & !7;
            let mut dir = Vec::new();
            dir.extend_from_slice(MAGIC);
            dir.extend_from_slice(&(sections.len() as u32).to_le_bytes());
            dir.extend_from_slice(&0u32.to_le_bytes());
            for (id, data) in &sections {
                dir.extend_from_slice(&id.to_le_bytes());
                dir.extend_from_slice(&0u32.to_le_bytes());
                dir.extend_from_slice(&(off as u64).to_le_bytes());
                dir.extend_from_slice(&(data.len() as u64).to_le_bytes());
                off = (off + data.len() + 7) & !7;
            }
            dir.resize((dir_len + 7) & !7, 0);
            f.write_all(&dir)?;
            for (_, data) in &sections {
                f.write_all(data)?;
                let pad = (8 - data.len() % 8) % 8;
                f.write_all(&[0u8; 8][..pad])?;
            }
            f.flush()?;
            f.get_ref().sync_all()?;
        }
        std::fs::rename(&tmp, out)?;

        let size = std::fs::metadata(out)?.len();
        eprintln!("Loaded:");
        for (k, v) in &self.stats.loaded {
            eprintln!("  {v:>9}  {k}");
        }
        let total_skip: u64 = self.stats.skipped.values().sum();
        eprintln!("Skipped ({total_skip}):");
        let mut sk: Vec<_> = self.stats.skipped.iter().collect();
        sk.sort_by(|a, b| b.1.cmp(a.1));
        for (k, v) in sk {
            eprintln!("  {v:>9}  {k}");
        }
        eprintln!(
            "Unique subpatterns: {nsubs} ({indexed_cnt} indexed triggers: {} full-file + {fixed_cnt} fixed-offset -> {nrefs} refs, {} PCREs, {} total signatures)",
            indexed_cnt - fixed_cnt, self.npcres, self.nsigs
        );
        for t in table_stats {
            eprintln!("  {t}");
        }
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
    for e in &ents {
        index[(((e.0[0] as usize) << 8) | e.0[1] as usize) + 1] += 1;
    }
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

pub fn compile(inputs: &[PathBuf], out: &Path) -> Result<()> {
    let mut files: Vec<PathBuf> = Vec::new();
    for p in inputs {
        if p.is_dir() {
            let mut v: Vec<PathBuf> = std::fs::read_dir(p)?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file()).collect();
            v.sort();
            let stems_with_cld: HashSet<_> = v.iter().filter(|p| p.extension().is_some_and(|e| e == "cld")).filter_map(|p| p.file_stem().map(|s| s.to_owned())).collect();
            v.retain(|p| !(p.extension().is_some_and(|e| e == "cvd") && p.file_stem().is_some_and(|s| stems_with_cld.contains(s))));
            files.extend(v);
        } else {
            files.push(p.clone());
        }
    }
    if files.is_empty() { bail!("no database files found"); }
    let mut b = Builder::new();
    for pass in 0..2 {
        for f in &files {
            b.load_path(f, pass).with_context(|| format!("loading {}", f.display()))?;
        }
    }
    b.write(out)
}
