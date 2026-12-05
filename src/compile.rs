//! Compile ClamAV databases (.cvd/.cld/.ndb/.ldb/.hdb/.hsb/.mdb/.msb/.idb/...),
//! YARA rules (.yar/.yara), and threat-intel hash lists (.sha256/.md5/.csv)
//! into a scour `.scdb` v8 database file, streaming sections directly to disk.

use crate::cvd;
use crate::db::*;
use crate::filetype::Kind;
use crate::model;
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

/// Weights of the trigger cost estimate: positions scanned in a typical object, positions a
/// fixed-offset anchor is probed at per object (the clustered regions around the offsets), the
/// cost of evaluating a triggered logical signature in prefilter-candidate verifications, and
/// the cost every indexed pattern has even if it never occurs (table space, prefilter work).
const TYPICAL_OBJECT: f64 = 65536.0;
const FIXED_POSITIONS: f64 = 4096.0;
const EVAL_WEIGHT: f64 = 32.0;
const INDEX_COST: f64 = 1.0 / 1024.0;
/// Largest offset range (`b`) of a fixed-offset pattern indexed in the fixed-offset tables.
const FIXED_MAX_RANGE: u32 = 256;

fn is_fixed_offset(off: Offset) -> bool {
    matches!(off.kind, OFF_ABS | OFF_EOF | OFF_EP | OFF_SEC | OFF_SL) && off.b <= FIXED_MAX_RANGE
}

fn bits_prob(bits: u32) -> f64 {
    (-(bits as f64) / 8.0).exp2()
}

/// Anchor windows of the widest width available: (element, byte offset, key) and the width.
/// For YARA patterns (`no_runs`) a window of one byte repeated (`FF FF FF FF`, which images and
/// executables hold at very many offsets) is taken only when the pattern has no other window of
/// two bytes or more.
fn widest_windows(evs: &[EV], no_runs: bool) -> (Vec<(u16, u16, u32)>, usize) {
    if no_runs {
        let run = |k: u32, w: usize| k.to_le_bytes()[..w].iter().all(|&x| x == k as u8);
        for w in [4usize, 3, 2] {
            let c: Vec<_> = pattern::anchor_windows(evs, w).into_iter().filter(|&(_, _, k)| !run(k, w)).collect();
            if !c.is_empty() { return (c, w); }
        }
    }
    for w in [4usize, 3, 2, 1] {
        let c = pattern::anchor_windows(evs, w);
        if !c.is_empty() { return (c, w); }
    }
    (Vec::new(), 0)
}

/// An anchor window scored by `pick_anchor`: element, byte offset, key and cost in 1/8 bits.
type Window = (u16, u16, u32, u32);

/// The anchor of a pattern: the window of the widest width that is least frequent in clean data
/// of the target (`classes`), ties broken by `shared` (how many indexed patterns use the key;
/// fewer is better). An indexed fixed-offset pattern (`fixed`) keeps a window before any
/// unbounded gap, which puts it in the fixed-offset tables, unless a window after the gap
/// would give fewer expected candidates over a whole object.
/// Returns the window and the width.
fn pick_anchor(evs: &[EV], target: u8, nocase: bool, fixed: bool, shared: impl Fn(u32) -> u32) -> Option<(Window, usize)> {
    let classes = model::target_classes(target);
    let (cands, width) = widest_windows(evs, target as u32 == TARGET_YARA);
    if width == 0 { return None; }
    let scored: Vec<Window> =
        cands.into_iter().map(|(e, b, k)| (e, b, k, model::window_bits(classes, &k.to_le_bytes()[..width], nocase))).collect();
    let bounded = |&&(e, b, _, _): &&Window| max_dist_to_anchor_end(evs, e as usize, b as usize, width).is_some();
    // the rarest of the windows `keep` accepts, then the least shared, then the last
    let best = |keep: &dyn Fn(&&Window) -> bool| {
        let top = scored.iter().filter(keep).map(|x| x.3).max()?;
        scored.iter().filter(keep).filter(|x| x.3 == top).max_by_key(|x| std::cmp::Reverse(shared(x.2).min(64))).copied()
    };
    let any = best(&|_| true)?;
    // Candidates per object: positions probed times the window probability, in 1/8 bits.
    let fixed_gain = (8.0 * (TYPICAL_OBJECT / FIXED_POSITIONS).log2()) as u32;
    if fixed && let Some(b) = best(&bounded).filter(|b| b.3 + fixed_gain >= any.3) {
        return Some((b, width));
    }
    Some((any, width))
}

/// Estimates for the whole pattern from its literal runs (nibble-masked bytes count 4 bits,
/// gaps and alternatives nothing): the cost (1/8 bits) of it matching at a position, and the
/// cost of the share of objects containing all its runs of 4 bytes or more when every such run
/// is widespread (`model::spread_bits`; None otherwise or without such runs).
fn pattern_estimate(evs: &[EV], classes: u8, nocase: bool) -> (u32, Option<u32>) {
    struct Est {
        bits: u32,
        /// least widespread long run so far; None once one is not widespread
        spread: Option<u32>,
        long_runs: bool,
    }
    let mut est = Est { bits: 0, spread: Some(0), long_runs: false };
    let flush = |run: &mut Vec<u8>, est: &mut Est| {
        if run.is_empty() { return; }
        let r = &run[..run.len().min(64)];
        if est.bits < model::MAX_COST {
            est.bits = (est.bits + model::window_bits(classes, r, nocase)).min(model::MAX_COST);
        }
        if r.len() >= 4 {
            est.long_runs = true;
            if let Some(s) = est.spread {
                est.spread = model::spread_bits(classes, r, nocase).map(|x| x.max(s));
            }
        }
        run.clear();
    };
    let mut run: Vec<u8> = Vec::new();
    for e in evs {
        if let EV::Bytes(v, m) = e {
            for (j, &x) in v.iter().enumerate() {
                match m.map_or(0xFF, |m| m[j]) {
                    0xFF => run.push(x),
                    0 => flush(&mut run, &mut est),
                    _ => {
                        flush(&mut run, &mut est);
                        est.bits = (est.bits + 32).min(model::MAX_COST);
                    }
                }
            }
        } else {
            flush(&mut run, &mut est);
        }
    }
    flush(&mut run, &mut est);
    (est.bits, est.spread.filter(|_| est.long_runs))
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

fn confirmation(evs: &[EV], ae: usize, ab: usize, awidth: usize, classes: u8) -> (i8, u32, u32, i64) {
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
    let (uni, bi) = model::byte_costs(classes);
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
                    score += match m {
                        0xFF => prev.map_or(uni[v as usize], |p| bi[((p as usize) << 8) | v as usize]) as i64,
                        0 => 0,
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
    /// Subpattern ids of `SUB_HEXN` entries (YARA `xor` strings).
    sub_lists: Vec<u32>,
    fuzzy_imgs: Vec<(u64, u32)>,
    icons: Vec<u8>,
    nicons: u32,
    fallback_ldbs: Vec<(u32, u32)>,
    cdb_recs: Vec<u8>,
    cdb_data: Vec<u8>,
    /// Phishing check entries (`.pdb` / `.wdb`), as stored in [`SEC_PHISH`].
    phish: Vec<u8>,
    /// accepted `.ftm` file type rules as `filetype::TypeRule` lines
    file_types: String,
    ncdbs: u32,
    progs: Vec<u8>,
    sub_buckets: HashMap<u64, Vec<u32>>,
    subs: Vec<SubInfo>,
    hashes: Vec<HashVec>,
    infos: Vec<cvd::DbInfo>,
    /// Content identifier written as `SEC_DB_ID` (a full database compiled from files).
    db_id: Option<[u8; 32]>,
    /// Building a delta database: what the previous inputs held.
    delta: Option<DeltaSelect>,
}

/// The inputs a delta database leaves out: detection lines and YARA files already in the
/// previous inputs; and the identifiers it records.
struct DeltaSelect {
    old: std::sync::Arc<crate::delta::InputIndex>,
    to: [u8; 32],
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
    fn binary(op: u8, l: ExprAst, r: ExprAst) -> ExprAst {
        if op == b'&' { ExprAst::And(Box::new(l), Box::new(r)) } else { ExprAst::Or(Box::new(l), Box::new(r)) }
    }
    /// `a`, `[(&, b), (|, c)]` as `a&(b|c)`.
    fn right_chain(first: ExprAst, rest: Vec<(u8, ExprAst)>) -> ExprAst {
        let mut it = rest.into_iter().rev();
        let Some((mut op, mut acc)) = it.next() else { return first };
        for (prev, node) in it {
            acc = ExprAst::binary(op, node, acc);
            op = prev;
        }
        ExprAst::binary(op, first, acc)
    }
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

/// Limits for one logical expression (the official databases use at most 187 bytes, 63
/// operators and 3 parenthesis levels).
const EXPR_MAX_LEN: usize = 8192;
const EXPR_MAX_OPS: usize = 1024;
const EXPR_MAX_DEPTH: usize = 64;

/// What clamscan accepts as a count condition after an operand.
#[derive(Clone, Copy)]
enum CondRule {
    /// After a subsignature number: only the last `=`, `<` or `>` and the digits right after it
    /// count, other characters are ignored (`0==2` acts as `0=2`, `0<>2` as `0>2`, `0=2,&1` as
    /// `0=2&1`, `0:0` as `0`); a parenthesis is refused.
    Lenient,
    /// After a group with an operator: `=X`, `<X` or `>X`, optionally followed by `,` or `,Y`.
    Strict,
    /// After a group without an operator, like `(0)>1` or `((0|1))>0,2`: refused.
    Refused,
}

/// Reads a logical expression with the grouping clamscan shows: `&` and `|` bind equally and a
/// chain of them groups from the right (`0&1|2` acts as `0&(1|2)`), except directly inside
/// parentheses, where the chain's last operator joins everything before it with its last operand
/// (`(0&1|2)` acts as `(0&1)|2`, `(0|1&2|3)` as `(0|(1&2))|3`).
struct ExprParser<'a> {
    s: &'a [u8],
    i: usize,
    max_sub: usize,
    ops: usize,
}

impl ExprParser<'_> {
    fn peek(&self) -> Option<u8> { self.s.get(self.i).copied() }
    fn num<T: std::str::FromStr>(&mut self, missing: &'static str) -> Result<T>
    where
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let st = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) { self.i += 1; }
        if st == self.i { bail!(missing); }
        Ok(std::str::from_utf8(&self.s[st..self.i])?.parse()?)
    }
    /// An operand ends at an operator, a closing parenthesis or the end.
    fn at_operand_end(&self) -> bool { matches!(self.peek(), None | Some(b'&' | b'|' | b')')) }
    /// The first operand of a chain and the others with the operator before each.
    fn chain(&mut self, depth: usize) -> Result<(ExprAst, Vec<(u8, ExprAst)>)> {
        let first = self.cmp(depth)?;
        let mut rest = Vec::new();
        while let Some(op @ (b'&' | b'|')) = self.peek() {
            self.ops += 1;
            if self.ops > EXPR_MAX_OPS { bail!("expression too long"); }
            self.i += 1;
            rest.push((op, self.cmp(depth)?));
        }
        Ok((first, rest))
    }
    fn cmp(&mut self, depth: usize) -> Result<ExprAst> {
        let (node, rule) = self.primary(depth)?;
        if self.at_operand_end() { return Ok(node); }
        match rule {
            CondRule::Lenient => self.lenient_cond(node),
            CondRule::Strict => self.strict_cond(node),
            CondRule::Refused => bail!("count condition on a group without an operator"),
        }
    }
    fn primary(&mut self, depth: usize) -> Result<(ExprAst, CondRule)> {
        if self.peek() != Some(b'(') {
            let n: usize = self.num("expected number in expression")?;
            if n >= 64 { bail!("subsignature index too large"); }
            self.max_sub = self.max_sub.max(n + 1);
            return Ok((ExprAst::Sub(n), CondRule::Lenient));
        }
        if depth >= EXPR_MAX_DEPTH { bail!("expression nested too deeply"); }
        self.i += 1;
        let (first, mut rest) = self.chain(depth + 1)?;
        if self.peek() != Some(b')') { bail!("unbalanced parentheses"); }
        self.i += 1;
        Ok(match rest.pop() {
            None => (first, CondRule::Refused),
            Some((op, last)) => (ExprAst::binary(op, ExprAst::right_chain(first, rest), last), CondRule::Strict),
        })
    }
    fn lenient_cond(&mut self, node: ExprAst) -> Result<ExprAst> {
        let s = self.s;
        let st = self.i;
        while !self.at_operand_end() {
            if self.peek() == Some(b'(') { bail!("trailing characters in expression"); }
            self.i += 1;
        }
        let tail = &s[st..self.i];
        let Some(p) = tail.iter().rposition(|c| matches!(c, b'=' | b'<' | b'>')) else { return Ok(node) };
        let end = self.i;
        self.i = st + p + 1;
        let n = self.num("bad count condition")?;
        self.i = end;
        Ok(ExprAst::Cmp(Box::new(node), tail[p], n, u32::MAX))
    }
    fn strict_cond(&mut self, node: ExprAst) -> Result<ExprAst> {
        let Some(op @ (b'=' | b'>' | b'<')) = self.peek() else { bail!("trailing characters in expression") };
        self.i += 1;
        let n = self.num("bad count condition")?;
        let mut m = 0;
        if self.peek() == Some(b',') {
            self.i += 1;
            if self.peek().is_some_and(|c| c.is_ascii_digit()) { m = self.num("bad count condition")?; }
        }
        if !self.at_operand_end() { bail!("bad count condition"); }
        // a distinct count of 0 asks for none
        Ok(ExprAst::Cmp(Box::new(node), op, n, if m == 0 { u32::MAX } else { m }))
    }
}

fn parse_expr(s: &str) -> Result<(ExprAst, usize)> {
    let compact: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.len() > EXPR_MAX_LEN { bail!("expression too long"); }
    let mut ep = ExprParser { s: &compact, i: 0, max_sub: 0, ops: 0 };
    let (first, rest) = ep.chain(0)?;
    if ep.i != ep.s.len() { bail!("unbalanced parentheses"); }
    Ok((ExprAst::right_chain(first, rest), ep.max_sub))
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
    /// Widest exact window (0 when the variant cannot be a trigger).
    width: u8,
    /// Estimated costs per object of indexing this variant as a trigger (see `trigger_cost`):
    /// its table entries and prefilter candidates, and the evaluations its matches cause.
    index_cost: f64,
    match_cost: f64,
    /// An identical pattern is indexed already, so its entries and candidates cost nothing more.
    shared: bool,
}

enum ParsedSub {
    Hex(Vec<Variant>),
    /// `trig_ast` is `None` for a PCRE that runs without a trigger (YARA regex strings).
    Pcre { trig_ast: Option<ExprAst>, trig_code: Vec<u8>, pat: String, flags: u8, off: Offset, yflags: u8 },
    ByteCmp(ByteCmpRec),
    /// An integer test program (YARA, see `IT_NUM`).
    IntTest(Vec<u8>),
}

/// The bytes of a plain hex pattern (YARA text strings).
fn hex_bytes(h: &str) -> Result<Vec<u8>> {
    let b = h.as_bytes();
    if !b.len().is_multiple_of(2) { bail!("odd hex string"); }
    b.chunks(2).map(|p| std::str::from_utf8(p).ok().and_then(|p| u8::from_str_radix(p, 16).ok()).ok_or_else(|| anyhow::anyhow!("not a plain hex string"))).collect()
}

/// A subpattern variant, rejected when its program would not fit the u16 length fields of the encoding.
/// Whether `v` can match text normalised by `filetype::normalize_text`, which consists of space
/// and the bytes 0x21..=0x7F other than uppercase letters: not when it is wide or one of its
/// exactly given bytes lies outside that set (with nocase, letters of either case are in it).
fn can_match_normalised_text(v: &Variant) -> bool {
    let nocase = v.flags & SP_NOCASE != 0;
    let ok = |b: u8| b == b' ' || ((0x21..=0x7f).contains(&b) && (nocase || !b.is_ascii_uppercase()));
    v.flags & SP_WIDE == 0
        && v.elems.iter().all(|e| match e {
            Elem::Bytes(vals, masks) => vals.iter().zip(masks).all(|(&b, &m)| m != 0xFF || ok(b)),
            _ => true,
        })
}

fn new_variant(elems: Vec<Elem>, off: Offset, flags: u8, target: u8) -> Result<Variant> {
    if !pattern::fits_encoding(&elems) { bail!("pattern too long for the database format"); }
    let (width, index_cost, match_cost) = trigger_cost(&elems, off, flags, target);
    Ok(Variant { elems, off, flags, width, index_cost, match_cost, shared: false })
}

/// Expected cost per object of indexing a pattern as a trigger, in candidate verifications:
/// `INDEX_COST` per table entry plus the candidates its anchor produces, and `EVAL_WEIGHT` per
/// object in which it matches (each match evaluates the logical signature), both estimated
/// from the clean-data model. The share of objects in which it matches is the larger of the
/// per-position estimate over a typical object and the share of objects its literal runs are
/// widespread in; a short pattern at the start of the file is taken to be a file-type magic,
/// present in a good share of all objects. Returns the widest exact window (0 for patterns
/// that cannot be triggers), the index cost and the match cost.
fn trigger_cost(elems: &[Elem], off: Offset, flags: u8, target: u8) -> (u8, f64, f64) {
    // VI: only runs on PE VersionInfo resources, never indexed as a trigger
    if off.kind == OFF_VI { return (0, 0.0, 0.0); }
    let width = pattern::max_window_width(elems);
    if width < 2 { return (0, 0.0, 0.0); }
    let mut prog = Vec::new();
    pattern::serialize(elems, &mut prog);
    let evs = pattern::decode(&prog);
    let classes = model::target_classes(target);
    let nocase = flags & SP_NOCASE != 0;
    let fixed = is_fixed_offset(off);
    let Some(((e, b, key, abits), w)) = pick_anchor(&evs, target, nocase, fixed, |_| 1) else { return (0, 0.0, 0.0) };
    let positions = if fixed && max_dist_to_anchor_end(&evs, e as usize, b as usize, w).is_some() { FIXED_POSITIONS } else { TYPICAL_OBJECT };
    let keys = if nocase { expand_case_keys(key, w).len() } else { 1 };
    let index_cost = INDEX_COST * keys as f64 + positions * bits_prob(abits);
    let (mbits, spread) = pattern_estimate(&evs, classes, nocase);
    let mut matched = (TYPICAL_OBJECT * bits_prob(mbits)).min(1.0).max(spread.map_or(0.0, bits_prob));
    let exact: usize = elems.iter().map(|e| match e { Elem::Bytes(_, m) => m.iter().filter(|&&mm| mm == 0xFF).count(), _ => 0 }).sum();
    if off.kind == OFF_ABS && off.a <= 64 && exact <= 12 { matched = matched.max(1.0 / 64.0); }
    (width as u8, index_cost, EVAL_WEIGHT * matched)
}

/// A number field of a byte-compare subsignature, read like C `strtol`: optional leading white
/// space and sign, then digits in `radix` (radix 0: `0x`/`0X` hexadecimal, `0` octal, else
/// decimal); out-of-range values saturate. The whole field must be used up; an empty field is
/// 0, a field with white space or a sign but no digits is malformed.
fn bc_number(s: &str, radix: u32) -> Option<i64> {
    if s.is_empty() { return Some(0); }
    let b = s.as_bytes();
    let mut i = b.iter().take_while(|&&c| c == b' ' || (b'\t'..=b'\r').contains(&c)).count();
    let neg = match b.get(i) {
        Some(b'-') => { i += 1; true }
        Some(b'+') => { i += 1; false }
        _ => false,
    };
    let zero_x = b.get(i) == Some(&b'0') && matches!(b.get(i + 1), Some(b'x' | b'X')) && b.get(i + 2).is_some_and(u8::is_ascii_hexdigit);
    let (radix, digits) = match radix {
        0 if zero_x => (16, &b[i + 2..]),
        0 if b.get(i) == Some(&b'0') => (8, &b[i..]),
        0 => (10, &b[i..]),
        r => (r, &b[i..]),
    };
    if digits.is_empty() { return None; }
    let mut mag: u64 = 0;
    let mut over = false;
    for &c in digits {
        let d = (c as char).to_digit(radix)? as u64;
        match mag.checked_mul(radix as u64).and_then(|m| m.checked_add(d)) {
            Some(m) => mag = m,
            None => over = true,
        }
    }
    Some(if neg {
        if over || mag > i64::MIN.unsigned_abs() { i64::MIN } else { (mag as i64).wrapping_neg() }
    } else if over || mag > i64::MAX as u64 {
        i64::MAX
    } else {
        mag as i64
    })
}

/// Recognise a byte-compare subsignature `trigger(offset#options#comparisons)`: `None` when
/// `raw` is no byte compare (it then goes on as a hex subsignature), else its parse result.
fn parse_bytecmp(raw: &str, max_subs: usize) -> Option<Result<ParsedSub>> {
    let open = raw.find('(')?;
    if raw.bytes().filter(|&c| c == b'#').count() < 2 { return None; }
    Some(bytecmp_fields(&raw[..open], &raw[open + 1..], max_subs).map(ParsedSub::ByteCmp))
}

/// Parse the trigger index and the parenthesised fields of a byte-compare subsignature (`rest`
/// starts after the opening parenthesis); anything after the closing parenthesis is ignored.
fn bytecmp_fields(trig: &str, rest: &str, max_subs: usize) -> Result<ByteCmpRec> {
    // The index is taken modulo 2^32; one naming no subsignature loads but never matches.
    let trig = bc_number(trig, 10).context("byte compare trigger index")? as u32;
    let trig_sub = if (trig as usize) < max_subs { trig as u8 } else { BC_NO_TRIGGER };
    let Some(close) = rest.find(')') else { bail!("byte compare without closing parenthesis") };
    let fields: Vec<&str> = rest[..close].split('#').collect();
    let [off, opts, comps] = fields[..] else { bail!("byte compare needs 3 fields") };

    // offset: `>>N` forward or `<<N` backward from the trigger's match start; a field without
    // either that is empty or starts with `0` means offset 0
    let rel_off = if let Some(n) = off.strip_prefix(">>") {
        bc_number(n, 0).context("byte compare offset")?
    } else if let Some(n) = off.strip_prefix("<<") {
        bc_number(n, 0).context("byte compare offset")?.saturating_neg()
    } else if off.is_empty() || off.starts_with('0') {
        0
    } else {
        bail!("byte compare offset without >> or <<");
    };

    // options: one type letter (may repeat), endianness and exact letters in any order, then
    // the byte count
    let (mut kind, mut flags) = (0u8, 0u8);
    let ndig = opts.find(|c: char| c.is_ascii_digit()).unwrap_or(opts.len());
    for c in opts[..ndig].bytes() {
        let k = match c {
            b'h' => BC_HEX,
            b'd' => BC_DEC,
            b'a' => BC_AUTO,
            b'i' => BC_BIN,
            b'l' => { flags |= BC_LITTLE; continue }
            b'b' => { flags |= BC_BIG; continue }
            b'e' => { flags |= BC_EXACT; continue }
            _ => bail!("unknown byte compare option {:?}", c as char),
        };
        if kind != 0 && kind != k { bail!("byte compare with two numeric types"); }
        kind = k;
    }
    if flags & BC_BIG != 0 && flags & BC_LITTLE != 0 { bail!("byte compare both little and big endian"); }
    if kind == BC_DEC && flags & BC_LITTLE != 0 { bail!("little-endian decimal byte compare"); }
    if ndig == opts.len() { bail!("byte compare without byte count"); }
    let count = bc_number(&opts[ndig..], 0).filter(|&n| n > 0).context("byte compare byte count")?;
    match kind {
        BC_HEX if count > 18 => bail!("hexadecimal byte compare longer than 18 bytes"),
        BC_BIN if !matches!(count, 1 | 2 | 4 | 8) => bail!("binary byte compare of {count} bytes"),
        BC_BIN => flags |= BC_EXACT,
        _ => {}
    }
    // only the low 32 bits of a (decimal or automatic) byte count take effect
    let byte_len = count as u32 as u64;

    // comparisons: one or two of `<N`, `>N`, `=N`
    let parts: Vec<&str> = comps.split(',').collect();
    if parts.len() > 2 { bail!("more than two byte comparisons"); }
    let mut cs = [(0u8, 0i64); 2];
    for (k, p) in parts.iter().enumerate() {
        let op = *p.as_bytes().first().filter(|c| matches!(c, b'<' | b'>' | b'=')).context("byte comparison operator")?;
        cs[k] = (op, bc_number(&p[1..], 0).context("byte comparison value")?);
    }
    Ok(ByteCmpRec { trig_sub, kind, flags, ncomps: parts.len() as u8, rel_off, byte_len, comps: cs })
}

fn parse_subsig(raw: &str, max_subs: usize, target: u8) -> Result<ParsedSub> {
    if raw.starts_with("fuzzy_img#") {
        bail!("fuzzy image hash subsignature");
    }
    if raw.contains('$') && !raw.contains('/') {
        bail!("macro subsignature");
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
        // The PCRE record stores the trigger expression length as u16.
        if trig_code.len() > u16::MAX as usize { bail!("pcre trigger expression longer than 65535 bytes"); }
        return Ok(ParsedSub::Pcre { trig_ast: Some(trig_ast), trig_code, pat: pat.to_string(), flags, off, yflags: 0 });
    }
    if let Some(bc) = parse_bytecmp(raw, max_subs) {
        return bc;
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
        out.push(new_variant(elems, off, base_flags, target)?);
    }
    if wide {
        let mut elems = pattern::parse_wide(hex)?;
        if nocase { pattern::lowercase(&mut elems); }
        out.push(new_variant(elems, off, base_flags | SP_WIDE, target)?);
    }
    Ok(ParsedSub::Hex(out))
}

/// Estimated cost per object of indexing the subsignatures `set` as triggers.
fn trigger_set_cost(set: &[usize], subs: &[ParsedSub]) -> f64 {
    let mut cost = 0.0;
    for &idx in set {
        if let ParsedSub::Hex(vs) = &subs[idx] {
            cost += vs.iter().map(|v| if v.shared { v.match_cost } else { v.index_cost + v.match_cost }).sum::<f64>();
        }
    }
    cost
}

/// A set of subsignatures at least one of which matches whenever the expression is true (the
/// triggers indexed for it), the cheapest such set by `trigger_set_cost` the expression's
/// structure offers; `None` when it offers none.
fn required_triggers(ast: &ExprAst, subs: &[ParsedSub], depth: usize, distinct: bool) -> Option<Vec<usize>> {
    if depth > 2 * EXPR_MAX_OPS { return None; }
    match ast {
        ExprAst::Sub(idx) => match subs.get(*idx)? {
            ParsedSub::Hex(vs) => {
                if vs.iter().all(|v| v.width >= 2) { Some(vec![*idx]) } else { None }
            }
            ParsedSub::Pcre { trig_ast, .. } => required_triggers(trig_ast.as_ref()?, subs, depth + 1, distinct),
            ParsedSub::ByteCmp(bc) => required_triggers(&ExprAst::Sub(bc.trig_sub as usize), subs, depth + 1, distinct),
            ParsedSub::IntTest(_) => None,
        },
        ExprAst::And(a, b) => {
            let ta = required_triggers(a, subs, depth + 1, distinct);
            let tb = required_triggers(b, subs, depth + 1, distinct);
            match (ta, tb) {
                (Some(va), Some(vb)) => {
                    if trigger_set_cost(&va, subs) <= trigger_set_cost(&vb, subs) { Some(va) } else { Some(vb) }
                }
                (Some(va), None) => Some(va),
                (None, Some(vb)) => Some(vb),
                (None, None) => None,
            }
        }
        ExprAst::Or(a, b) => {
            let mut ta = required_triggers(a, subs, depth + 1, distinct)?;
            let tb = required_triggers(b, subs, depth + 1, distinct)?;
            for x in tb { if !ta.contains(&x) { ta.push(x); } }
            Some(ta)
        }
        ExprAst::Cmp(x, op, n, m) => {
            // true only once `x` matched: a count above n or exactly n > 0, or (on a group) a
            // distinct count; `<` and `=0` also hold when nothing matched
            if distinct && *m != u32::MAX && *m > 1 {
                // at least m distinct members of a list match: leaving out the m-1 costliest
                // members still leaves one that matches (YARA `N of`)
                let mut members = Vec::new();
                let mut stack = vec![&**x];
                while let Some(e) = stack.pop() {
                    match e {
                        ExprAst::Or(a, b) => stack.extend([&**a, &**b]),
                        // a member counts once only when it is one subsignature
                        ExprAst::Sub(_) => members.push(required_triggers(e, subs, depth + 1, distinct).map(|t| (trigger_set_cost(&t, subs), t))),
                        _ => members.push(None),
                    }
                }
                if members.len() >= *m as usize && members.iter().all(Option::is_some) {
                    let mut members: Vec<(f64, Vec<usize>)> = members.into_iter().flatten().collect();
                    members.sort_by(|a, b| a.0.total_cmp(&b.0));
                    let mut out: Vec<usize> = Vec::new();
                    for (_, t) in &members[..members.len() + 1 - *m as usize] {
                        for &x in t { if !out.contains(&x) { out.push(x); } }
                    }
                    return Some(out);
                }
            }
            if *op == b'>' || (*op == b'=' && *n > 0) || *m != u32::MAX {
                required_triggers(x, subs, depth + 1, distinct)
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
    let bucket = |k: u32| (anchor_hash(k) >> (64 - bk_bits)) as usize;
    ents.sort_unstable_by_key(|e| (bucket(e[0]), e[0], e[1]));
    let mut words = vec![0u64; 1usize << word_bits];
    let mut starts = vec![0u32; (1usize << bk_bits) + 1];
    let word_shift = 64 - word_bits;
    for e in &ents {
        let h = anchor_hash(e[0]);
        words[(h >> word_shift) as usize] |= bloom_mask(h);
        starts[(h >> (64 - bk_bits)) as usize + 1] += 1;
    }
    for i in 1..starts.len() { starts[i] += starts[i - 1]; }
    let mut b = Vec::with_capacity(16 + words.len() * 8 + starts.len() * 4 + n * 16);
    for x in [word_bits, bk_bits, n as u32, 0] { b.extend_from_slice(&x.to_le_bytes()); }
    for w in words { b.extend_from_slice(&w.to_le_bytes()); }
    for s in starts { b.extend_from_slice(&s.to_le_bytes()); }
    for e in ents { for x in e { b.extend_from_slice(&x.to_le_bytes()); } }
    b
}

/// Short anchor section: `[n, 0, 0, 0]` and the sorted entries (`db::ShortIndex` indexes them at open).
fn build_short_section(mut ents: Vec<[u32; 4]>) -> Vec<u8> {
    ents.sort_unstable();
    let mut b = Vec::with_capacity(16 + ents.len() * 16);
    for x in [ents.len() as u32, 0, 0, 0] { b.extend_from_slice(&x.to_le_bytes()); }
    for e in ents { for x in e { b.extend_from_slice(&x.to_le_bytes()); } }
    b
}

/// Windows closer than this many bytes are probed as one fixed-offset region: scanning a short gap
/// costs less than tracking one more region per object.
const FIXED_MERGE_GAP: i64 = 64;

/// Per-signature fixed-offset windows `[lo, hi)` of one target, keyed by offset base (kind, section).
type FixedWindows = BTreeMap<(u8, u8), Vec<(i32, i32)>>;

/// Merge sorted per-signature windows of each offset base whose gap is at most `gap` bytes.
/// Returns `(tag, lo, hi)` sorted by tag and then by `lo`.
fn cluster_fixed_windows(wins: &FixedWindows, gap: i64) -> Vec<(u32, i32, i32)> {
    let mut out = Vec::new();
    for (&(kind, sec), ws) in wins {
        let tag = kind as u32 | (sec as u32) << 8;
        let mut cur: Option<(i32, i32)> = None;
        for &(lo, hi) in ws {
            match &mut cur {
                Some(c) if lo as i64 <= c.1 as i64 + gap => c.1 = c.1.max(hi),
                _ => {
                    if let Some((clo, chi)) = cur { out.push((tag, clo, chi)); }
                    cur = Some((lo, hi));
                }
            }
        }
        if let Some((clo, chi)) = cur { out.push((tag, clo, chi)); }
    }
    out.sort_unstable();
    out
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
            sub_lists: Vec::new(),
            fuzzy_imgs: Vec::new(),
            icons: Vec::new(),
            nicons: 0,
            fallback_ldbs: Vec::new(),
            cdb_recs: Vec::new(),
            cdb_data: Vec::new(),
            phish: Vec::new(),
            file_types: String::new(),
            ncdbs: 0,
            progs: Vec::new(),
            sub_buckets: HashMap::new(),
            subs: Vec::new(),
            hashes: (0..9).map(|i| HashVec::new((i % 3) as u32)).collect(),
            infos: Vec::new(),
            db_id: None,
            delta: None,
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
        if !hex.is_ascii() {
            return self.stats.skip(format!("{what}: bad hash"));
        }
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
        if f.len() < 4 || f[3].len() != 124 || !f[3].is_ascii() {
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

    /// The registered subpattern identical to `v` for `target`, if any, and the key hash;
    /// `prog` receives the serialized pattern.
    fn find_sub(&self, v: &Variant, target: u8, prog: &mut Vec<u8>) -> (Option<u32>, u64) {
        prog.clear();
        pattern::serialize(&v.elems, prog);
        let h = hash_sub_key(prog, v.off, v.flags, target);
        let found = self.sub_buckets.get(&h).and_then(|bucket| {
            bucket.iter().copied().find(|&id| {
                let e = &self.subs[id as usize];
                e.off == v.off && e.flags == v.flags && e.target == target && self.progs[e.prog_off as usize..(e.prog_off + e.prog_len) as usize] == prog[..]
            })
        });
        (found, h)
    }

    /// Note which hex variants are indexed already (as triggers of earlier signatures).
    fn mark_shared(&self, subs: &mut [ParsedSub], target: u8) {
        let mut prog = Vec::new();
        for ps in subs {
            if let ParsedSub::Hex(vs) = ps {
                for v in vs {
                    v.shared = self.find_sub(v, target, &mut prog).0.is_some_and(|id| self.subs[id as usize].indexed);
                }
            }
        }
    }

    fn register_sub(&mut self, v: &Variant, target: u8, trigger_sig: Option<u32>) -> u32 {
        let mut prog = Vec::new();
        let (found, h) = self.find_sub(v, target, &mut prog);
        if let Some(id) = found {
            if let Some(sig_id) = trigger_sig {
                let s = &mut self.subs[id as usize];
                s.indexed = true;
                if s.refs.last() != Some(&sig_id) {
                    s.refs.push(sig_id);
                }
            }
            return id;
        }
        let id = self.subs.len() as u32;
        let prog_start = self.progs.len();
        let prog_len = prog.len() as u32;
        self.progs.extend_from_slice(&prog);
        let mut refs = Vec::new();
        let indexed = trigger_sig.is_some();
        if let Some(sig_id) = trigger_sig { refs.push(sig_id); }
        self.subs.push(SubInfo { prog_off: prog_start as u32, prog_len, off: v.off, flags: v.flags, target, indexed, refs });
        self.sub_buckets.entry(h).or_default().push(id);
        id
    }

    fn push_pcre(&mut self, trig_code: &[u8], pat: &str, flags: u8, off: Offset, yflags: u8) -> u32 {
        let id = self.npcres;
        self.npcres += 1;
        let trig_off = self.exprs.len() as u32;
        self.exprs.extend_from_slice(trig_code);
        let pat_off = self.pcre_data.len() as u32;
        self.pcre_data.extend_from_slice(pat.as_bytes());
        self.pcres.extend_from_slice(&trig_off.to_le_bytes());
        let trig_len = u16::try_from(trig_code.len()).expect("parse_subsig rejects longer PCRE trigger expressions");
        self.pcres.extend_from_slice(&trig_len.to_le_bytes());
        self.pcres.push(flags);
        self.pcres.push(off.kind);
        self.pcres.extend_from_slice(&pat_off.to_le_bytes());
        self.pcres.extend_from_slice(&(pat.len() as u32).to_le_bytes());
        self.pcres.extend_from_slice(&off.a.to_le_bytes());
        self.pcres.extend_from_slice(&off.b.to_le_bytes());
        self.pcres.push(off.sec);
        self.pcres.push(yflags);
        self.pcres.extend_from_slice(&[0u8; 2]);
        id
    }

    /// Store an integer test program with the expression code (`add_yara_rule` has checked that
    /// its offset fits the id field).
    fn push_int_test(&mut self, code: &[u8]) {
        let off = self.exprs.len() as u32;
        self.exprs.extend_from_slice(code);
        self.sig_subs_raw.push(((SUB_INTTEST << SUB_TAG_SHIFT) | off, code.len() as u32));
    }

    fn push_bytecmp(&mut self, bc: &ByteCmpRec) -> u32 {
        let id = self.nbytecmps;
        self.nbytecmps += 1;
        bc.encode(&mut self.bytecmps);
        id
    }

    fn push_sig(&mut self, name: &str, kind: u8, nsub: usize, expr: &[u8], cons: Option<[u32; 10]>, subs_off: u32) -> Result<u32> {
        // The record has a u16 expression length and a u8 subsignature count: reject, never truncate.
        let Ok(expr_len) = u16::try_from(expr.len()) else { bail!("logical expression longer than 65535 bytes") };
        let Ok(nsub) = u8::try_from(nsub) else { bail!("more than 255 subsignatures") };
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
        self.sigs.extend_from_slice(&expr_len.to_le_bytes());
        self.sigs.push(kind);
        self.sigs.push(nsub);
        self.sigs.extend_from_slice(&cons_idx.to_le_bytes());
        self.sigs.extend_from_slice(&subs_off.to_le_bytes());
        Ok(id)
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
        if !pattern::fits_encoding(&elems) { bail!("pattern too long for the database format"); }
        let id = self.push_sig(name, KIND_NDB, 0, &[], None, 0)?;
        let v = Variant { elems, off, flags: 0, width: 0, index_cost: 0.0, match_cost: 0.0, shared: false };
        self.register_sub(&v, target, Some(id));
        if target == 0 && can_match_normalised_text(&v) {
            self.register_sub(&v, TARGET_TEXT_GENERIC as u8, Some(id));
        }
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
                let id = self.push_sig(name, KIND_LDB, 0, &[], has_cons.then_some(cons), 0)?;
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
            parsed_subs.push(parse_subsig(s, subs_raw.len(), target)?);
        }
        self.mark_shared(&mut parsed_subs, target);
        let triggers = required_triggers(&ast, &parsed_subs, 0, false);
        let mut expr_code = Vec::new();
        ast.emit(&mut expr_code);

        let subs_off = self.sig_subs_raw.len() as u32;
        let id = self.push_sig(name, KIND_LDB, parsed_subs.len(), &expr_code, has_cons.then_some(cons), subs_off)?;

        let trig_list = match triggers {
            Some(t) => t,
            None => {
                // Unanchorable fallback (e.g. VI:-only or pure-wildcard): checked in tiny SEC_FALLBACK_LDB!
                self.fallback_ldbs.push((target as u32, id));
                if target == 0 {
                    self.fallback_ldbs.push((TARGET_TEXT_GENERIC, id));
                }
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
                        self.sig_subs_raw.push(((SUB_HEX1 << SUB_TAG_SHIFT) | sp0, 0));
                    } else {
                        let sp0 = self.register_sub(&vs[0], target, trig_arg);
                        let sp1 = self.register_sub(&vs[1], target, trig_arg);
                        self.sig_subs_raw.push(((SUB_HEX2 << SUB_TAG_SHIFT) | sp0, sp1));
                    }
                    if target == 0 && is_trig {
                        for v in vs.iter().filter(|v| can_match_normalised_text(v)) {
                            self.register_sub(v, TARGET_TEXT_GENERIC as u8, trig_arg);
                        }
                    }
                }
                ParsedSub::Pcre { trig_code, pat, flags, off, yflags, .. } => {
                    let pid = self.push_pcre(trig_code, pat, *flags, *off, *yflags);
                    self.sig_subs_raw.push(((SUB_PCRE << SUB_TAG_SHIFT) | pid, 0));
                }
                ParsedSub::ByteCmp(bc) => {
                    let bcid = self.push_bytecmp(bc);
                    self.sig_subs_raw.push(((SUB_BYTECMP << SUB_TAG_SHIFT) | bcid, 0));
                }
                ParsedSub::IntTest(code) => self.push_int_test(code),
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
        // YARA rules have a target of their own (see `TARGET_YARA`)
        let yt = TARGET_YARA as u8;
        let (ast, max_sub) = parse_expr(&rule.clam_expr)?;
        if max_sub > rule.strings.len() || rule.strings.len() > 64 {
            bail!("yara expr out of bounds");
        }
        let mut parsed_subs = Vec::with_capacity(rule.strings.len());
        // Positioned strings (`uint16(0) == 0x5A4D` becomes `MZ` at offset 0) often hold in most
        // objects of a file type: they become triggers only when the rule has no other.
        let mut anchored = Vec::new();
        for (idx, ys) in rule.strings.iter().enumerate() {
            match &ys.kind {
                yara::YaraStringKind::Hex(h) => {
                    let base = pattern::parse(h)?;
                    let base_flags = (if ys.nocase { SP_NOCASE } else { 0 }) | (if ys.fullword { SP_FULLWORD } else { 0 });
                    let off = match ys.offset {
                        Some(o) => Offset { kind: if o.from_end { OFF_EOF } else { OFF_ABS }, sec: 0, a: i32::try_from(o.a)?, b: o.range },
                        None => Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 },
                    };
                    let mut vs = Vec::new();
                    if let Some((lo, hi)) = ys.xor {
                        // every key applied to every form, after the wide interleaving (YARA
                        // refuses `xor` with `nocase`; `yara` leaves out `fullword` with it)
                        let text = hex_bytes(h)?;
                        let mut forms = Vec::new();
                        if !ys.wide || ys.ascii { forms.push(text.clone()); }
                        if ys.wide { forms.push(text.iter().flat_map(|&c| [c, 0]).collect()); }
                        for f in &forms {
                            for k in lo..=hi {
                                let x: String = f.iter().map(|&c| format!("{:02x}", c ^ k)).collect();
                                vs.push(new_variant(pattern::parse(&x)?, off, 0, yt)?);
                            }
                        }
                    }
                    if ys.xor.is_none() && (!ys.wide || ys.ascii) {
                        let mut elems = base.clone();
                        if ys.nocase { pattern::lowercase(&mut elems); }
                        vs.push(new_variant(elems, off, base_flags, yt)?);
                    }
                    if ys.xor.is_none() && ys.wide {
                        let mut elems = pattern::parse_wide(h)?;
                        if ys.nocase { pattern::lowercase(&mut elems); }
                        vs.push(new_variant(elems, off, base_flags | SP_WIDE | SP_HALF_CHAR_FREE, yt)?);
                    }
                    if ys.offset.is_some() {
                        anchored.push((idx, vs.iter().map(|v| v.width).collect::<Vec<_>>()));
                        vs.iter_mut().for_each(|v| v.width = 0);
                    }
                    parsed_subs.push(ParsedSub::Hex(vs));
                }
                yara::YaraStringKind::Test(code) => parsed_subs.push(ParsedSub::IntTest(code.clone())),
                yara::YaraStringKind::Regex { pat, flags } => {
                    let mut fl = *flags;
                    if ys.nocase { fl |= PCRE_I; }
                    if build_pcre_compiled(pat, fl).is_err() {
                        // word boundaries are checked on the linear-time engine's matches only
                        if ys.fullword { bail!("fullword regular expression needs backtracking"); }
                        fl |= PCRE_FANCY;
                        build_pcre_compiled(pat, fl)?;
                    }
                    let yflags = (if ys.fullword { PCRE_YFULLWORD } else { 0 }) | (if ys.wide { PCRE_YWIDE } else { 0 });
                    // A YARA regex is a string of its own: no trigger, so it runs whenever the
                    // rule's condition needs it (rules that need no hex string go to fallback).
                    parsed_subs.push(ParsedSub::Pcre {
                        trig_ast: None,
                        trig_code: Vec::new(),
                        pat: pat.clone(),
                        flags: fl,
                        off: Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 },
                        yflags,
                    });
                }
            }
        }
        self.mark_shared(&mut parsed_subs, yt);
        let mut triggers = required_triggers(&ast, &parsed_subs, 0, true);
        if triggers.is_none() && !anchored.is_empty() {
            for (idx, widths) in anchored {
                if let ParsedSub::Hex(vs) = &mut parsed_subs[idx] {
                    vs.iter_mut().zip(widths).for_each(|(v, w)| v.width = w);
                }
            }
            triggers = required_triggers(&ast, &parsed_subs, 0, true);
        }
        let mut expr_code = Vec::new();
        ast.emit(&mut expr_code);
        let test_len: usize = parsed_subs.iter().map(|p| if let ParsedSub::IntTest(c) = p { c.len() } else { 0 }).sum();
        if self.exprs.len() + expr_code.len() + test_len > SUB_ID_MASK as usize {
            bail!("expression code too large");
        }
        let list_len: usize = parsed_subs.iter().map(|p| if let ParsedSub::Hex(vs) = p { vs.len() } else { 0 }).sum();
        if self.sub_lists.len() + list_len > SUB_ID_MASK as usize {
            bail!("too many string forms");
        }
        let has_cons = rule.min_fsize > 0 || rule.max_fsize < u32::MAX;
        let cons = [rule.min_fsize, rule.max_fsize, 0, u32::MAX, 0, u32::MAX, CONT_NONE, 0, 0, 0];
        let subs_off = self.sig_subs_raw.len() as u32;
        let id = self.push_sig(&rule.name, KIND_LDB, parsed_subs.len(), &expr_code, has_cons.then_some(cons), subs_off)?;
        let trig_list = match triggers {
            Some(t) => t,
            None => {
                self.fallback_ldbs.push((TARGET_YARA, id));
                Vec::new()
            }
        };
        for (idx, ps) in parsed_subs.iter().enumerate() {
            let is_trig = trig_list.contains(&idx);
            let trig_arg = is_trig.then_some(id);
            match ps {
                ParsedSub::Hex(vs) => {
                    if vs.len() == 1 {
                        let sp0 = self.register_sub(&vs[0], yt, trig_arg);
                        self.sig_subs_raw.push(((SUB_HEX1 << SUB_TAG_SHIFT) | sp0, 0));
                    } else if vs.len() == 2 {
                        let sp0 = self.register_sub(&vs[0], yt, trig_arg);
                        let sp1 = self.register_sub(&vs[1], yt, trig_arg);
                        self.sig_subs_raw.push(((SUB_HEX2 << SUB_TAG_SHIFT) | sp0, sp1));
                    } else {
                        let first = self.sub_lists.len() as u32;
                        for v in vs {
                            let sp = self.register_sub(v, yt, trig_arg);
                            self.sub_lists.push(sp);
                        }
                        self.sig_subs_raw.push(((SUB_HEXN << SUB_TAG_SHIFT) | first, vs.len() as u32));
                    }
                }
                ParsedSub::Pcre { trig_code, pat, flags, off, yflags, .. } => {
                    let pid = self.push_pcre(trig_code, pat, *flags, *off, *yflags);
                    self.sig_subs_raw.push(((SUB_PCRE << SUB_TAG_SHIFT) | pid, 0));
                }
                ParsedSub::ByteCmp { .. } => {}
                ParsedSub::IntTest(code) => self.push_int_test(code),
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

    /// A `.ftm` line `magictype:offset:magicbytes:name:rtype:type[:min_flevel[:max_flevel]]`: kept
    /// when active at the reference functionality level, applying to any previous type and
    /// deciding between mail, HTML, text and other data (`filetype::detect_with`).
    fn add_ftm(&mut self, l: &str) -> Result<()> {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 6 || f.len() > 8 { bail!("malformed"); }
        let level = crate::url::phish::REFERENCE_FLEVEL;
        let min: u32 = if f.len() > 6 && !f[6].is_empty() { f[6].parse().context("min_flevel")? } else { 0 };
        let max: u32 = if f.len() > 7 && !f[7].is_empty() { f[7].parse().context("max_flevel")? } else { u32::MAX };
        if !(min..=max).contains(&level) { bail!("inactive at functionality level {level}"); }
        if f[4] != "CL_TYPE_ANY" { bail!("rule for a previously detected type"); }
        if f[0] == "4" { bail!("partition type rule (not used)"); }
        let Some(class) = crate::filetype::TypeClass::of_clamav_type(f[5], f[0] == "1", f[1] == "*") else {
            bail!("type not deciding scour's scan buffers");
        };
        let rule = crate::filetype::TypeRule::new(class, f[0], f[1], f[2]).context("unsupported offset or pattern")?;
        self.file_types.push_str(&rule.line());
        self.file_types.push('\n');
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
        let stem = Path::new(name).file_stem().and_then(|s| s.to_str()).unwrap_or("").to_string();
        // A delta database: only the detection lines that the previous inputs do not hold.
        let old = self.delta.as_ref().filter(|_| crate::delta::class_of(&ext) == crate::delta::Class::Lines).map(|d| d.old.clone());
        let known = |l: &[u8]| old.as_ref().is_some_and(|o| o.lines.binary_search(&crate::delta::line_key(&ext, &stem, crate::delta::trim_line(l))).is_ok());
        match ext.as_str() {
            "hdb" | "hsb" | "hdu" | "hsu" | "mdb" | "msb" | "mdu" | "msu" | "fp" | "sfp" | "ndb" | "ndu" | "ldb" | "ldu" | "idb" | "cdb" => {
                let mut line_buf = Vec::new();
                while reader.read_until(b'\n', &mut line_buf)? > 0 {
                    if known(&line_buf) {
                        line_buf.clear();
                        continue;
                    }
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
                let mut src = Vec::new();
                reader.read_to_end(&mut src)?;
                if self.delta.as_ref().is_some_and(|d| d.old.yara.binary_search(blake3::hash(&src).as_bytes()).is_ok()) {
                    return Ok(());
                }
                let (rules, skipped) = yara::parse_yara_file(&src);
                for why in skipped { self.stats.skip(format!("yara: {}", why.label())); }
                for r in rules {
                    let long = r.long_match;
                    match self.add_yara_rule(r) {
                        Ok(()) => {
                            self.stats.ok("YARA rule (yar)");
                            if long { self.stats.ok("YARA rules that may match beyond YARA's 4096-byte match limit"); }
                        }
                        Err(e) => self.stats.skip(format!("yara: {e}")),
                    }
                }
            }
            "sha256" | "md5" | "sha1" | "csv" | "txt" => {
                let stem = if stem.is_empty() { "feed".to_string() } else { stem.clone() };
                let mut line_buf = Vec::new();
                while reader.read_until(b'\n', &mut line_buf)? > 0 {
                    if known(&line_buf) {
                        line_buf.clear();
                        continue;
                    }
                    let s = String::from_utf8_lossy(&line_buf);
                    self.add_hash_feed_line(&s, &stem);
                    line_buf.clear();
                }
            }
            "pdb" | "wdb" => {
                let mut line_buf = Vec::new();
                while reader.read_until(b'\n', &mut line_buf)? > 0 {
                    let s = String::from_utf8_lossy(&line_buf);
                    match crate::url::phish::parse_line(&ext, s.trim_end_matches('\n')) {
                        crate::url::phish::DbLine::Empty => {}
                        crate::url::phish::DbLine::Entry(e) => {
                            self.phish.extend_from_slice(&e);
                            self.stats.ok(if ext == "pdb" { "phishing protected domain (pdb)" } else { "phishing allowed link (wdb)" });
                        }
                        crate::url::phish::DbLine::Inactive => self.stats.skip(format!(
                            "{ext}: inactive at ClamAV functionality level {}",
                            crate::url::phish::REFERENCE_FLEVEL
                        )),
                        crate::url::phish::DbLine::Bad(why) => self.stats.skip(format!("{ext}: {why}")),
                    }
                    line_buf.clear();
                }
            }
            "ftm" => {
                let mut line_buf = Vec::new();
                while reader.read_until(b'\n', &mut line_buf)? > 0 {
                    let s = String::from_utf8_lossy(&line_buf);
                    let l = s.trim_end_matches(['\r', '\n']);
                    if !l.is_empty() && !l.starts_with('#') {
                        match self.add_ftm(l) {
                            Ok(()) => self.stats.ok("file type rule (ftm)"),
                            Err(e) => self.stats.skip(format!("ftm: {e}")),
                        }
                    }
                    line_buf.clear();
                }
            }
            "ign" | "ign2" | "info" | "cfg" | "COPYING" | "" => {}
            other => self.stats.skip(format!("unsupported database .{other}")),
        }
        Ok(())
    }

    fn load_path(&mut self, p: &Path, pass: u8) -> Result<()> {
        if is_bytecode(p) {
            if pass == 1 { self.stats.skip("bytecode database (not supported)"); }
            return Ok(());
        }
        let info = visit_input(p, pass == 1, &mut |name, r| self.member_stream(name, r, pass))?;
        if pass == 1 && let Some(info) = info { self.infos.push(info); }
        Ok(())
    }

    fn choose_anchors(&self) -> Vec<Anchor> {
        let prog = |s: &SubInfo| &self.progs[s.prog_off as usize..(s.prog_off + s.prog_len) as usize];
        // How many indexed patterns of a target share each widest-width window: the tie-break
        // between equally rare windows.
        let mut freq: HashMap<(u8, u32), u32> = HashMap::new();
        let mut evs_buf = Vec::new();
        for s in &self.subs {
            if !s.indexed { continue; }
            pattern::decode_into(prog(s), &mut evs_buf);
            let (cands, _) = widest_windows(&evs_buf, s.target as u32 == TARGET_YARA);
            let mut seen = HashSet::new();
            for (_, _, k) in cands {
                if seen.insert(k) { *freq.entry((s.target, k)).or_default() += 1; }
            }
        }
        self.subs
            .iter()
            .map(|s| {
                let evs = pattern::decode(prog(s));
                let classes = model::target_classes(s.target);
                let shared = |k: u32| if s.indexed { freq.get(&(s.target, k)).copied().unwrap_or(1) } else { 1 };
                let Some(((elem, byte, key, _), width)) =
                    pick_anchor(&evs, s.target, s.flags & SP_NOCASE != 0, s.indexed && is_fixed_offset(s.off), shared)
                else {
                    return Anchor { elem: 0, byte: 0, len: 0, key: 0, conf_rel: 0, conf_val: 0, conf_mask: 0, max_anchor_end: None };
                };
                let (conf_rel, conf_val, conf_mask) = if s.indexed {
                    let (r, v, m, _) = confirmation(&evs, elem as usize, byte as usize, width, classes);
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
        let delta_ids = self.delta.take().map(|d| (d.old.id, d.to));
        match (delta_ids, self.db_id) {
            (Some((from, to)), _) => emit_section(SEC_DELTA, &[from, to, [0; 32]].concat())?,
            (None, Some(id)) => emit_section(SEC_DB_ID, &id)?,
            (None, None) => {}
        }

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
        emit_section(SEC_PHISH, &std::mem::take(&mut self.phish))?;
        match crate::filetype::FileTypes::parse(&self.file_types) {
            None => bail!("file type rules do not combine"),
            Some(ft) if !ft.builds() => bail!("file type rules do not build"),
            Some(_) => {}
        }
        emit_section(SEC_FTM, std::mem::take(&mut self.file_types).as_bytes())?;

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
            let tag = w0 >> SUB_TAG_SHIFT;
            let id0 = w0 & SUB_ID_MASK;
            match tag {
                SUB_HEX1 => {
                    let nw0 = (SUB_HEX1 << SUB_TAG_SHIFT) | old_to_new[id0 as usize];
                    sig_subs.extend_from_slice(&nw0.to_le_bytes());
                    sig_subs.extend_from_slice(&0u32.to_le_bytes());
                }
                SUB_HEX2 => {
                    let nw0 = (SUB_HEX2 << SUB_TAG_SHIFT) | old_to_new[id0 as usize];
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
        let sub_lists: Vec<u8> = std::mem::take(&mut self.sub_lists).into_iter().flat_map(|sp| old_to_new[sp as usize].to_le_bytes()).collect();
        drop(old_to_new);
        emit_section(SEC_SIG_SUBS, &sig_subs)?;
        emit_section(SEC_SUB_LISTS, &sub_lists)?;
        drop(sig_subs);

        // 3. Choose anchors, stream SUBPATS / REFS / PROGS, then stream anchor tables
        let anchors = self.choose_anchors();
        let mut subrecs = Vec::with_capacity(self.subs.len() * SUBPAT_SIZE);
        let mut refs: Vec<u8> = Vec::new();
        let mut anchor4_tables: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();
        let mut short_tables: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();
        let mut fixed_windows: BTreeMap<u32, FixedWindows> = BTreeMap::new();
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
                // Anchor start positions relative to the offset base: [a, a + b + max distance to the anchor end).
                let fixed_window = match a.max_anchor_end {
                    Some(max_end) if is_fixed_offset(s.off) => {
                        let lo = if s.off.kind == OFF_EOF { -(s.off.a as i64) } else { s.off.a as i64 };
                        let hi = lo + s.off.b as i64 + max_end as i64;
                        i32::try_from(lo).ok().zip(i32::try_from(hi).ok())
                    }
                    _ => None,
                };
                let tgt = s.target as u32;
                if let Some(win) = fixed_window {
                    fixed_cnt += 1;
                    fixed_windows.entry(tgt).or_default().entry((s.off.kind, s.off.sec)).or_default().push(win);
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
        for (tgt, mut wins) in fixed_windows {
            let a4_ents = fixed_a4.remove(&tgt).unwrap_or_default();
            let sh_ents = fixed_short.remove(&tgt).unwrap_or_default();
            let n_total = a4_ents.len() + sh_ents.len();
            let a4_sec = if a4_ents.is_empty() { Vec::new() } else { build_anchor_section(a4_ents) };
            let sh_sec = if sh_ents.is_empty() { Vec::new() } else { build_short_section(sh_ents) };
            // One region per cluster of nearby signature windows, so a few signatures at large
            // offsets do not stretch the probed range for every other one.
            for ws in wins.values_mut() { ws.sort_unstable(); }
            let mut gap = FIXED_MERGE_GAP;
            let mut regs = cluster_fixed_windows(&wins, gap);
            while regs.len() > MAX_FIXED_REGIONS {
                gap *= 2;
                regs = cluster_fixed_windows(&wins, gap);
            }
            let covered: i64 = regs.iter().map(|&(_, lo, hi)| hi as i64 - lo as i64).sum();
            let mut b = Vec::with_capacity(16 + regs.len() * 16 + a4_sec.len() + sh_sec.len() + 8);
            for x in [regs.len() as u32, a4_sec.len() as u32, sh_sec.len() as u32, 0] { b.extend_from_slice(&x.to_le_bytes()); }
            for &(tag, lo, hi) in &regs {
                for x in [tag, lo as u32, hi as u32, 0] { b.extend_from_slice(&x.to_le_bytes()); }
            }
            b.extend_from_slice(&a4_sec);
            while b.len() % 8 != 0 { b.push(0); }
            b.extend_from_slice(&sh_sec);
            table_stats.push(format!(
                "target {tgt} (fixed-offset, {} regions covering {:.1} KiB): {n_total} entries, {} KiB",
                regs.len(), covered as f64 / 1024.0, b.len() / 1024
            ));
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
        if delta_ids.is_some() {
            let info_off = dir_entries.iter().find(|e| e.0 == SEC_DELTA).map(|e| e.1).context("delta section")?;
            file.flush()?;
            let sum = delta_checksum(&std::fs::read(&tmp)?, info_off as usize);
            file.seek(SeekFrom::Start(info_off + 64))?;
            file.write_all(&sum)?;
        }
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
        match (delta_ids, self.db_id) {
            (Some((from, to)), _) => eprintln!("Delta database from {} to {}", cvd::hex(&from), cvd::hex(&to)),
            (None, Some(id)) => eprintln!("Database id {}", cvd::hex(&id)),
            (None, None) => {}
        }
        eprintln!("Wrote {} ({:.1} MiB)", out.display(), size as f64 / 1048576.0);
        Ok(())
    }
}

fn build_hash_section_typed<const N: usize>(mut ents: Vec<([u8; N], u32, u32)>) -> Option<Vec<u8>> {
    if ents.is_empty() { return None; }
    ents.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    ents.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    let unsized_cnt = ents.iter().filter(|e| e.1 == u32::MAX).count() as u32;
    let mut sizes: Vec<u32> = ents.iter().map(|e| e.1).filter(|&s| s != u32::MAX).collect();
    sizes.sort_unstable();
    sizes.dedup();
    let mut index = vec![0u32; 65537];
    for e in &ents { index[(((e.0[0] as usize) << 8) | e.0[1] as usize) + 1] += 1; }
    for j in 1..index.len() { index[j] += index[j - 1]; }
    let mut b = Vec::with_capacity(16 + sizes.len() * 4 + index.len() * 4 + ents.len() * (N + 8));
    for x in [ents.len() as u32, N as u32, unsized_cnt, sizes.len() as u32] { b.extend_from_slice(&x.to_le_bytes()); }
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

/// Write a valid empty `.scdb` v8 database (used to bootstrap `scour agent` before the first feed download).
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

/// The input files of `inputs`, directories expanded as `compile` reads them.
pub(crate) fn expand_inputs(inputs: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = Vec::new();
    for p in inputs {
        if p.is_dir() {
            collect_input_files(p, &mut files)?;
        } else {
            files.push(p.clone());
        }
    }
    if files.is_empty() { bail!("no database files found"); }
    Ok(files)
}

fn is_bytecode(p: &Path) -> bool {
    matches!(p.extension().and_then(|e| e.to_str()), Some("cvd" | "cld")) && p.file_stem().is_some_and(|s| s == "bytecode")
}

/// How `compile` reads an input file: `f(member name, reader)` for each member of a `.cvd` /
/// `.cld` container (`bytecode.cvd` is not supported), nothing of a `.cud`, `.sign` or `.dat`
/// file, else the file itself as one member.
pub(crate) fn visit_input(p: &Path, verify: bool, f: &mut dyn FnMut(&str, &mut dyn BufRead) -> Result<()>) -> Result<Option<cvd::DbInfo>> {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
        _ if is_bytecode(p) => Ok(None),
        "cvd" | "cld" => cvd::read_container_stream(p, verify, f).map(Some),
        "cud" | "sign" | "dat" => Ok(None),
        _ => {
            let mut br = BufReader::with_capacity(64 << 10, std::fs::File::open(p)?);
            f(&p.file_name().unwrap().to_string_lossy(), &mut br)?;
            Ok(None)
        }
    }
}

/// Content identifier of the database compiled from `files` (`SEC_DB_ID`): BLAKE3 of the scour
/// version, the compile options, and the name and bytes of every input file in order.
pub(crate) fn input_id(files: &[PathBuf], opts: &CompileOptions) -> Result<[u8; 32]> {
    let mut h = blake3::Hasher::new();
    h.update(b"scour database id\0");
    h.update(&crate::delta::options_digest(opts));
    for p in files {
        let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        h.update(&(name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
        let mut f = std::fs::File::open(p).with_context(|| format!("reading {}", p.display()))?;
        h.update(&f.metadata()?.len().to_le_bytes());
        std::io::copy(&mut f, &mut h)?;
    }
    Ok(*h.finalize().as_bytes())
}

pub fn compile_with_opts(inputs: &[PathBuf], out: &Path, opts: CompileOptions) -> Result<()> {
    let files = expand_inputs(inputs)?;
    let mut b = Builder::new(opts);
    b.db_id = Some(input_id(&files, &b.opts)?);
    for pass in 0..2 {
        for f in &files {
            b.load_path(f, pass).with_context(|| format!("loading {}", f.display()))?;
        }
    }
    b.write(out)
}

/// Compile the delta database from the inputs `old` to `inputs` into `out`; or, when it would
/// not be exact, write nothing (removing `out`) and return why.
pub fn compile_delta(old: &[PathBuf], inputs: &[PathBuf], out: &Path, opts: CompileOptions) -> Result<Option<String>> {
    let old = crate::delta::InputIndex::build(&expand_inputs(old)?, &opts)?;
    Ok(compile_delta_from(old, inputs, out, opts)?.1)
}

/// [`compile_delta`] from an index of the previous inputs; also returns the index of `inputs`.
/// A delta holds, compiled as usual, everything that shapes how a file is scanned (file type
/// rules, ignore and allow lists, icon groups, phishing lists) from `inputs`, and of the
/// detection signatures only the lines and YARA files that `old` does not hold.
pub fn compile_delta_from(old: crate::delta::InputIndex, inputs: &[PathBuf], out: &Path, opts: CompileOptions) -> Result<(crate::delta::InputIndex, Option<String>)> {
    let files = expand_inputs(inputs)?;
    let new = crate::delta::InputIndex::build(&files, &opts)?;
    if let Some(why) = old.refusal(&new) {
        match std::fs::remove_file(out) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).with_context(|| format!("removing {}", out.display())),
            _ => {}
        }
        return Ok((new, Some(why)));
    }
    let mut b = Builder::new(opts);
    b.delta = Some(DeltaSelect { old: std::sync::Arc::new(old), to: new.id });
    for pass in 0..2 {
        for f in &files {
            b.load_path(f, pass).with_context(|| format!("loading {}", f.display()))?;
        }
    }
    b.write(out)?;
    Ok((new, None))
}
