//! Compile ClamAV signature databases into a clamlite database file.

use crate::cvd;
use crate::db::*;
use crate::pattern::{self, Elem, EV};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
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

#[derive(PartialEq, Eq, Hash)]
struct SubKey {
    prog: Vec<u8>,
    off: Offset,
    flags: u8,
    target: u8,
}

/// One separately anchored piece of a pattern that was split at an unbounded gap.
struct Part {
    prog_off: u32,
    prog_len: u32,
    /// Minimum gap after the previous part's end.
    gap: u32,
}

struct SubInfo {
    parts: Vec<Part>,
    off: Offset,
    flags: u8,
    target: u8,
    refs: Vec<u32>,
}

struct Anchor {
    elem: u16,
    byte: u16,
    key: u32,
    /// 3-byte anchor (top byte of `key` is zero), kept in separate tables.
    short: bool,
    conf_rel: i8,
    conf_val: u32,
    conf_mask: u32,
}

/// Byte-pair model of clean files (see src/bin/gen_model.rs): 256 unigram
/// costs, then 256x256 bigram costs, in 1/8 bits of surprise.
static MODEL: &[u8; 256 + 65536] = include_bytes!("model.bin");

/// How surprising a 4-byte window would be in a clean file (higher = rarer).
fn window_rarity(k: u32) -> u32 {
    let b = k.to_le_bytes();
    let bi = |x: u8, y: u8| MODEL[256 + ((x as usize) << 8) + y as usize] as u32;
    // 3-byte keys only compete with each other, so the extra term is harmless
    MODEL[b[0] as usize] as u32 + bi(b[0], b[1]) + bi(b[1], b[2]) + bi(b[2], b[3])
}

/// Choose 4 confirmation bytes at a fixed distance (-128..=124) from the
/// anchor window, outside it. Returns (relative offset, value, mask); mask 0
/// means no confirmation is available.
fn confirmation(evs: &[EV], ae: usize, ab: usize) -> (i8, u32, u32) {
    let mut fixed: HashMap<i64, (u8, u8)> = HashMap::new();
    let elem_start = -(ab as i64);
    // forward from the anchor element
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
        if cur > 200 {
            break;
        }
    }
    // backward from the anchor element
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
        if cur < -200 {
            break;
        }
    }
    let mut best = (0i8, 0u32, 0u32, 0i64);
    for r in -128i64..=124 {
        if r > -4 && r < 4 {
            continue; // overlaps the anchor itself
        }
        let mut val = [0u8; 4];
        let mut mask = [0u8; 4];
        let mut score = 0i64;
        let mut prev: Option<u8> = None;
        for j in 0..4 {
            match fixed.get(&(r + j)) {
                Some(&(v, m)) => {
                    val[j as usize] = v & m;
                    mask[j as usize] = m;
                    score += match (m, prev) {
                        (0xFF, Some(p)) => MODEL[256 + ((p as usize) << 8) + v as usize] as i64,
                        (0xFF, None) => MODEL[v as usize] as i64,
                        (0, _) => 0,
                        _ => 16, // a nibble: about 4 bits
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
    (best.0, best.1, best.2)
}

/// Split a pattern at unbounded gaps (`*`, `{n-}`) into parts that are each
/// anchored on their own; matching one part then never has to search to the
/// end of the file. Parts without a 4-byte literal stay joined to a neighbour:
/// a short piece like `000000` would fire constantly as a separate part.
fn split_parts(elems: &[Elem], fullword: bool) -> Vec<(Vec<Elem>, u32)> {
    let mut parts: Vec<(Vec<Elem>, u32)> = vec![(Vec::new(), 0)];
    if !fullword {
        for e in elems {
            if let Elem::Skip(lo, pattern::UNBOUNDED) = e {
                if !parts.last().unwrap().0.is_empty() {
                    parts.push((Vec::new(), *lo));
                    continue;
                }
            }
            parts.last_mut().unwrap().0.push(e.clone());
        }
    } else {
        parts[0].0 = elems.to_vec();
    }
    // merge parts that cannot be anchored into the previous part (or the next, for the first)
    let mut out: Vec<(Vec<Elem>, u32)> = Vec::new();
    let mut pending: Option<(Vec<Elem>, u32)> = None;
    for (els, gap) in parts {
        let (els, gap) = match pending.take() {
            Some((mut p, pgap)) => {
                p.push(Elem::Skip(gap, pattern::UNBOUNDED));
                p.extend(els);
                (p, pgap)
            }
            None => (els, gap),
        };
        if !pattern::has_window(&els, 4) {
            if let Some(last) = out.last_mut() {
                last.0.push(Elem::Skip(gap, pattern::UNBOUNDED));
                last.0.extend(els);
            } else {
                pending = Some((els, gap));
            }
        } else {
            out.push((els, gap));
        }
    }
    if let Some((els, gap)) = pending {
        out.push((els, gap)); // unreachable in practice: callers check for an anchor first
    }
    if let Some(first) = out.first_mut() {
        first.1 = 0;
    }
    out
}

struct HashEnt {
    hash: [u8; 32],
    size: u32,
    name: u32,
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
    progs: Vec<u8>,
    sub_map: HashMap<SubKey, u32>,
    subs: Vec<SubInfo>,
    hashes: Vec<Vec<HashEnt>>, // index kind*3+algo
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
        if let Some(r) = t.strip_prefix('+') {
            num(r)
        } else if let Some(r) = t.strip_prefix('-') {
            Ok(-num(r)?)
        } else {
            bail!("bad offset {s:?}")
        }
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

/// Parse a logical-signature expression into stack bytecode.
struct ExprParser<'a> {
    s: &'a [u8],
    i: usize,
    out: Vec<u8>,
    max_sub: usize,
}

impl ExprParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn num(&mut self) -> Result<u32> {
        let st = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        if st == self.i {
            bail!("expected number in expression");
        }
        Ok(std::str::from_utf8(&self.s[st..self.i])?.parse()?)
    }
    fn or(&mut self) -> Result<()> {
        self.and()?;
        while self.peek() == Some(b'|') {
            self.i += 1;
            self.and()?;
            self.out.push(EX_OR);
        }
        Ok(())
    }
    fn and(&mut self) -> Result<()> {
        self.cmp()?;
        while self.peek() == Some(b'&') {
            self.i += 1;
            self.cmp()?;
            self.out.push(EX_AND);
        }
        Ok(())
    }
    fn cmp(&mut self) -> Result<()> {
        self.primary()?;
        if let Some(op @ (b'=' | b'>' | b'<')) = self.peek() {
            self.i += 1;
            let n = self.num()?;
            let m = if self.peek() == Some(b',') {
                self.i += 1;
                self.num()?
            } else {
                u32::MAX
            };
            self.out.push(EX_CMP);
            self.out.push(op);
            self.out.extend_from_slice(&n.to_le_bytes());
            self.out.extend_from_slice(&m.to_le_bytes());
        }
        Ok(())
    }
    fn primary(&mut self) -> Result<()> {
        if self.peek() == Some(b'(') {
            self.i += 1;
            self.or()?;
            if self.peek() != Some(b')') {
                bail!("unbalanced parentheses");
            }
            self.i += 1;
            return Ok(());
        }
        let n = self.num()? as usize;
        if n >= 64 {
            bail!("subsignature index too large");
        }
        self.max_sub = self.max_sub.max(n + 1);
        self.out.push(EX_SUB);
        self.out.push(n as u8);
        Ok(())
    }
}

fn parse_range(v: &str) -> Result<(u32, u32)> {
    let p = |t: &str| t.trim().parse::<u32>().map_err(|_| anyhow::anyhow!("bad range {v:?}"));
    Ok(match v.split_once('-') {
        Some((a, b)) => (p(a)?, p(b)?),
        None => {
            let x = p(v)?;
            (x, x)
        }
    })
}

/// A parsed but not yet registered subsignature variant.
struct Variant {
    elems: Vec<Elem>,
    off: Offset,
    flags: u8,
}

fn subsig_variants(raw: &str) -> Result<Vec<Variant>> {
    if raw.contains('/') {
        bail!("pcre subsignature");
    }
    if raw.starts_with("fuzzy_img#") {
        bail!("fuzzy image hash subsignature");
    }
    if raw.contains('$') {
        bail!("macro subsignature");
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
    if hex.bytes().next().is_some_and(|c| c.is_ascii_digit()) && hex.contains('(') && (hex.contains("#") || hex.contains(">>") || hex.contains("<<")) {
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
    let flags = (if nocase { SP_NOCASE } else { 0 }) | (if fullword { SP_FULLWORD } else { 0 });
    let mut out = Vec::new();
    if !wide || ascii {
        out.push(Variant { elems: base.clone(), off, flags });
    }
    if wide {
        out.push(Variant { elems: pattern::widen(&base), off, flags });
    }
    for v in &mut out {
        if nocase {
            pattern::lowercase(&mut v.elems);
        }
        if !pattern::anchorable(&v.elems) {
            bail!("no 3-byte literal to anchor on");
        }
    }
    Ok(out)
}

impl Builder {
    fn new() -> Self {
        Builder {
            stats: Stats::default(),
            ignore: HashSet::new(),
            names: vec![0], // offset 0 = empty name
            sigs: Vec::new(),
            nsigs: 0,
            cons: Vec::new(),
            ncons: 0,
            exprs: Vec::new(),
            progs: Vec::new(),
            sub_map: HashMap::new(),
            subs: Vec::new(),
            hashes: (0..9).map(|_| Vec::new()).collect(),
            infos: Vec::new(),
        }
    }

    fn add_name(&mut self, name: &str) -> u32 {
        let off = self.names.len() as u32;
        self.names.extend_from_slice(name.as_bytes());
        self.names.push(0);
        off
    }

    fn ignored(&self, name: &str) -> bool {
        self.ignore.contains(name)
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
        self.hashes[(kind * 3 + algo) as usize].push(HashEnt { hash, size, name });
        self.stats.ok(what);
    }

    fn register_sub(&mut self, v: &Variant, target: u8, sref: u32) {
        let mut prog = Vec::new();
        pattern::serialize(&v.elems, &mut prog);
        let key = SubKey { prog, off: v.off, flags: v.flags, target };
        if let Some(&id) = self.sub_map.get(&key) {
            self.subs[id as usize].refs.push(sref);
            return;
        }
        let id = self.subs.len() as u32;
        let mut parts = Vec::new();
        for (elems, gap) in split_parts(&v.elems, v.flags & SP_FULLWORD != 0) {
            let prog_off = self.progs.len() as u32;
            pattern::serialize(&elems, &mut self.progs);
            parts.push(Part { prog_off, prog_len: self.progs.len() as u32 - prog_off, gap });
        }
        self.subs.push(SubInfo { parts, off: v.off, flags: v.flags, target, refs: vec![sref] });
        self.sub_map.insert(key, id);
    }

    fn push_sig(&mut self, name: &str, kind: u8, nsub: usize, expr: &[u8], cons: Option<[u32; 7]>) -> u32 {
        let id = self.nsigs;
        self.nsigs += 1;
        let name_off = self.add_name(name);
        let expr_off = self.exprs.len() as u32;
        self.exprs.extend_from_slice(expr);
        let cons_idx = match cons {
            Some(c) => {
                for x in c {
                    self.cons.extend_from_slice(&x.to_le_bytes());
                }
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
        id
    }

    fn add_ndb(&mut self, line: &str) -> Result<()> {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 4 {
            bail!("ndb: too few fields");
        }
        let (name, target, off, hex) = (f[0], f[1], f[2], f[3]);
        if self.ignored(name) {
            bail!("ignored by .ign/.ign2");
        }
        let target: u8 = target.parse().context("ndb target")?;
        if target > 12 {
            bail!("ndb: unknown target");
        }
        let off = parse_offset(off)?;
        let elems = pattern::parse(hex)?;
        if !pattern::anchorable(&elems) {
            bail!("no 3-byte literal to anchor on");
        }
        let id = self.push_sig(name, KIND_NDB, 1, &[], None);
        self.register_sub(&Variant { elems, off, flags: 0 }, target, id << 6);
        Ok(())
    }

    fn add_ldb(&mut self, line: &str) -> Result<()> {
        let f: Vec<&str> = line.split(';').collect();
        if f.len() < 4 {
            bail!("ldb: too few fields");
        }
        let name = f[0];
        if self.ignored(name) {
            bail!("ignored by .ign/.ign2");
        }
        let mut target: Option<u8> = None;
        let mut cons = [0, u32::MAX, 0, u32::MAX, 0, u32::MAX, CONT_NONE];
        let mut has_cons = false;
        for kv in f[1].split(',') {
            let (k, v) = kv.split_once(':').ok_or_else(|| anyhow::anyhow!("bad TDB"))?;
            match k {
                "Target" => target = Some(v.parse().context("Target")?),
                "Engine" => {}
                "FileSize" => {
                    (cons[0], cons[1]) = parse_range(v)?;
                    has_cons = true;
                }
                "EntryPoint" => {
                    (cons[2], cons[3]) = parse_range(v)?;
                    has_cons = true;
                }
                "NumberOfSections" => {
                    (cons[4], cons[5]) = parse_range(v)?;
                    has_cons = true;
                }
                "Container" => {
                    cons[6] = match v {
                        "CL_TYPE_ZIP" => CONT_ZIP,
                        "CL_TYPE_OOXML_WORD" => CONT_OOXML_WORD,
                        "CL_TYPE_OOXML_XL" => CONT_OOXML_XL,
                        "CL_TYPE_OOXML_PPT" => CONT_OOXML_PPT,
                        "CL_TYPE_ANY" => CONT_ANY,
                        _ => bail!("container type {v} not supported"),
                    };
                    has_cons = true;
                }
                other => bail!("TDB key {other} not supported"),
            }
        }
        let target = target.ok_or_else(|| anyhow::anyhow!("ldb without Target"))?;
        if target > 12 {
            bail!("ldb: unknown target");
        }
        let mut ep = ExprParser { s: f[2].as_bytes(), i: 0, out: Vec::new(), max_sub: 0 };
        ep.or()?;
        if ep.i != ep.s.len() {
            bail!("trailing characters in expression");
        }
        let subs = &f[3..];
        if ep.max_sub > subs.len() || subs.len() > 64 {
            bail!("expression references missing subsignature");
        }
        let mut variants = Vec::with_capacity(subs.len());
        for s in subs {
            variants.push(subsig_variants(s)?);
        }
        let id = self.push_sig(name, KIND_LDB, subs.len(), &ep.out, has_cons.then_some(cons));
        for (idx, vs) in variants.iter().enumerate() {
            for v in vs {
                self.register_sub(v, target, (id << 6) | idx as u32);
            }
        }
        Ok(())
    }

    fn member(&mut self, name: &str, data: &[u8], pass: u8) -> Result<()> {
        let ext = Path::new(name).extension().and_then(|e| e.to_str()).unwrap_or("").to_string();
        let text = String::from_utf8_lossy(data);
        let lines = text.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !l.is_empty() && !l.starts_with('#'));
        if pass == 0 {
            match ext.as_str() {
                "ign2" => {
                    for l in lines {
                        self.ignore.insert(l.split(':').next().unwrap_or("").to_string());
                    }
                }
                "ign" => {
                    for l in lines {
                        if let Some(n) = l.split(':').nth(2) {
                            self.ignore.insert(n.to_string());
                        }
                    }
                }
                _ => {}
            }
            return Ok(());
        }
        match ext.as_str() {
            "hdb" | "hsb" => {
                for l in lines {
                    let f: Vec<&str> = l.split(':').collect();
                    if f.len() >= 3 {
                        self.add_hash(HK_FILE, f[0], f[1], f[2], "file hash (hdb/hsb)");
                    } else {
                        self.stats.skip("hdb/hsb: malformed");
                    }
                }
            }
            "mdb" | "msb" => {
                for l in lines {
                    let f: Vec<&str> = l.split(':').collect();
                    if f.len() >= 3 {
                        self.add_hash(HK_PESECT, f[1], f[0], f[2], "PE section hash (mdb/msb)");
                    } else {
                        self.stats.skip("mdb/msb: malformed");
                    }
                }
            }
            "fp" | "sfp" => {
                for l in lines {
                    let f: Vec<&str> = l.split(':').collect();
                    if f.len() >= 2 {
                        self.add_hash(HK_FP, f[0], f[1], "", "allow-list hash (fp/sfp)");
                    }
                }
            }
            "ndb" => {
                for l in lines {
                    match self.add_ndb(l) {
                        Ok(()) => self.stats.ok("body signature (ndb)"),
                        Err(e) => self.stats.skip(format!("ndb: {e}")),
                    }
                }
            }
            "ldb" => {
                for l in lines {
                    match self.add_ldb(l) {
                        Ok(()) => self.stats.ok("logical signature (ldb)"),
                        Err(e) => self.stats.skip(format!("ldb: {e}")),
                    }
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
                    if pass == 1 {
                        self.stats.skip("bytecode database (not supported)");
                    }
                    return Ok(());
                }
                let info = cvd::read_container(p, &mut |name, data| self.member(name, data, pass))?;
                if pass == 1 {
                    self.infos.push(info);
                }
            }
            "cud" | "sign" | "dat" => {}
            _ => {
                let data = std::fs::read(p)?;
                let name = p.file_name().unwrap().to_string_lossy().to_string();
                self.member(&name, &data, pass)?;
            }
        }
        Ok(())
    }

    /// Pick an anchor per subpattern (the 4-byte window least likely to occur
    /// in ordinary files), plus confirmation bytes at a fixed distance from it.
    fn choose_anchors(&self) -> Vec<Vec<Anchor>> {
        let prog = |p: &Part| &self.progs[p.prog_off as usize..(p.prog_off + p.prog_len) as usize];
        // 4-byte windows when the part has one; otherwise 3-byte windows (short anchors)
        let decode_cands = |p: &Part| -> (Vec<(u16, u16, u32)>, bool) {
            let evs = pattern::decode(prog(p));
            let four = pattern::anchor_windows(&evs, 4);
            if four.is_empty() {
                (pattern::anchor_windows(&evs, 3), true)
            } else {
                (four, false)
            }
        };
        let mut freq: HashMap<(u8, u32), u32> = HashMap::new();
        for s in &self.subs {
            for p in &s.parts {
                let mut seen = HashSet::new();
                for (_, _, k) in decode_cands(p).0 {
                    if seen.insert(k) {
                        *freq.entry((s.target, k)).or_default() += 1;
                    }
                }
            }
        }
        self.subs
            .iter()
            .map(|s| {
                s.parts
                    .iter()
                    .map(|p| {
                        let (cands, short) = decode_cands(p);
                        let (elem, byte, key) = cands
                            .into_iter()
                            .max_by_key(|&(_, _, k)| (window_rarity(k), std::cmp::Reverse(freq[&(s.target, k)].min(64))))
                            .expect("anchor candidates checked at parse time");
                        let evs = pattern::decode(prog(p));
                        let (conf_rel, conf_val, conf_mask) = confirmation(&evs, elem as usize, byte as usize);
                        Anchor { elem, byte, key, short, conf_rel, conf_val, conf_mask }
                    })
                    .collect()
            })
            .collect()
    }

    fn write(mut self, out: &Path) -> Result<()> {
        let mut sections: Vec<(u32, Vec<u8>)> = Vec::new();

        let mut meta = String::new();
        for i in &self.infos {
            meta.push_str(&format!("{}:{}:{}\n", i.name, i.version, i.date));
        }
        sections.push((SEC_META, meta.into_bytes()));

        // subpatterns + refs
        let anchors = self.choose_anchors();
        let mut subrecs = Vec::with_capacity(self.subs.len() * SUBPAT_SIZE);
        let mut refs: Vec<u8> = Vec::new();
        let mut tables: BTreeMap<u32, Vec<[u32; 4]>> = BTreeMap::new();
        let mut rec_id: u32 = 0;
        for (s, anchors) in self.subs.iter().zip(&anchors) {
            let group = rec_id;
            let nparts = s.parts.len() as u16;
            for (pi, (p, a)) in s.parts.iter().zip(anchors).enumerate() {
                let refs_off = (refs.len() / 4) as u32;
                let nrefs = if pi == 0 { s.refs.len() as u32 } else { 0 };
                if pi == 0 {
                    for r in &s.refs {
                        refs.extend_from_slice(&r.to_le_bytes());
                    }
                }
                // the signature offset constrains where the first part starts
                let off = if pi == 0 { s.off } else { Offset { kind: OFF_ANY, sec: 0, a: 0, b: 0 } };
                subrecs.extend_from_slice(&p.prog_off.to_le_bytes());
                subrecs.extend_from_slice(&p.prog_len.to_le_bytes());
                subrecs.extend_from_slice(&refs_off.to_le_bytes());
                subrecs.extend_from_slice(&nrefs.to_le_bytes());
                subrecs.extend_from_slice(&off.a.to_le_bytes());
                subrecs.extend_from_slice(&off.b.to_le_bytes());
                subrecs.extend_from_slice(&a.elem.to_le_bytes());
                subrecs.extend_from_slice(&a.byte.to_le_bytes());
                subrecs.push(off.kind);
                subrecs.push(off.sec);
                subrecs.push(s.flags);
                subrecs.push(s.target);
                subrecs.extend_from_slice(&group.to_le_bytes());
                subrecs.extend_from_slice(&p.gap.to_le_bytes());
                subrecs.extend_from_slice(&(pi as u16).to_le_bytes());
                subrecs.extend_from_slice(&nparts.to_le_bytes());
                subrecs.extend_from_slice(&[0u8; 4]);
                let nocase = s.flags & SP_NOCASE != 0;
                tables.entry(if a.short { SEC_SHORT } else { SEC_ANCHOR } + s.target as u32 * 2 + nocase as u32).or_default().push([a.key, rec_id | ((a.conf_rel as u8 as u32) << 24), a.conf_val, a.conf_mask]);
                rec_id += 1;
            }
        }
        assert!(rec_id < 1 << 24, "too many subpatterns for the anchor table format");
        let nsubs = self.subs.len();
        let nsplit = self.subs.iter().filter(|s| s.parts.len() > 1).count();
        let nrefs = refs.len() / 4;
        self.sub_map = HashMap::new();
        self.subs = Vec::new();
        sections.push((SEC_SUBPATS, subrecs));
        sections.push((SEC_REFS, refs));
        sections.push((SEC_PROGS, std::mem::take(&mut self.progs)));
        sections.push((SEC_SIGS, std::mem::take(&mut self.sigs)));
        sections.push((SEC_CONS, std::mem::take(&mut self.cons)));
        sections.push((SEC_EXPRS, std::mem::take(&mut self.exprs)));

        let mut table_stats = Vec::new();
        for (id, mut ents) in tables {
            let n = ents.len();
            let ceil_log2 = |x: usize| usize::BITS - x.max(1).saturating_sub(1).leading_zeros();
            let bm_bits = ceil_log2(n * 16).clamp(12, 30);
            let bk_bits = ceil_log2(n).clamp(8, 28);
            let bucket = |k: u32| (mix32(k) >> (32 - bk_bits)) as usize;
            ents.sort_by_key(|e| (bucket(e[0]), e[0], e[1]));
            let mut bitmap = vec![0u8; (1usize << bm_bits) / 8];
            let mut starts = vec![0u32; (1usize << bk_bits) + 1];
            for e in &ents {
                let k = e[0];
                let bit = (mix32(k) >> (32 - bm_bits)) as usize;
                bitmap[bit >> 3] |= 1 << (bit & 7);
                starts[bucket(k) + 1] += 1;
            }
            for i in 1..starts.len() {
                starts[i] += starts[i - 1];
            }
            let mut b = Vec::with_capacity(16 + bitmap.len() + starts.len() * 4 + n * 16);
            for x in [bm_bits, bk_bits, n as u32, 0] {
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
            let (base, kind) = if id >= SEC_SHORT { (SEC_SHORT, "3-byte") } else { (SEC_ANCHOR, "4-byte") };
            let t = (id - base) / 2;
            table_stats.push(format!("target {t}{} ({kind}): {n} anchors, {} KiB", if id % 2 == 1 { " nocase" } else { "" }, b.len() / 1024));
            sections.push((id, b));
        }

        for (i, ents) in std::mem::take(&mut self.hashes).into_iter().enumerate() {
            if ents.is_empty() {
                continue;
            }
            let algo = i % 3;
            let hlen = HASH_LEN[algo];
            let mut ents = ents;
            ents.sort_by(|a, b| a.hash[..hlen].cmp(&b.hash[..hlen]).then(a.size.cmp(&b.size)));
            ents.dedup_by(|a, b| a.hash[..hlen] == b.hash[..hlen] && a.size == b.size);
            let wild = ents.iter().any(|e| e.size == u32::MAX);
            let mut sizes: Vec<u32> = ents.iter().map(|e| e.size).filter(|&s| s != u32::MAX).collect();
            sizes.sort_unstable();
            sizes.dedup();
            let mut index = vec![0u32; 65537];
            for e in &ents {
                index[(((e.hash[0] as usize) << 8) | e.hash[1] as usize) + 1] += 1;
            }
            for j in 1..index.len() {
                index[j] += index[j - 1];
            }
            let mut b = Vec::with_capacity(16 + sizes.len() * 4 + index.len() * 4 + ents.len() * (hlen + 8));
            for x in [ents.len() as u32, hlen as u32, wild as u32, sizes.len() as u32] {
                b.extend_from_slice(&x.to_le_bytes());
            }
            for s in sizes {
                b.extend_from_slice(&s.to_le_bytes());
            }
            for x in index {
                b.extend_from_slice(&x.to_le_bytes());
            }
            for e in &ents {
                b.extend_from_slice(&e.hash[..hlen]);
                b.extend_from_slice(&e.size.to_le_bytes());
                b.extend_from_slice(&e.name.to_le_bytes());
            }
            sections.push((SEC_HASH + i as u32, b));
        }
        sections.push((SEC_NAMES, std::mem::take(&mut self.names)));

        // write file atomically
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
        eprintln!("Unique content patterns: {nsubs} ({nsplit} split at unbounded gaps into {rec_id} anchored parts; {nrefs} references from {} signatures)", self.nsigs);
        for t in table_stats {
            eprintln!("  {t}");
        }
        eprintln!("Wrote {} ({:.1} MiB)", out.display(), size as f64 / 1048576.0);
        Ok(())
    }
}

pub fn compile(inputs: &[PathBuf], out: &Path) -> Result<()> {
    let mut files: Vec<PathBuf> = Vec::new();
    for p in inputs {
        if p.is_dir() {
            let mut v: Vec<PathBuf> = std::fs::read_dir(p)?.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.is_file()).collect();
            v.sort();
            // freshclam keeps either name.cvd or name.cld; prefer the .cld if both exist
            let stems_with_cld: HashSet<_> = v.iter().filter(|p| p.extension().is_some_and(|e| e == "cld")).filter_map(|p| p.file_stem().map(|s| s.to_owned())).collect();
            v.retain(|p| !(p.extension().is_some_and(|e| e == "cvd") && p.file_stem().is_some_and(|s| stems_with_cld.contains(s))));
            files.extend(v);
        } else {
            files.push(p.clone());
        }
    }
    if files.is_empty() {
        bail!("no database files found");
    }
    let mut b = Builder::new();
    for pass in 0..2 {
        for f in &files {
            b.load_path(f, pass).with_context(|| format!("loading {}", f.display()))?;
        }
    }
    b.write(out)
}
