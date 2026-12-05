//! ClamAV hex signature parsing, serialization and anchored matching.
//!
//! A signature is a list of elements. At compile time one literal window
//! ("anchor": 4, 3, or 2 bytes) is chosen per pattern; at scan time a hit on
//! the anchor triggers verification of the remaining elements forward and backward.

use anyhow::{bail, Result};

pub const UNBOUNDED: u32 = u32::MAX;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Elem {
    /// Byte values with per-byte masks (0xFF = exact, 0xF0/0x0F = nibble, 0 = any).
    Bytes(Vec<u8>, Vec<u8>),
    /// Gap of min..=max arbitrary bytes.
    Skip(u32, u32),
    /// Alternatives (values, masks); negated alternatives consume one byte not in the set.
    Alt(bool, Vec<(Vec<u8>, Vec<u8>)>),
    /// Word boundary assertion (ClamAV `(B)`).
    BoundB,
    /// Line boundary assertion (ClamAV `(L)`).
    BoundL,
}

fn hexval(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parse one hex pair, allowing `?` nibbles. Returns (value, mask).
fn parse_pair(a: u8, b: u8) -> Result<(u8, u8)> {
    let (hv, hm) = if a == b'?' { (0, 0) } else { (hexval(a).ok_or_else(|| anyhow::anyhow!("bad hex"))?, 0xF0) };
    let (lv, lm) = if b == b'?' { (0, 0) } else { (hexval(b).ok_or_else(|| anyhow::anyhow!("bad hex"))?, 0x0F) };
    Ok(((hv << 4) | lv, hm | lm))
}

fn parse_hex_run(s: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    if s.len() % 2 != 0 {
        bail!("odd hex length");
    }
    let mut v = Vec::with_capacity(s.len() / 2);
    let mut m = Vec::with_capacity(s.len() / 2);
    for p in s.chunks(2) {
        let (a, b) = parse_pair(p[0], p[1])?;
        v.push(a);
        m.push(b);
    }
    Ok((v, m))
}

fn parse_num(s: &str) -> Result<u32> {
    s.trim().parse::<u32>().map_err(|_| anyhow::anyhow!("bad number {s:?}"))
}

/// Parse a ClamAV hex signature body into elements.
pub fn parse(sig: &str) -> Result<Vec<Elem>> {
    parse_elems(sig, false)
}

/// Parse a hex signature body for its wide (`::w`) form, as ClamAV builds it: each byte, `??`
/// included, is followed by a NUL byte, while gaps (`{n}`, `{n-m}`, `{-n}`, `{n-}`, `[n-m]`,
/// `*`) keep their length in bytes.
pub fn parse_wide(sig: &str) -> Result<Vec<Elem>> {
    Ok(widen(&parse_elems(sig, true)?))
}

/// `keep_any`: a `??` always stays a (masked) byte instead of becoming a one-byte gap.
fn parse_elems(sig: &str, keep_any: bool) -> Result<Vec<Elem>> {
    let s = sig.as_bytes();
    let mut out: Vec<Elem> = Vec::new();
    let mut vals = Vec::new();
    let mut masks = Vec::new();
    let flush = |out: &mut Vec<Elem>, vals: &mut Vec<u8>, masks: &mut Vec<u8>| {
        if !vals.is_empty() {
            out.push(Elem::Bytes(std::mem::take(vals), std::mem::take(masks)));
        }
    };
    let push_skip = |out: &mut Vec<Elem>, lo: u32, hi: u32| {
        if let Some(Elem::Skip(a, b)) = out.last_mut() {
            *a = a.saturating_add(lo);
            *b = if *b == UNBOUNDED || hi == UNBOUNDED { UNBOUNDED } else { b.saturating_add(hi) };
        } else {
            out.push(Elem::Skip(lo, hi));
        }
    };
    let mut i = 0;
    while i < s.len() {
        let c = s[i];
        if hexval(c).is_some() || c == b'?' {
            if i + 1 >= s.len() {
                bail!("truncated hex");
            }
            let (v, m) = parse_pair(c, s[i + 1])?;
            if m == 0 && vals.is_empty() && !keep_any {
                push_skip(&mut out, 1, 1);
            } else {
                vals.push(v);
                masks.push(m);
            }
            i += 2;
            continue;
        }
        match c {
            b'*' => {
                flush(&mut out, &mut vals, &mut masks);
                push_skip(&mut out, 0, UNBOUNDED);
                i += 1;
            }
            b'{' | b'[' => {
                let close = if c == b'{' { b'}' } else { b']' };
                let end = s[i..].iter().position(|&x| x == close).ok_or_else(|| anyhow::anyhow!("unclosed range"))? + i;
                let body = std::str::from_utf8(&s[i + 1..end])?;
                let (lo, hi) = if let Some((a, b)) = body.split_once('-') {
                    let lo = if a.is_empty() { 0 } else { parse_num(a)? };
                    let hi = if b.is_empty() { UNBOUNDED } else { parse_num(b)? };
                    (lo, hi)
                } else {
                    let n = parse_num(body)?;
                    (n, n)
                };
                if hi != UNBOUNDED && hi < lo {
                    bail!("inverted range");
                }
                flush(&mut out, &mut vals, &mut masks);
                push_skip(&mut out, lo, hi);
                i = end + 1;
            }
            b'!' | b'(' => {
                let neg = c == b'!';
                let open = if neg { i + 1 } else { i };
                if s.get(open) != Some(&b'(') {
                    bail!("bad negation");
                }
                let end = s[open..].iter().position(|&x| x == b')').ok_or_else(|| anyhow::anyhow!("unclosed alt"))? + open;
                let body = &s[open + 1..end];
                flush(&mut out, &mut vals, &mut masks);
                match body {
                    b"B" if !neg => out.push(Elem::BoundB),
                    b"L" if !neg => out.push(Elem::BoundL),
                    _ => {
                        let mut alts = Vec::new();
                        for part in body.split(|&x| x == b'|') {
                            if part.is_empty() || part.iter().any(|&x| !(hexval(x).is_some() || x == b'?')) {
                                bail!("unsupported alternative");
                            }
                            alts.push(parse_hex_run(part)?);
                        }
                        if neg {
                            let len = alts.first().map_or(0, |(v, _)| v.len());
                            if len == 0 || alts.iter().any(|(v, _)| v.len() != len) {
                                bail!("unsupported negated alternative");
                            }
                        }
                        out.push(Elem::Alt(neg, alts));
                    }
                }
                i = end + 1;
            }
            _ => bail!("unsupported char {:?}", c as char),
        }
    }
    flush(&mut out, &mut vals, &mut masks);
    while matches!(out.last(), Some(Elem::Skip(0, _))) {
        out.pop();
    }
    if out.is_empty() {
        bail!("empty pattern");
    }
    Ok(out)
}

/// UTF-16LE ("wide") variant: every byte is followed by a NUL byte; gaps are unchanged.
fn widen(elems: &[Elem]) -> Vec<Elem> {
    fn w(v: &[u8], m: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut nv = Vec::with_capacity(v.len() * 2);
        let mut nm = Vec::with_capacity(v.len() * 2);
        for (a, b) in v.iter().zip(m) {
            nv.push(*a);
            nv.push(0);
            nm.push(*b);
            nm.push(0xFF);
        }
        (nv, nm)
    }
    let mut out = Vec::new();
    for e in elems {
        match e {
            Elem::Bytes(v, m) => {
                let (nv, nm) = w(v, m);
                out.push(Elem::Bytes(nv, nm));
            }
            Elem::Alt(true, alts) => {
                out.push(Elem::Alt(true, alts.iter().map(|(v, m)| w(v, m)).collect()));
            }
            Elem::Alt(false, alts) => out.push(Elem::Alt(false, alts.iter().map(|(v, m)| w(v, m)).collect())),
            other => out.push(other.clone()),
        }
    }
    let mut merged: Vec<Elem> = Vec::new();
    for e in out {
        if let (Some(Elem::Bytes(pv, pm)), Elem::Bytes(v, m)) = (merged.last_mut(), &e) {
            pv.extend_from_slice(v);
            pm.extend_from_slice(m);
            continue;
        }
        merged.push(e);
    }
    merged
}

/// Lowercase exact ASCII letters so nocase matching can compare against a lowered buffer byte.
pub fn lowercase(elems: &mut [Elem]) {
    let low = |v: &mut Vec<u8>, m: &[u8]| {
        for (x, mm) in v.iter_mut().zip(m) {
            if *mm == 0xFF {
                x.make_ascii_lowercase();
            }
        }
    };
    for e in elems {
        match e {
            Elem::Bytes(v, m) => low(v, m),
            Elem::Alt(_, alts) => {
                for (v, m) in alts {
                    let mc = m.clone();
                    low(v, &mc);
                }
            }
            _ => {}
        }
    }
}

// ---------- serialization ----------

/// Whether `serialize` can store `elems` exactly: literal, alternative and element counts must fit
/// the u16 length fields (and the u16 anchor element / byte positions of a subpattern record).
pub fn fits_encoding(elems: &[Elem]) -> bool {
    let fits = |n: usize| n <= u16::MAX as usize;
    fits(elems.len())
        && elems.iter().all(|e| match e {
            Elem::Bytes(v, _) => fits(v.len()),
            Elem::Alt(_, alts) => fits(alts.len()) && alts.iter().all(|(v, _)| fits(v.len())),
            _ => true,
        })
}

pub fn serialize(elems: &[Elem], out: &mut Vec<u8>) {
    for e in elems {
        match e {
            Elem::Bytes(v, m) => {
                out.push(1);
                out.extend_from_slice(&(v.len() as u16).to_le_bytes());
                if m.iter().all(|&x| x == 0xFF) {
                    out.push(1);
                    out.extend_from_slice(v);
                } else {
                    out.push(0);
                    out.extend_from_slice(v);
                    out.extend_from_slice(m);
                }
            }
            Elem::Skip(a, b) => {
                out.push(2);
                out.extend_from_slice(&a.to_le_bytes());
                out.extend_from_slice(&b.to_le_bytes());
            }
            Elem::Alt(neg, alts) => {
                out.push(3);
                out.push(*neg as u8);
                out.extend_from_slice(&(alts.len() as u16).to_le_bytes());
                for (v, m) in alts {
                    out.extend_from_slice(&(v.len() as u16).to_le_bytes());
                    out.extend_from_slice(v);
                    out.extend_from_slice(m);
                }
            }
            Elem::BoundB => out.push(4),
            Elem::BoundL => out.push(5),
        }
    }
}

/// Borrowed, decoded element view over a serialized program.
#[derive(Debug)]
pub enum EV<'a> {
    Bytes(&'a [u8], Option<&'a [u8]>),
    Skip(u32, u32),
    Alt(bool, Vec<(&'a [u8], &'a [u8])>),
    B,
    L,
}

/// Safely decode a serialized program into `out` (reusing allocation).
/// Returns false if the bytecode is malformed/truncated.
pub fn decode_into<'a>(p: &'a [u8], out: &mut Vec<EV<'a>>) -> bool {
    out.clear();
    let mut i = 0;
    let u16at = |idx: usize| -> Option<usize> {
        let s = p.get(idx..idx + 2)?;
        Some(u16::from_le_bytes([s[0], s[1]]) as usize)
    };
    let u32at = |idx: usize| -> Option<u32> {
        let s = p.get(idx..idx + 4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    while i < p.len() {
        match p[i] {
            1 => {
                let Some(n) = u16at(i + 1) else { return false };
                let Some(&ex) = p.get(i + 3) else { return false };
                let exact = ex == 1;
                let Some(v) = p.get(i + 4..i + 4 + n) else { return false };
                if exact {
                    out.push(EV::Bytes(v, None));
                    i += 4 + n;
                } else {
                    let Some(m) = p.get(i + 4 + n..i + 4 + 2 * n) else { return false };
                    out.push(EV::Bytes(v, Some(m)));
                    i += 4 + 2 * n;
                }
            }
            2 => {
                let (Some(a), Some(b)) = (u32at(i + 1), u32at(i + 5)) else { return false };
                out.push(EV::Skip(a, b));
                i += 9;
            }
            3 => {
                let Some(&ng) = p.get(i + 1) else { return false };
                let Some(cnt) = u16at(i + 2) else { return false };
                let mut j = i + 4;
                let mut alts = Vec::with_capacity(cnt.min(64));
                for _ in 0..cnt {
                    let Some(n) = u16at(j) else { return false };
                    let Some(v) = p.get(j + 2..j + 2 + n) else { return false };
                    let Some(m) = p.get(j + 2 + n..j + 2 + 2 * n) else { return false };
                    alts.push((v, m));
                    j += 2 + 2 * n;
                }
                out.push(EV::Alt(ng == 1, alts));
                i = j;
            }
            4 => {
                out.push(EV::B);
                i += 1;
            }
            5 => {
                out.push(EV::L);
                i += 1;
            }
            _ => return false,
        }
    }
    true
}

pub fn decode(p: &[u8]) -> Vec<EV<'_>> {
    let mut out = Vec::new();
    decode_into(p, &mut out);
    out
}

// ---------- matching ----------

pub static LOWER: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = (i as u8).to_ascii_lowercase();
        i += 1;
    }
    t
};

#[inline(always)]
pub fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

pub struct Matcher<'a> {
    pub buf: &'a [u8],
    pub nocase: bool,
    pub budget: u32,
    /// `bwd` tries the positions a bounded gap allows from the one nearest the start of the
    /// buffer on, so the first start it accepts is the earliest. Otherwise (and always for an
    /// unbounded gap) it tries them from the one nearest `pos` on.
    pub earliest: bool,
}

impl<'a> Matcher<'a> {
    #[inline(always)]
    fn byte_eq(&self, b: u8, v: u8, m: u8) -> bool {
        let b = if self.nocase { LOWER[b as usize] } else { b };
        (b & m) == (v & m)
    }

    #[inline]
    pub fn bytes_at(&self, pos: usize, v: &[u8], m: Option<&[u8]>) -> bool {
        if pos + v.len() > self.buf.len() {
            return false;
        }
        let hay = &self.buf[pos..pos + v.len()];
        match m {
            None if !self.nocase => hay == v,
            None => hay.iter().zip(v).all(|(&b, &x)| LOWER[b as usize] == x),
            Some(m) => hay.iter().zip(v.iter().zip(m)).all(|(&b, (&x, &mm))| self.byte_eq(b, x, mm)),
        }
    }

    fn boundary_b(&self, pos: usize) -> bool {
        pos == 0 || pos >= self.buf.len() || !is_word(self.buf[pos - 1]) || !is_word(self.buf[pos])
    }

    fn boundary_l(&self, pos: usize) -> bool {
        let nl = |b: u8| b == b'\n' || b == b'\r';
        pos == 0 || pos >= self.buf.len() || nl(self.buf[pos - 1]) || nl(self.buf[pos])
    }

    #[inline(always)]
    fn tick(&mut self) -> bool {
        if self.budget == 0 {
            return false;
        }
        self.budget -= 1;
        true
    }

    /// Match `els[i..]` forward starting at `pos`; `accept` receives the end position.
    pub fn fwd(&mut self, els: &[EV], i: usize, pos: usize, accept: &mut dyn FnMut(usize) -> bool) -> bool {
        if !self.tick() {
            return false;
        }
        if i == els.len() {
            return accept(pos);
        }
        if let EV::Skip(_, UNBOUNDED) = els[i] {
            if let Some(j) = (i + 1..els.len()).find(|&k| matches!(els[k], EV::Skip(_, UNBOUNDED))) {
                let mut seg_end = 0;
                if !self.fwd(&els[..j], i, pos, &mut |e| {
                    seg_end = e;
                    true
                }) {
                    return false;
                }
                return self.fwd(els, j, seg_end, accept);
            }
        }
        match &els[i] {
            EV::Bytes(v, m) => self.bytes_at(pos, v, *m) && self.fwd(els, i + 1, pos + v.len(), accept),
            EV::B => self.boundary_b(pos) && self.fwd(els, i + 1, pos, accept),
            EV::L => self.boundary_l(pos) && self.fwd(els, i + 1, pos, accept),
            EV::Alt(neg, alts) => {
                if *neg {
                    let len = alts.first().map_or(0, |(v, _)| v.len());
                    if len == 0 || pos + len > self.buf.len() {
                        return false;
                    }
                    if alts.iter().any(|(v, m)| self.bytes_at(pos, v, Some(m))) {
                        return false;
                    }
                    return self.fwd(els, i + 1, pos + len, accept);
                }
                for (v, m) in alts {
                    if self.bytes_at(pos, v, Some(m)) && self.fwd(els, i + 1, pos + v.len(), accept) {
                        return true;
                    }
                }
                false
            }
            EV::Skip(lo, hi) => {
                let lo = *lo as usize;
                if pos + lo > self.buf.len() {
                    return false;
                }
                let maxpos = if *hi == UNBOUNDED { self.buf.len() } else { pos.saturating_add(*hi as usize).min(self.buf.len()) };
                let start = pos + lo;
                // Fast path: next element is an exact literal; use SIMD memmem / memchr.
                if let Some(EV::Bytes(v, None)) = els.get(i + 1) {
                    if v.is_empty() {
                        return self.fwd(els, i + 1, start, accept);
                    }
                    let end = maxpos.saturating_add(v.len()).min(self.buf.len());
                    if start + v.len() > end {
                        return false;
                    }
                    let hay = &self.buf[start..end];
                    if !self.nocase && v.len() >= 2 {
                        let finder = memchr::memmem::Finder::new(v);
                        let mut cur = 0usize;
                        while let Some(rel) = finder.find(&hay[cur..]) {
                            let off = cur + rel;
                            cur = off + 1;
                            let p = start + off;
                            if p > maxpos {
                                break;
                            }
                            if !self.tick() {
                                return false;
                            }
                            if self.fwd(els, i + 2, p + v.len(), accept) {
                                return true;
                            }
                        }
                        return false;
                    }
                    let first = v[0];
                    let search_end = (maxpos + 1).min(self.buf.len());
                    if start >= search_end {
                        return false;
                    }
                    let hay1 = &self.buf[start..search_end];
                    if self.nocase && first.is_ascii_alphabetic() {
                        for off in memchr::memchr2_iter(first, first.to_ascii_uppercase(), hay1) {
                            if !self.tick() {
                                return false;
                            }
                            if self.fwd(els, i + 1, start + off, accept) {
                                return true;
                            }
                        }
                    } else {
                        for off in memchr::memchr_iter(first, hay1) {
                            if !self.tick() {
                                return false;
                            }
                            if self.fwd(els, i + 1, start + off, accept) {
                                return true;
                            }
                        }
                    }
                    return false;
                }
                for p in start..=maxpos {
                    if self.fwd(els, i + 1, p, accept) {
                        return true;
                    }
                    if self.budget == 0 {
                        return false;
                    }
                }
                false
            }
        }
    }

    /// Match `els[..i]` backward so that the match ends at `pos`; `accept` receives the start position.
    pub fn bwd(&mut self, els: &[EV], i: usize, pos: usize, accept: &mut dyn FnMut(usize) -> bool) -> bool {
        if !self.tick() {
            return false;
        }
        if i == 0 {
            return accept(pos);
        }
        if let EV::Skip(_, UNBOUNDED) = els[i - 1] {
            if let Some(k) = (0..i - 1).rev().find(|&k| matches!(els[k], EV::Skip(_, UNBOUNDED))) {
                let sub = &els[k + 1..];
                let mut seg_start = 0;
                // the segment's latest start leaves the most room for what lies before the gap
                let earliest = std::mem::replace(&mut self.earliest, false);
                let found = self.bwd(sub, i - (k + 1), pos, &mut |s| {
                    seg_start = s;
                    true
                });
                self.earliest = earliest;
                if !found {
                    return false;
                }
                return self.bwd(els, k + 1, seg_start, accept);
            }
        }
        match &els[i - 1] {
            EV::Bytes(v, m) => pos >= v.len() && self.bytes_at(pos - v.len(), v, *m) && self.bwd(els, i - 1, pos - v.len(), accept),
            EV::B => self.boundary_b(pos) && self.bwd(els, i - 1, pos, accept),
            EV::L => self.boundary_l(pos) && self.bwd(els, i - 1, pos, accept),
            EV::Alt(neg, alts) => {
                if *neg {
                    let len = alts.first().map_or(0, |(v, _)| v.len());
                    if len == 0 || pos < len {
                        return false;
                    }
                    if alts.iter().any(|(v, m)| self.bytes_at(pos - len, v, Some(m))) {
                        return false;
                    }
                    return self.bwd(els, i - 1, pos - len, accept);
                }
                for (v, m) in alts {
                    if pos >= v.len() && self.bytes_at(pos - v.len(), v, Some(m)) && self.bwd(els, i - 1, pos - v.len(), accept) {
                        return true;
                    }
                }
                false
            }
            EV::Skip(lo, hi) => {
                let lo = *lo as usize;
                if pos < lo {
                    return false;
                }
                let start = pos - lo;
                let minpos = if *hi == UNBOUNDED { 0 } else { pos.saturating_sub(*hi as usize) };
                if minpos > start {
                    // a gap whose maximum is below its minimum (only in a malformed database)
                    return false;
                }
                if let Some(EV::Bytes(v, None)) = (i >= 2).then(|| &els[i - 2]) {
                    let Some(&last) = v.last() else {
                        return self.bwd(els, i - 1, start, accept);
                    };
                    if start == 0 || minpos >= start {
                        if minpos == start {
                            return self.bwd(els, i - 1, start, accept);
                        }
                        return false;
                    }
                    let lo_idx = minpos.saturating_sub(1);
                    let buf = self.buf;
                    let hay = &buf[lo_idx..start];
                    if self.earliest && *hi != UNBOUNDED {
                        // the same candidates as the reverse search below, earliest first
                        if !self.nocase && v.len() >= 2 {
                            let finder = memchr::memmem::Finder::new(v);
                            let mut cur = minpos.saturating_sub(v.len());
                            while let Some(off) = finder.find(&buf[cur..start]) {
                                let p = cur + off;
                                cur = p + 1;
                                if p + v.len() < minpos {
                                    continue;
                                }
                                if !self.tick() {
                                    return false;
                                }
                                if self.bwd(els, i - 2, p, accept) {
                                    return true;
                                }
                            }
                            return false;
                        }
                        if self.nocase && last.is_ascii_alphabetic() {
                            for off in memchr::memchr2_iter(last, last.to_ascii_uppercase(), hay) {
                                if !self.tick() {
                                    return false;
                                }
                                let endp = lo_idx + off + 1;
                                if endp >= minpos && self.bwd(els, i - 1, endp, accept) {
                                    return true;
                                }
                            }
                        } else {
                            for off in memchr::memchr_iter(last, hay) {
                                if !self.tick() {
                                    return false;
                                }
                                let endp = lo_idx + off + 1;
                                if endp >= minpos && self.bwd(els, i - 1, endp, accept) {
                                    return true;
                                }
                            }
                        }
                        return false;
                    }
                    // Zero-allocation reverse search (no Vec collect!)
                    if !self.nocase && v.len() >= 2 {
                        let base = minpos.saturating_sub(v.len());
                        let finder = memchr::memmem::FinderRev::new(v);
                        let mut cur_end = start;
                        while cur_end > base {
                            let Some(off) = finder.rfind(&buf[base..cur_end]) else { break };
                            let endp = base + off + v.len();
                            if endp < minpos {
                                break;
                            }
                            if !self.tick() {
                                return false;
                            }
                            if self.bwd(els, i - 2, base + off, accept) {
                                return true;
                            }
                            cur_end = endp - 1;
                        }
                        return false;
                    }
                    if self.nocase && last.is_ascii_alphabetic() {
                        for off in memchr::memrchr2_iter(last, last.to_ascii_uppercase(), hay) {
                            if !self.tick() {
                                return false;
                            }
                            let endp = lo_idx + off + 1;
                            if endp < minpos {
                                break;
                            }
                            if self.bwd(els, i - 1, endp, accept) {
                                return true;
                            }
                        }
                    } else {
                        for off in memchr::memrchr_iter(last, hay) {
                            if !self.tick() {
                                return false;
                            }
                            let endp = lo_idx + off + 1;
                            if endp < minpos {
                                break;
                            }
                            if self.bwd(els, i - 1, endp, accept) {
                                return true;
                            }
                        }
                    }
                    return false;
                }
                if self.earliest && *hi != UNBOUNDED {
                    for p in minpos..=start {
                        if self.bwd(els, i - 1, p, accept) {
                            return true;
                        }
                        if self.budget == 0 {
                            return false;
                        }
                    }
                    return false;
                }
                let mut p = start;
                loop {
                    if self.bwd(els, i - 1, p, accept) {
                        return true;
                    }
                    if p == minpos || self.budget == 0 {
                        return false;
                    }
                    p -= 1;
                }
            }
        }
    }
}

/// Exact windows of `width` (1, 2, 3, or 4) bytes usable as anchors:
/// (element index, byte offset, key). Unused top bytes are zero.
pub fn anchor_windows(evs: &[EV], width: usize) -> Vec<(u16, u16, u32)> {
    let mut out = Vec::new();
    for (ei, e) in evs.iter().enumerate() {
        if let EV::Bytes(v, m) = e {
            if v.len() < width {
                continue;
            }
            for off in 0..=v.len() - width {
                if m.is_none_or(|m| m[off..off + width].iter().all(|&x| x == 0xFF)) {
                    let mut k = [0u8; 4];
                    k[..width].copy_from_slice(&v[off..off + width]);
                    out.push((ei as u16, off as u16, u32::from_le_bytes(k)));
                }
            }
        }
    }
    out
}

/// Best exact literal window width (4, 3, 2, 1, or 0) available in `elems`.
pub fn max_window_width(elems: &[Elem]) -> usize {
    for w in [4usize, 3, 2, 1] {
        if elems.iter().any(|e| match e {
            Elem::Bytes(_, m) => m.windows(w).any(|win| win.iter().all(|&x| x == 0xFF)),
            _ => false,
        }) {
            return w;
        }
    }
    0
}
