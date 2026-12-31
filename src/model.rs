//! Clean-data byte n-gram model used by the compiler to estimate how often a byte window
//! occurs at a position of clean data (`src/model.bin`, built by `src/bin/gen_model.rs`).
//!
//! The prefilter scans three kinds of data, so the model has one part per data class:
//! `RAW` (objects as they are), `EXE` (PE, ELF and Mach-O objects) and `TEXT` (normalized,
//! lowercased text of text, HTML and mail objects). Each part holds, as costs (negative log2
//! probability at a position, in 1/8 bits):
//!
//! | bytes                | content                                                        |
//! |----------------------|----------------------------------------------------------------|
//! | 256                  | unigram costs                                                  |
//! | 65536                | bigram costs of the second byte given the first                |
//! | 4 * `TRI_ENTRIES`    | most frequent 3-grams, u32 LE `key << 8 \| cost`, sorted        |
//! | 4 * `QUAD_ENTRIES`   | most frequent 4-grams, u32 LE keys (first byte lowest), sorted |
//! | `QUAD_ENTRIES`       | their costs                                                    |
//! | 4 * `DF_ENTRIES`     | the 4-grams found in the most objects, u32 LE keys, sorted     |
//! | `DF_ENTRIES`         | cost of the share of objects containing each                   |
//! | 16                   | 3-gram, 4-gram, spread cut (u8 each), pad, n3, n4, nd (u32 LE) |
//!
//! An n-gram missing from its table is rarer than every kept one, so its cost is at least the
//! table's cut; beyond that it is estimated from the shorter n-grams. The spread table answers
//! a different question than the others: not how often a window occurs per position, but in how
//! many objects it occurs at all, which for strings present once in every file of a kind (a
//! format's boilerplate) is far more than their per-position frequency suggests.

use std::sync::{LazyLock, OnceLock};

pub const CLASSES: usize = 3;
pub const RAW: usize = 0;
pub const EXE: usize = 1;
pub const TEXT: usize = 2;
pub const TRI_ENTRIES: usize = 16384;
pub const QUAD_ENTRIES: usize = 32768;
pub const DF_ENTRIES: usize = 16384;
pub const CLASS_BYTES: usize = 256 + 65536 + 4 * TRI_ENTRIES + 5 * QUAD_ENTRIES + 5 * DF_ENTRIES + 16;

/// Window costs saturate here (2^-128): beyond it all estimates serve the compiler alike, and
/// long windows need no more lookups.
pub const MAX_COST: u32 = 1024;

static MODEL_BYTES: &[u8] = include_bytes!("model.bin");

/// Open-addressing map from an n-gram key to its cost, with a bit filter in front that answers
/// most lookups of missing keys (the common case) from a small, cache-resident bit set.
struct Table {
    slots: Vec<u64>,
    mask: usize,
    filter: Vec<u64>,
}

impl Table {
    const EMPTY: u64 = u64::MAX;
    const FILTER_SHIFT: u32 = 13;

    fn new(ents: impl Iterator<Item = (u32, u8)>, n: usize) -> Table {
        let size = (n * 2).next_power_of_two().max(16);
        let mut t = Table { slots: vec![Self::EMPTY; size], mask: size - 1, filter: vec![0; 1 << (32 - Self::FILTER_SHIFT - 6)] };
        for (k, c) in ents {
            let f = Self::filter_bit(k);
            t.filter[f >> 6] |= 1 << (f & 63);
            let mut i = Self::slot(k) & t.mask;
            while t.slots[i] != Self::EMPTY {
                i = (i + 1) & t.mask;
            }
            t.slots[i] = ((k as u64) << 8) | c as u64;
        }
        t
    }

    fn slot(k: u32) -> usize {
        (k.wrapping_mul(0x9E37_79B1) >> 7) as usize
    }

    fn filter_bit(k: u32) -> usize {
        (k.wrapping_mul(0x85EB_CA6B) >> Self::FILTER_SHIFT) as usize
    }

    #[inline]
    fn get(&self, k: u32) -> Option<u32> {
        let f = Self::filter_bit(k);
        if self.filter[f >> 6] & (1 << (f & 63)) == 0 {
            return None;
        }
        let mut i = Self::slot(k) & self.mask;
        loop {
            let s = self.slots[i];
            if s == Self::EMPTY {
                return None;
            }
            if (s >> 8) as u32 == k {
                return Some((s & 0xFF) as u32);
            }
            i = (i + 1) & self.mask;
        }
    }
}

struct ClassModel {
    uni: &'static [u8],
    bi: &'static [u8],
    tri: Table,
    quad: Table,
    /// Widespread 4-grams: cost of the share of objects that contain them.
    spread: Table,
    cut3: u32,
    cut4: u32,
}

impl ClassModel {
    fn load(b: &'static [u8]) -> ClassModel {
        let rd = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        let tri_off = 256 + 65536;
        let qk_off = tri_off + 4 * TRI_ENTRIES;
        let qc_off = qk_off + 4 * QUAD_ENTRIES;
        let dk_off = qc_off + QUAD_ENTRIES;
        let dc_off = dk_off + 4 * DF_ENTRIES;
        let tail = dc_off + DF_ENTRIES;
        let n3 = (rd(tail + 4) as usize).min(TRI_ENTRIES);
        let n4 = (rd(tail + 8) as usize).min(QUAD_ENTRIES);
        let nd = (rd(tail + 12) as usize).min(DF_ENTRIES);
        let tri = Table::new((0..n3).map(|i| rd(tri_off + 4 * i)).map(|e| (e >> 8, e as u8)), n3);
        let quad = Table::new((0..n4).map(|i| (rd(qk_off + 4 * i), b[qc_off + i])), n4);
        let spread = Table::new((0..nd).map(|i| (rd(dk_off + 4 * i), b[dc_off + i])), nd);
        ClassModel { uni: &b[..256], bi: &b[256..256 + 65536], tri, quad, spread, cut3: b[tail] as u32, cut4: b[tail + 1] as u32 }
    }

    #[inline]
    fn cond(&self, a: u8, b: u8) -> u32 {
        self.bi[((a as usize) << 8) | b as usize] as u32
    }

    fn cost3(&self, w: &[u8]) -> u32 {
        let k = ((w[0] as u32) << 16) | ((w[1] as u32) << 8) | w[2] as u32;
        self.tri.get(k).unwrap_or_else(|| (self.uni[w[0] as usize] as u32 + self.cond(w[0], w[1]) + self.cond(w[1], w[2])).max(self.cut3))
    }

    /// Cost of the 4-gram `w` whose first three bytes cost `c3`.
    fn cost4_after(&self, w: &[u8], c3: u32) -> u32 {
        self.quad.get(u32::from_le_bytes([w[0], w[1], w[2], w[3]])).unwrap_or((c3 + self.cond(w[2], w[3])).max(self.cut4))
    }

    /// Cost of `w` at a position (at most `MAX_COST`): exact up to two bytes, from the n-gram
    /// tables up to four, and as a chain of 4-grams (each byte given the three before it) beyond.
    fn cost(&self, w: &[u8]) -> u32 {
        let c = match w.len() {
            0 => 0,
            1 => self.uni[w[0] as usize] as u32,
            2 => self.uni[w[0] as usize] as u32 + self.cond(w[0], w[1]),
            3 => self.cost3(w),
            _ => {
                let mut c = self.cost4_after(w, self.cost3(w));
                for i in 4..w.len() {
                    if c >= MAX_COST { break; }
                    let c3 = self.cost3(&w[i - 3..i]);
                    c += self.cost4_after(&w[i - 3..=i], c3).saturating_sub(c3);
                }
                c
            }
        };
        c.min(MAX_COST)
    }
}

static MODEL: LazyLock<Vec<ClassModel>> = LazyLock::new(|| {
    assert_eq!(MODEL_BYTES.len(), CLASSES * CLASS_BYTES, "src/model.bin does not match the model layout; regenerate it with gen_model");
    MODEL_BYTES.as_chunks::<CLASS_BYTES>().0.iter().map(|c| ClassModel::load(c)).collect()
});

/// The data classes a target's patterns are scanned over, as a bit set of `1 << class`:
/// Target:7 runs on normalized text only, HTML and mail patterns on the raw and the normalized
/// form, executable targets on executables, all other targets on raw objects.
pub fn target_classes(target: u8) -> u8 {
    match target {
        7 => 1 << TEXT,
        t if t as u32 == crate::db::TARGET_TEXT_GENERIC => 1 << TEXT,
        3 | 4 => (1 << RAW) | (1 << TEXT),
        1 | 6 | 9 => 1 << EXE,
        _ => 1 << RAW,
    }
}

fn bits_to_prob(c: u32) -> f64 {
    (-(c as f64) / 8.0).exp2()
}

/// Calls `f` with each spelling of `w` the model counts: `w` itself and, when `case` and `w`
/// has letters, its uppercase and capitalized forms (once each).
fn spellings(w: &[u8], case: bool, mut f: impl FnMut(&[u8])) {
    f(w);
    let Some(first) = w.iter().position(u8::is_ascii_alphabetic).filter(|_| case) else { return };
    let (mut ubuf, mut cbuf) = ([0u8; 64], [0u8; 64]);
    let (mut uvec, mut cvec);
    let (upper, cap): (&mut [u8], &mut [u8]) = if w.len() <= 64 {
        (&mut ubuf[..w.len()], &mut cbuf[..w.len()])
    } else {
        uvec = w.to_vec();
        cvec = w.to_vec();
        (&mut uvec, &mut cvec)
    };
    upper.copy_from_slice(w);
    upper.make_ascii_uppercase();
    f(upper);
    cap.copy_from_slice(w);
    cap[first].make_ascii_uppercase();
    if cap != upper {
        f(cap);
    }
}

/// Estimated cost (negative log2 probability, 1/8 bits, at most `MAX_COST`) of the byte window
/// `w` occurring at a given position of clean data of the classes `classes` (see
/// `target_classes`). With `nocase` the window is lowercase and matches regardless of ASCII
/// case: on raw and executable data the lowercase, uppercase and capitalized spellings are
/// counted.
pub fn window_bits(classes: u8, w: &[u8], nocase: bool) -> u32 {
    let model = &*MODEL;
    let letters = nocase && w.iter().any(u8::is_ascii_alphabetic);
    if classes.count_ones() == 1 && (!letters || classes == 1 << TEXT) {
        return model[classes.trailing_zeros() as usize].cost(w);
    }
    let mut p = 0.0;
    for (c, m) in model.iter().enumerate() {
        if classes & (1 << c) != 0 {
            spellings(w, letters && c != TEXT, |x| p += bits_to_prob(m.cost(x)));
        }
    }
    ((-p.log2() * 8.0).round().max(0.0) as u32).min(MAX_COST)
}

/// Estimated share of clean objects of `classes` (as cost in 1/8 bits) containing the literal
/// `w` (at least 4 bytes; `nocase` as for `window_bits`): bounded by its least widespread
/// 4-byte window when all of them are in the spread table, None (fewer than the table's cut)
/// otherwise.
pub fn spread_bits(classes: u8, w: &[u8], nocase: bool) -> Option<u32> {
    if w.len() < 4 { return None; }
    let mut best: Option<u32> = None;
    for (c, m) in MODEL.iter().enumerate() {
        if classes & (1 << c) == 0 { continue; }
        spellings(w, nocase && c != TEXT, |x| {
            let spread = x.windows(4).try_fold(0, |acc, y| m.spread.get(u32::from_le_bytes([y[0], y[1], y[2], y[3]])).map(|c| acc.max(c)));
            if let Some(v) = spread {
                best = Some(best.map_or(v, |b| b.min(v)));
            }
        });
    }
    best
}

/// Unigram costs and conditional bigram costs (`[a << 8 | b]`) for `classes`: one class's own
/// tables, for several classes the lower (more likely) cost of them.
pub fn byte_costs(classes: u8) -> (&'static [u8], &'static [u8]) {
    static MERGED: [OnceLock<(Vec<u8>, Vec<u8>)>; 1 << CLASSES] = [const { OnceLock::new() }; 1 << CLASSES];
    let model = &*MODEL;
    if classes.count_ones() == 1 {
        let m = &model[classes.trailing_zeros() as usize];
        return (m.uni, m.bi);
    }
    let (uni, bi) = MERGED[classes as usize & ((1 << CLASSES) - 1)].get_or_init(|| {
        let parts: Vec<&ClassModel> = model.iter().enumerate().filter(|&(c, _)| classes & (1 << c) != 0).map(|(_, m)| m).collect();
        let merge = |f: &dyn Fn(&ClassModel) -> &[u8], n: usize| -> Vec<u8> {
            (0..n).map(|i| parts.iter().map(|m| f(m)[i]).min().unwrap_or(255)).collect()
        };
        (merge(&|m| m.uni, 256), merge(&|m| m.bi, 65536))
    });
    (uni, bi)
}
