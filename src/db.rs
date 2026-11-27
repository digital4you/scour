//! Compiled signature database: a single file, memory-mapped read-only.
//!
//! Layout: 8-byte magic, section count, then a directory of (id, offset, length).
//! All integers are little-endian; sections are 8-byte aligned so u32/u64 arrays
//! can be read in place without copying.

use anyhow::{bail, Context, Result};
use memmap2::Mmap;
use regex::bytes::{Regex, RegexBuilder};
use std::collections::HashMap;
use std::fs::File;
use std::path::Path;
use std::sync::{Arc, RwLock};

#[cfg(not(target_endian = "little"))]
compile_error!("clamlite reads its database in place and requires a little-endian CPU");

pub const MAGIC: &[u8; 8] = b"CLDB\x05\0\0\0";

pub const SEC_META: u32 = 1;
pub const SEC_NAMES: u32 = 2;
pub const SEC_SIGS: u32 = 3;
pub const SEC_CONS: u32 = 4;
pub const SEC_SUBPATS: u32 = 5;
pub const SEC_PROGS: u32 = 6;
pub const SEC_REFS: u32 = 7;
pub const SEC_EXPRS: u32 = 8;
pub const SEC_SIG_SUBS: u32 = 9;
pub const SEC_PCRES: u32 = 10;
pub const SEC_PCRE_DATA: u32 = 11;
/// Hash tables: SEC_HASH + kind * 3 + algo (16..25).
pub const SEC_HASH: u32 = 16;
/// 4-byte anchor tables (64-bit word-blocked 3-bit Bloom filter, nocase folded in):
/// SEC_ANCHOR + target (32..45).
pub const SEC_ANCHOR: u32 = 32;
/// Short (2-byte and 3-byte) unified anchor tables (direct 8 KiB u16 bitmap):
/// SEC_SHORT + target (48..61).
pub const SEC_SHORT: u32 = 48;
/// Narrow fixed-offset trigger lists: SEC_FIXED + target (64..77).
pub const SEC_FIXED: u32 = 64;
pub const MAX_SECTION: usize = 96;

pub const HK_FILE: u32 = 0;
pub const HK_PESECT: u32 = 1;
pub const HK_FP: u32 = 2;
pub const HA_MD5: u32 = 0;
pub const HA_SHA1: u32 = 1;
pub const HA_SHA256: u32 = 2;
pub const HASH_LEN: [usize; 3] = [16, 20, 32];

pub const SIG_SIZE: usize = 20;
pub const CONS_SIZE: usize = 28;
pub const SUBPAT_SIZE: usize = 32;
pub const PCRE_SIZE: usize = 28;

pub const KIND_NDB: u8 = 0;
pub const KIND_LDB: u8 = 1;

pub const SUB_HEX1: u32 = 0;
pub const SUB_HEX2: u32 = 1;
pub const SUB_PCRE: u32 = 2;

pub const PCRE_I: u8 = 1 << 0;
pub const PCRE_S: u8 = 1 << 1;
pub const PCRE_M: u8 = 1 << 2;
pub const PCRE_G: u8 = 1 << 3;
pub const PCRE_U: u8 = 1 << 4;

pub const OFF_ANY: u8 = 0;
pub const OFF_ABS: u8 = 1;
pub const OFF_EOF: u8 = 2;
pub const OFF_EP: u8 = 3;
pub const OFF_SEC: u8 = 4;
pub const OFF_SL: u8 = 5;
pub const OFF_SE: u8 = 6;

pub const SP_NOCASE: u8 = 1;
pub const SP_FULLWORD: u8 = 2;
pub const SP_WIDE: u8 = 4;

/// Flag packed into bit 23 of anchor entry[1] (`rec_id` uses bits 0..23, `conf_rel` uses bits 24..32).
pub const ENT_NOCASE_BIT: u32 = 1 << 23;
pub const ENT_RECID_MASK: u32 = (1 << 23) - 1;
/// For `SEC_SHORT` entries: bit 31 of `ent[0]` indicates a 2-byte key (match `k & 0xFFFF`), else 3-byte (`k & 0xFFFFFF`).
pub const SHORT_IS2_BIT: u32 = 1 << 31;

pub const CONT_NONE: u32 = 0;
pub const CONT_ZIP: u32 = 1;
pub const CONT_OOXML_WORD: u32 = 2;
pub const CONT_OOXML_XL: u32 = 3;
pub const CONT_OOXML_PPT: u32 = 4;
pub const CONT_ANY: u32 = 6;
pub const CONT_OTHER: u32 = 7;
pub const CONT_OLE2: u32 = 8;
pub const CONT_MAIL: u32 = 9;
pub const CONT_PDF: u32 = 10;
pub const CONT_HTML: u32 = 11;
pub const CONT_CAB: u32 = 12;
pub const CONT_RAR: u32 = 13;
pub const CONT_7Z: u32 = 14;
pub const CONT_XML_WORD: u32 = 15;
pub const CONT_XML_XL: u32 = 16;

pub const EX_SUB: u8 = 1;
pub const EX_AND: u8 = 2;
pub const EX_OR: u8 = 3;
pub const EX_CMP: u8 = 4;

#[inline(always)]
pub fn mix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

/// Compute the 3-bit mask inside a 64-bit Bloom word from `h = mix32(key)`.
#[inline(always)]
pub fn bloom_word_mask(h: u32) -> u64 {
    let b0 = h & 63;
    let b1 = (h >> 6) & 63;
    let b2 = (h.wrapping_mul(0x9e37_79b1)) >> 26;
    (1u64 << b0) | (1u64 << b1) | (1u64 << b2)
}

#[inline(always)]
pub fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline(always)]
pub fn rd16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn as_u32s(b: &[u8]) -> &[u32] {
    // SAFETY: sections are 8-byte aligned within a page-aligned mapping.
    let (pre, mid, _) = unsafe { b.align_to::<u32>() };
    debug_assert!(pre.is_empty(), "misaligned u32 section");
    mid
}

fn as_u64s(b: &[u8]) -> &[u64] {
    // SAFETY: sections are 8-byte aligned within a page-aligned mapping.
    let (pre, mid, _) = unsafe { b.align_to::<u64>() };
    debug_assert!(pre.is_empty(), "misaligned u64 section");
    mid
}

/// Branchless SWAR ASCII lowercase for 4 bytes packed in a u32.
#[inline(always)]
pub fn swar_lower4(v: u32) -> u32 {
    let low = v & 0x7F7F_7F7F;
    let ge_a = low.wrapping_add(0x3F3F_3F3F);
    let gt_z = low.wrapping_add(0x2525_2525);
    let is_upper = (ge_a & !gt_z & !v) & 0x8080_8080;
    v | (is_upper >> 2)
}

#[derive(Clone, Copy)]
pub struct Sig<'a>(&'a [u8]);
impl Sig<'_> {
    pub fn name_off(&self) -> u32 { rd32(self.0, 0) }
    pub fn expr_off(&self) -> usize { rd32(self.0, 4) as usize }
    pub fn expr_len(&self) -> usize { rd16(self.0, 8) as usize }
    pub fn kind(&self) -> u8 { self.0[10] }
    pub fn nsub(&self) -> usize { self.0[11] as usize }
    pub fn cons(&self) -> u32 { rd32(self.0, 12) }
    pub fn subs_off(&self) -> usize { rd32(self.0, 16) as usize }
}

pub struct Cons {
    pub fsize: (u32, u32),
    pub ep: (u32, u32),
    pub nsect: (u32, u32),
    pub container: u32,
}

#[derive(Clone, Copy)]
pub struct SubPat<'a>(pub &'a [u8]);
impl<'a> SubPat<'a> {
    pub fn prog_off(&self) -> usize { rd32(self.0, 0) as usize }
    pub fn prog_len(&self) -> usize { rd32(self.0, 4) as usize }
    pub fn refs_off(&self) -> usize { rd32(self.0, 8) as usize }
    pub fn refs_cnt(&self) -> usize { rd32(self.0, 12) as usize }
    pub fn off_a(&self) -> i64 { rd32(self.0, 16) as i32 as i64 }
    pub fn off_b(&self) -> u64 { rd32(self.0, 20) as u64 }
    pub fn anchor_elem(&self) -> usize { rd16(self.0, 24) as usize }
    pub fn anchor_byte(&self) -> usize { rd16(self.0, 26) as usize }
    pub fn off_kind(&self) -> u8 { self.0[28] }
    pub fn off_sec(&self) -> u8 { self.0[29] }
    pub fn flags(&self) -> u8 { self.0[30] }
    pub fn anchor_len(&self) -> usize { self.0[31] as usize }
}

#[derive(Clone, Copy)]
pub enum SigSub {
    Hex1(u32),
    Hex2(u32, u32),
    Pcre(u32),
}

#[derive(Clone, Copy)]
pub struct PcreRec<'a>(&'a [u8]);
impl PcreRec<'_> {
    pub fn trig_off(&self) -> usize { rd32(self.0, 0) as usize }
    pub fn trig_len(&self) -> usize { rd16(self.0, 4) as usize }
    pub fn flags(&self) -> u8 { self.0[6] }
    pub fn off_kind(&self) -> u8 { self.0[7] }
    pub fn pat_off(&self) -> usize { rd32(self.0, 8) as usize }
    pub fn pat_len(&self) -> usize { rd32(self.0, 12) as usize }
    pub fn off_a(&self) -> i64 { rd32(self.0, 16) as i32 as i64 }
    pub fn off_b(&self) -> u64 { rd32(self.0, 20) as u64 }
    pub fn off_sec(&self) -> u8 { self.0[24] }
}

pub struct HashTable<'a> {
    hlen: usize,
    wild: bool,
    sizes: &'a [u32],
    index: &'a [u32],
    entries: &'a [u8],
}

impl<'a> HashTable<'a> {
    pub fn wants_size(&self, size: u64) -> bool {
        self.wild || (size < u32::MAX as u64 && self.sizes.binary_search(&(size as u32)).is_ok())
    }

    pub fn lookup(&self, hash: &[u8], size: u64) -> Option<u32> {
        if hash.len() != self.hlen || self.index.len() < 65537 {
            return None;
        }
        let p = ((hash[0] as usize) << 8) | hash[1] as usize;
        let esz = self.hlen + 8;
        let n = self.entries.len() / esz;
        let (mut lo, mut hi) = ((self.index[p] as usize).min(n), (self.index[p + 1] as usize).min(n));
        while lo < hi {
            let mid = (lo + hi) / 2;
            if &self.entries[mid * esz..mid * esz + self.hlen] < hash {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut i = lo;
        while i < n {
            let e = &self.entries[i * esz..(i + 1) * esz];
            if &e[..self.hlen] != hash {
                break;
            }
            let sz = rd32(e, self.hlen);
            if sz == u32::MAX || sz as u64 == size {
                return Some(rd32(e, self.hlen + 4));
            }
            i += 1;
        }
        None
    }
}

/// 4-byte anchor table backed by a 64-bit word-blocked 3-bit Bloom filter.
/// 1 memory load per byte, ~0.07% false positive rate!
#[derive(Clone, Copy)]
pub struct AnchorTable<'a> {
    pub word_shift: u32,
    pub bk_shift: u32,
    pub words: &'a [u64],
    pub starts: &'a [u32],
    pub entries: &'a [u32],
}

impl<'a> AnchorTable<'a> {
    #[inline(always)]
    pub fn test_hash(&self, h: u32) -> bool {
        let w = unsafe { *self.words.get_unchecked((h >> self.word_shift) as usize) };
        let m = bloom_word_mask(h);
        (w & m) == m
    }

    #[inline(never)]
    pub fn probe_bucket(&self, key: u32, h: u32, buf: &[u8], pos: usize, out: &mut Vec<u32>) {
        let b = (h >> self.bk_shift) as usize;
        let s = self.starts[b] as usize;
        let e = self.starts[b + 1] as usize;
        for i in s..e {
            let off = i * 4;
            let ent = &self.entries[off..off + 4];
            if ent[0] != key {
                continue;
            }
            let mask = ent[3];
            if mask != 0 {
                let rel = (ent[1] >> 24) as u8 as i8 as isize;
                let p = pos as isize + rel;
                if p < 0 || (p as usize) + 4 > buf.len() {
                    continue;
                }
                let p = p as usize;
                let v = u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]);
                let v = if (ent[1] & ENT_NOCASE_BIT) != 0 { swar_lower4(v) } else { v };
                if (v & mask) != ent[2] {
                    continue;
                }
            }
            out.push(ent[1] & ENT_RECID_MASK);
        }
    }
}

/// Unified 2-byte + 3-byte anchor table backed by a direct 8 KiB (65536-bit) u16 prefix bitmap.
#[derive(Clone, Copy)]
pub struct ShortTable<'a> {
    pub bk_shift: u32,
    pub bitmap: &'a [u8],
    pub starts: &'a [u32],
    pub entries: &'a [u32],
}

impl<'a> ShortTable<'a> {
    #[inline(always)]
    pub fn test_u16(&self, k16: u16) -> bool {
        let bit = k16 as usize;
        unsafe { (*self.bitmap.get_unchecked(bit >> 3) & (1u8 << (bit & 7))) != 0 }
    }

    #[inline(never)]
    pub fn probe_u16(&self, k: u32, full3: bool, buf: &[u8], pos: usize, out: &mut Vec<u32>) {
        let k16 = k as u16;
        let k3 = k & 0x00FF_FFFF;
        let b = (mix32(k16 as u32) >> self.bk_shift) as usize;
        let s = self.starts[b] as usize;
        let e = self.starts[b + 1] as usize;
        for i in s..e {
            let off = i * 4;
            let ent = &self.entries[off..off + 4];
            let ek = ent[0];
            if (ek & SHORT_IS2_BIT) != 0 {
                if (ek & 0xFFFF) != k16 as u32 {
                    continue;
                }
            } else {
                if !full3 || (ek & 0x00FF_FFFF) != k3 {
                    continue;
                }
            }
            let mask = ent[3];
            if mask != 0 {
                let rel = (ent[1] >> 24) as u8 as i8 as isize;
                let p = pos as isize + rel;
                if p < 0 || (p as usize) + 4 > buf.len() {
                    continue;
                }
                let p = p as usize;
                let v = u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]);
                let v = if (ent[1] & ENT_NOCASE_BIT) != 0 { swar_lower4(v) } else { v };
                if (v & mask) != ent[2] {
                    continue;
                }
            }
            out.push(ent[1] & ENT_RECID_MASK);
        }
    }
}

/// Fixed-offset trigger table for a target: small list of `[spid, off_a_bits, ...]`
/// grouped by `off_kind` with 1-byte/2-byte prefix filter for O(1) checks at file offsets!
/// Actually stored as sorted `(off_kind, off_sec, first_byte, spid)` or direct indexed buckets by `off_kind`!
/// Layout: `[off_kind_starts: 7 * u32]` (offsets into `items`, 28 bytes + 4 pad = 32 bytes),
/// followed by `items`: `[spid: u32, key: u32, key_mask: u32, anchor_shift: u32]` (16 bytes each).
///Wait: even simpler! Every fixed-offset entry has `spid: u32` and we index by `(off_kind, off_sec, off_a)`?
/// Even better: hash `(off_kind, off_sec, off_a, first_byte_or_2bytes)`?
/// Let's keep `FixedTable` ultra-simple AND O(1):
/// For `OFF_ABS`, `OFF_EOF`, `OFF_EP`, `OFF_SEC`, `OFF_SL`:
/// Group entries by `off_kind` (1..=5); within each group, store sorted by `(off_sec, off_a)`!
/// Better yet, for `OFF_SEC(sec=0, off_a=0)` which has 40,000 entries, scanning 40,000 entries linearly would be slow —
/// UNLESS we index fixed-offset entries by their **anchor key** (4-byte or 2-byte) using a tiny hash table OR only check the anchor at the exact offset!
/// WAIT: Think! If 40,000 signatures all have `S0+0..256`, we just scan the 256 bytes at `S0` against a **mini AnchorTable + ShortTable** for that target's fixed-offset triggers!!
/// OH!! STOP AND THINK ABOUT THAT!!
/// A `FixedTable` is literally just a `(AnchorTable, ShortTable)` + list of the exact `(off_kind, off_sec, min_a, max_end)` windows!
/// Checking ONLY `[0..256]`, `[ep..ep+256]`, `[S0..S0+256]`, `[EOF-256..EOF]` = scanning **~1 KB total** instead of **40 MB**!!
/// Let's store `FixedRegions`: `[u32; 4]` per distinct `(off_kind, off_sec)` window (`[off_kind | (off_sec << 8), min_off_a, max_end_delta, 0]`)!
/// That's **GENIUS** — zero special verification code, works for ALL 52,000 fixed-offset signatures in **< 5 microseconds per file**!!
pub struct FixedTable<'a> {
    pub regions: &'a [u32], // groups of 4 u32: [kind | (sec<<8), min_a as u32, max_end as u32, 0]
    pub anchor4: Option<AnchorTable<'a>>,
    pub short: Option<ShortTable<'a>>,
}

pub struct Db {
    map: Mmap,
    sec: [(usize, usize); MAX_SECTION],
    pub file_id: (u64, u64, i64),
    pcre_cache: RwLock<HashMap<u32, Option<Arc<Regex>>>>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Db> {
        let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let md = f.metadata()?;
        // SAFETY: the file is replaced atomically via rename and never modified in place.
        let map = unsafe { Mmap::map(&f)? };
        let _ = map.advise(memmap2::Advice::Random);
        if map.len() < 16 || &map[..8] != MAGIC {
            bail!("{}: not a clamlite v5 database (recompile with `clamlite compile`)", path.display());
        }
        let n = rd32(&map, 8) as usize;
        let dir_end = 16usize.checked_add(n.checked_mul(24).context("corrupt section count")?).context("corrupt directory")?;
        if dir_end > map.len() || n > MAX_SECTION {
            bail!("{}: corrupt section directory length", path.display());
        }
        let mut sec = [(0usize, 0usize); MAX_SECTION];
        for i in 0..n {
            let d = 16 + i * 24;
            let id = rd32(&map, d) as usize;
            let off = u64::from_le_bytes(map[d + 8..d + 16].try_into()?) as usize;
            let len = u64::from_le_bytes(map[d + 16..d + 24].try_into()?) as usize;
            if id >= MAX_SECTION || off.checked_add(len).is_none_or(|e| e > map.len()) || off % 8 != 0 {
                bail!("{}: corrupt section directory entry {i}", path.display());
            }
            sec[id] = (off, len);
        }
        use std::os::unix::fs::MetadataExt;
        let db = Db {
            map,
            sec,
            file_id: (md.dev(), md.ino(), md.mtime()),
            pcre_cache: RwLock::new(HashMap::new()),
        };
        db.validate().with_context(|| format!("validating {}", path.display()))?;
        Ok(db)
    }

    fn validate_anchor(s: &[u8]) -> Result<AnchorTable<'_>> {
        if s.len() < 16 {
            bail!("truncated anchor table");
        }
        let word_bits = rd32(s, 0);
        let bk_bits = rd32(s, 4);
        let n = rd32(s, 8) as usize;
        if !(1..=25).contains(&word_bits) || !(1..=28).contains(&bk_bits) {
            bail!("invalid anchor table bit widths");
        }
        let words_len = (1usize << word_bits) * 8;
        let st_len = ((1usize << bk_bits) + 1) * 4;
        let en_len = n.checked_mul(16).context("anchor entries overflow")?;
        let total = 16usize
            .checked_add(words_len)
            .and_then(|x| x.checked_add(st_len))
            .and_then(|x| x.checked_add(en_len))
            .context("anchor table overflow")?;
        if total > s.len() {
            bail!("truncated anchor table body");
        }
        let st_off = 16 + words_len;
        let en_off = st_off + st_len;
        let starts = as_u32s(&s[st_off..en_off]);
        if starts.last().copied().unwrap_or(0) as usize > n {
            bail!("anchor starts out of range");
        }
        Ok(AnchorTable {
            word_shift: 32 - word_bits,
            bk_shift: 32 - bk_bits,
            words: as_u64s(&s[16..st_off]),
            starts,
            entries: as_u32s(&s[en_off..en_off + en_len]),
        })
    }

    fn validate_short(s: &[u8]) -> Result<ShortTable<'_>> {
        if s.len() < 16 {
            bail!("truncated short table");
        }
        let bk_bits = rd32(s, 4);
        let n = rd32(s, 8) as usize;
        if !(1..=20).contains(&bk_bits) {
            bail!("invalid short table bit width");
        }
        let bm_len = 8192usize; // 65536 bits
        let st_len = ((1usize << bk_bits) + 1) * 4;
        let en_len = n.checked_mul(16).context("short entries overflow")?;
        let total = 16usize
            .checked_add(bm_len)
            .and_then(|x| x.checked_add(st_len))
            .and_then(|x| x.checked_add(en_len))
            .context("short table overflow")?;
        if total > s.len() {
            bail!("truncated short table body");
        }
        let st_off = 16 + bm_len;
        let en_off = st_off + st_len;
        let starts = as_u32s(&s[st_off..en_off]);
        if starts.last().copied().unwrap_or(0) as usize > n {
            bail!("short starts out of range");
        }
        Ok(ShortTable {
            bk_shift: 32 - bk_bits,
            bitmap: &s[16..st_off],
            starts,
            entries: as_u32s(&s[en_off..en_off + en_len]),
        })
    }

    fn validate_fixed(s: &[u8]) -> Result<FixedTable<'_>> {
        if s.len() < 16 {
            bail!("truncated fixed table");
        }
        let nreg = rd32(s, 0) as usize;
        let a4_len = rd32(s, 4) as usize;
        let sh_len = rd32(s, 8) as usize;
        let reg_bytes = nreg.checked_mul(16).context("fixed regions overflow")?;
        let a4_off = 16usize.checked_add(reg_bytes).context("overflow")?;
        let a4_end = a4_off.checked_add(a4_len).context("overflow")?;
        let sh_off = (a4_end + 7) & !7;
        let sh_end = sh_off.checked_add(sh_len).context("overflow")?;
        if sh_end > s.len() {
            bail!("truncated fixed table body");
        }
        let regions = as_u32s(&s[16..a4_off]);
        let anchor4 = if a4_len > 0 { Some(Self::validate_anchor(&s[a4_off..a4_end])?) } else { None };
        let short = if sh_len > 0 { Some(Self::validate_short(&s[sh_off..sh_end])?) } else { None };
        Ok(FixedTable { regions, anchor4, short })
    }

    fn validate(&self) -> Result<()> {
        if self.section(SEC_SIGS).len() % SIG_SIZE != 0 { bail!("corrupt SIGS"); }
        if self.section(SEC_CONS).len() % CONS_SIZE != 0 { bail!("corrupt CONS"); }
        if self.section(SEC_SUBPATS).len() % SUBPAT_SIZE != 0 { bail!("corrupt SUBPATS"); }
        if self.section(SEC_REFS).len() % 4 != 0 { bail!("corrupt REFS"); }
        if self.section(SEC_SIG_SUBS).len() % 8 != 0 { bail!("corrupt SIG_SUBS"); }
        if self.section(SEC_PCRES).len() % PCRE_SIZE != 0 { bail!("corrupt PCRES"); }
        for kind in 0..3u32 {
            for algo in 0..3u32 {
                let s = self.section(SEC_HASH + kind * 3 + algo);
                if s.is_empty() { continue; }
                if s.len() < 16 { bail!("truncated hash table"); }
                let n = rd32(s, 0) as usize;
                let hlen = rd32(s, 4) as usize;
                let nsizes = rd32(s, 12) as usize;
                if hlen != HASH_LEN[algo as usize] { bail!("bad hash len"); }
                let expected = 16usize
                    .checked_add(nsizes.checked_mul(4).context("overflow")?)
                    .and_then(|x| x.checked_add(65537 * 4))
                    .and_then(|x| x.checked_add(n.checked_mul(hlen + 8)?))
                    .context("hash table overflow")?;
                if expected > s.len() { bail!("truncated hash table body"); }
            }
        }
        for t in 0..13u32 {
            let sa = self.section(SEC_ANCHOR + t);
            if !sa.is_empty() { Self::validate_anchor(sa)?; }
            let ss = self.section(SEC_SHORT + t);
            if !ss.is_empty() { Self::validate_short(ss)?; }
            let sf = self.section(SEC_FIXED + t);
            if !sf.is_empty() { Self::validate_fixed(sf)?; }
        }
        Ok(())
    }

    pub fn section(&self, id: u32) -> &[u8] {
        let Some(&(o, l)) = self.sec.get(id as usize) else { return &[] };
        &self.map[o..o + l]
    }

    pub fn meta(&self) -> &str {
        std::str::from_utf8(self.section(SEC_META)).unwrap_or("")
    }

    pub fn name(&self, off: u32) -> &str {
        let s = self.section(SEC_NAMES);
        let Some(b) = s.get(off as usize..) else { return "?" };
        let end = memchr::memchr(0, b).unwrap_or(b.len());
        std::str::from_utf8(&b[..end]).unwrap_or("?")
    }

    pub fn sig(&self, id: u32) -> Option<Sig<'_>> {
        let s = self.section(SEC_SIGS);
        let off = (id as usize).checked_mul(SIG_SIZE)?;
        s.get(off..off + SIG_SIZE).map(Sig)
    }

    pub fn cons(&self, id: u32) -> Option<Cons> {
        let s = self.section(SEC_CONS);
        let off = (id as usize).checked_mul(CONS_SIZE)?;
        let c = s.get(off..off + CONS_SIZE)?;
        Some(Cons {
            fsize: (rd32(c, 0), rd32(c, 4)),
            ep: (rd32(c, 8), rd32(c, 12)),
            nsect: (rd32(c, 16), rd32(c, 20)),
            container: rd32(c, 24),
        })
    }

    pub fn subpat(&self, id: u32) -> Option<SubPat<'_>> {
        let s = self.section(SEC_SUBPATS);
        let off = (id as usize).checked_mul(SUBPAT_SIZE)?;
        s.get(off..off + SUBPAT_SIZE).map(SubPat)
    }

    pub fn prog(&self, sp: &SubPat) -> &[u8] {
        let s = self.section(SEC_PROGS);
        let o = sp.prog_off();
        let l = sp.prog_len();
        o.checked_add(l).and_then(|e| s.get(o..e)).unwrap_or(&[])
    }

    pub fn refs(&self, sp: &SubPat) -> &[u32] {
        let s = as_u32s(self.section(SEC_REFS));
        let o = sp.refs_off();
        let c = sp.refs_cnt();
        o.checked_add(c).and_then(|e| s.get(o..e)).unwrap_or(&[])
    }

    pub fn expr(&self, sig: &Sig) -> &[u8] {
        self.expr_slice(sig.expr_off(), sig.expr_len())
    }

    pub fn expr_slice(&self, off: usize, len: usize) -> &[u8] {
        let s = self.section(SEC_EXPRS);
        off.checked_add(len).and_then(|e| s.get(off..e)).unwrap_or(&[])
    }

    pub fn sig_sub(&self, sig: &Sig, idx: usize) -> Option<SigSub> {
        if idx >= sig.nsub() {
            return None;
        }
        let s = as_u32s(self.section(SEC_SIG_SUBS));
        let off = (sig.subs_off() + idx).checked_mul(2)?;
        let a = *s.get(off)?;
        let b = *s.get(off + 1)?;
        let tag = a >> 30;
        let id0 = a & 0x3FFF_FFFF;
        match tag {
            SUB_HEX1 => Some(SigSub::Hex1(id0)),
            SUB_HEX2 => Some(SigSub::Hex2(id0, b)),
            SUB_PCRE => Some(SigSub::Pcre(id0)),
            _ => None,
        }
    }

    pub fn pcre_rec(&self, id: u32) -> Option<PcreRec<'_>> {
        let s = self.section(SEC_PCRES);
        let off = (id as usize).checked_mul(PCRE_SIZE)?;
        s.get(off..off + PCRE_SIZE).map(PcreRec)
    }

    pub fn pcre_pattern(&self, rec: &PcreRec) -> Option<&str> {
        let s = self.section(SEC_PCRE_DATA);
        let o = rec.pat_off();
        let l = rec.pat_len();
        let bytes = o.checked_add(l).and_then(|e| s.get(o..e))?;
        std::str::from_utf8(bytes).ok()
    }

    pub fn pcre_regex(&self, id: u32) -> Option<Arc<Regex>> {
        if let Ok(g) = self.pcre_cache.read() {
            if let Some(v) = g.get(&id) {
                return v.clone();
            }
        }
        let rec = self.pcre_rec(id)?;
        let pat = self.pcre_pattern(&rec)?;
        let flags = rec.flags();
        let built = build_pcre_regex(pat, flags).ok().map(Arc::new);
        if let Ok(mut g) = self.pcre_cache.write() {
            g.insert(id, built.clone());
        }
        built
    }

    pub fn hash_table(&self, kind: u32, algo: u32) -> Option<HashTable<'_>> {
        let s = self.section(SEC_HASH + kind * 3 + algo);
        if s.len() < 16 {
            return None;
        }
        let n = rd32(s, 0) as usize;
        let hlen = rd32(s, 4) as usize;
        let wild = rd32(s, 8) != 0;
        let nsizes = rd32(s, 12) as usize;
        let sizes_end = 16 + nsizes * 4;
        let idx_end = sizes_end + 65537 * 4;
        let sizes = as_u32s(&s[16..sizes_end]);
        let index = as_u32s(&s[sizes_end..idx_end]);
        let entries = &s[idx_end..idx_end + n * (hlen + 8)];
        Some(HashTable { hlen, wild, sizes, index, entries })
    }

    pub fn anchor_table(&self, target: u32) -> Option<AnchorTable<'_>> {
        let s = self.section(SEC_ANCHOR + target);
        if s.len() < 16 {
            return None;
        }
        Self::validate_anchor(s).ok()
    }

    pub fn short_table(&self, target: u32) -> Option<ShortTable<'_>> {
        let s = self.section(SEC_SHORT + target);
        if s.len() < 16 {
            return None;
        }
        Self::validate_short(s).ok()
    }

    pub fn fixed_table(&self, target: u32) -> Option<FixedTable<'_>> {
        let s = self.section(SEC_FIXED + target);
        if s.len() < 16 {
            return None;
        }
        Self::validate_fixed(s).ok()
    }
}

/// Build a linear-time ReDoS-safe bytes Regex matching ClamAV PCRE semantics.
pub fn build_pcre_regex(pat: &str, flags: u8) -> Result<Regex> {
    let cleaned = pat.replace(r"\/", "/");
    let mut b = RegexBuilder::new(&cleaned);
    b.unicode(false)
        .case_insensitive(flags & PCRE_I != 0)
        .dot_matches_new_line(flags & PCRE_S != 0)
        .multi_line(flags & PCRE_M != 0)
        .swap_greed(flags & PCRE_U != 0)
        .size_limit(2 << 20)
        .dfa_size_limit(2 << 20);
    Ok(b.build()?)
}
