//! Compiled signature database: a single file, memory-mapped read-only.
//!
//! Layout: 8-byte magic, section count, then a directory of (id, offset, length).
//! All integers are little-endian; sections are 8-byte aligned so u32 arrays
//! can be read in place without copying.

use anyhow::{bail, Context, Result};
use memmap2::Mmap;
use std::fs::File;
use std::path::Path;

#[cfg(not(target_endian = "little"))]
compile_error!("clamlite reads its database in place and requires a little-endian CPU");

pub const MAGIC: &[u8; 8] = b"CLDB\x04\0\0\0";

pub const SEC_META: u32 = 1;
pub const SEC_NAMES: u32 = 2;
pub const SEC_SIGS: u32 = 3;
pub const SEC_CONS: u32 = 4;
pub const SEC_SUBPATS: u32 = 5;
pub const SEC_PROGS: u32 = 6;
pub const SEC_REFS: u32 = 7;
pub const SEC_EXPRS: u32 = 8;
/// Hash tables: SEC_HASH + kind * 3 + algo.
pub const SEC_HASH: u32 = 10;
/// Anchor tables: SEC_ANCHOR + target * 2 + nocase.
pub const SEC_ANCHOR: u32 = 32;
/// 3-byte anchor tables, same indexing.
pub const SEC_SHORT: u32 = 64;
pub const MAX_SECTION: usize = 96;

pub const HK_FILE: u32 = 0;
pub const HK_PESECT: u32 = 1;
pub const HK_FP: u32 = 2;
pub const HA_MD5: u32 = 0;
pub const HA_SHA1: u32 = 1;
pub const HA_SHA256: u32 = 2;
pub const HASH_LEN: [usize; 3] = [16, 20, 32];

pub const SIG_SIZE: usize = 16;
pub const CONS_SIZE: usize = 28;
pub const SUBPAT_SIZE: usize = 48;

pub const KIND_NDB: u8 = 0;
pub const KIND_LDB: u8 = 1;

pub const OFF_ANY: u8 = 0;
pub const OFF_ABS: u8 = 1;
pub const OFF_EOF: u8 = 2;
pub const OFF_EP: u8 = 3;
pub const OFF_SEC: u8 = 4;
pub const OFF_SL: u8 = 5;
pub const OFF_SE: u8 = 6;

pub const SP_NOCASE: u8 = 1;
pub const SP_FULLWORD: u8 = 2;

pub const CONT_NONE: u32 = 0;
pub const CONT_ZIP: u32 = 1;
pub const CONT_OOXML_WORD: u32 = 2;
pub const CONT_OOXML_XL: u32 = 3;
pub const CONT_OOXML_PPT: u32 = 4;
pub const CONT_ANY: u32 = 6;

pub const EX_SUB: u8 = 1;
pub const EX_AND: u8 = 2;
pub const EX_OR: u8 = 3;
pub const EX_CMP: u8 = 4;

#[inline]
pub fn mix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

#[inline]
pub fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline]
pub fn rd16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn as_u32s(b: &[u8]) -> &[u32] {
    // SAFETY: sections are 8-byte aligned within a page-aligned mapping and
    // u32 has no invalid bit patterns.
    let (pre, mid, _) = unsafe { b.align_to::<u32>() };
    assert!(pre.is_empty(), "misaligned section");
    mid
}

pub struct Sig<'a>(&'a [u8]);
impl Sig<'_> {
    pub fn name_off(&self) -> u32 { rd32(self.0, 0) }
    pub fn expr_off(&self) -> usize { rd32(self.0, 4) as usize }
    pub fn expr_len(&self) -> usize { rd16(self.0, 8) as usize }
    pub fn kind(&self) -> u8 { self.0[10] }
    pub fn cons(&self) -> u32 { rd32(self.0, 12) }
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
    /// Record id of the first part of a split pattern (its own id if unsplit).
    pub fn group(&self) -> u32 { rd32(self.0, 32) }
    pub fn gap(&self) -> u64 { rd32(self.0, 36) as u64 }
    pub fn part(&self) -> usize { rd16(self.0, 40) as usize }
    pub fn nparts(&self) -> usize { rd16(self.0, 42) as usize }
}

pub struct HashTable<'a> {
    hlen: usize,
    wild: bool,
    sizes: &'a [u32],
    index: &'a [u32],
    entries: &'a [u8],
}

impl<'a> HashTable<'a> {
    /// Whether any entry could match a file of this size (so the hash is worth computing).
    pub fn wants_size(&self, size: u64) -> bool {
        self.wild || (size < u32::MAX as u64 && self.sizes.binary_search(&(size as u32)).is_ok())
    }

    pub fn lookup(&self, hash: &[u8], size: u64) -> Option<u32> {
        debug_assert_eq!(hash.len(), self.hlen);
        let p = ((hash[0] as usize) << 8) | hash[1] as usize;
        let (mut lo, mut hi) = (self.index[p] as usize, self.index[p + 1] as usize);
        let esz = self.hlen + 8;
        // binary search for the first entry with this hash
        while lo < hi {
            let mid = (lo + hi) / 2;
            if &self.entries[mid * esz..mid * esz + self.hlen] < hash {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let n = self.entries.len() / esz;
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

pub struct AnchorTable<'a> {
    pub bm_shift: u32,
    pub bk_shift: u32,
    pub bitmap: &'a [u8],
    pub starts: &'a [u32],
    pub entries: &'a [u32],
}

impl<'a> AnchorTable<'a> {
    /// Candidate subpatterns for the anchor `key` at position `pos` in `buf`.
    /// Entries carry 4 confirmation bytes at a fixed distance from the anchor,
    /// checked here so that most false candidates never reach verification.
    #[inline]
    pub fn probe(&self, key: u32, buf: &[u8], pos: usize, nocase: bool, mut f: impl FnMut(u32)) {
        let h = mix32(key);
        let bit = (h >> self.bm_shift) as usize;
        if self.bitmap[bit >> 3] & (1 << (bit & 7)) == 0 {
            return;
        }
        let b = (h >> self.bk_shift) as usize;
        let (s, e) = (self.starts[b] as usize, self.starts[b + 1] as usize);
        for i in s..e {
            let ent = &self.entries[i * 4..i * 4 + 4];
            if ent[0] != key {
                continue;
            }
            let mask = ent[3];
            if mask != 0 {
                let rel = (ent[1] >> 24) as u8 as i8 as isize;
                let p = pos as isize + rel;
                if p < 0 || p as usize + 4 > buf.len() {
                    continue;
                }
                let w = &buf[p as usize..p as usize + 4];
                let v = if nocase {
                    u32::from_le_bytes([crate::pattern::LOWER[w[0] as usize], crate::pattern::LOWER[w[1] as usize], crate::pattern::LOWER[w[2] as usize], crate::pattern::LOWER[w[3] as usize]])
                } else {
                    u32::from_le_bytes(w.try_into().unwrap())
                };
                if v & mask != ent[2] {
                    continue;
                }
            }
            f(ent[1] & 0x00FF_FFFF);
        }
    }
}

pub struct Db {
    map: Mmap,
    sec: [(usize, usize); MAX_SECTION],
    pub file_id: (u64, u64, i64),
}

impl Db {
    pub fn open(path: &Path) -> Result<Db> {
        let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let md = f.metadata()?;
        // SAFETY: the file is replaced atomically via rename and never modified in place.
        let map = unsafe { Mmap::map(&f)? };
        // Random access pattern: avoid read-ahead pulling the whole file into memory.
        let _ = map.advise(memmap2::Advice::Random);
        if map.len() < 16 || &map[..8] != MAGIC {
            bail!("{}: not a clamlite database", path.display());
        }
        let n = rd32(&map, 8) as usize;
        let mut sec = [(0usize, 0usize); MAX_SECTION];
        for i in 0..n {
            let d = 16 + i * 24;
            let id = rd32(&map, d) as usize;
            let off = u64::from_le_bytes(map[d + 8..d + 16].try_into()?) as usize;
            let len = u64::from_le_bytes(map[d + 16..d + 24].try_into()?) as usize;
            if id >= MAX_SECTION || off.checked_add(len).is_none_or(|e| e > map.len()) || off % 8 != 0 {
                bail!("{}: corrupt section directory", path.display());
            }
            sec[id] = (off, len);
        }
        use std::os::unix::fs::MetadataExt;
        Ok(Db { map, sec, file_id: (md.dev(), md.ino(), md.mtime()) })
    }

    pub fn section(&self, id: u32) -> &[u8] {
        let (o, l) = self.sec[id as usize];
        &self.map[o..o + l]
    }

    pub fn meta(&self) -> &str {
        std::str::from_utf8(self.section(SEC_META)).unwrap_or("")
    }

    pub fn name(&self, off: u32) -> &str {
        let b = &self.section(SEC_NAMES)[off as usize..];
        let end = memchr::memchr(0, b).unwrap_or(b.len());
        std::str::from_utf8(&b[..end]).unwrap_or("?")
    }

    pub fn sig(&self, id: u32) -> Sig<'_> {
        let s = self.section(SEC_SIGS);
        Sig(&s[id as usize * SIG_SIZE..(id as usize + 1) * SIG_SIZE])
    }

    pub fn cons(&self, id: u32) -> Cons {
        let s = &self.section(SEC_CONS)[id as usize * CONS_SIZE..];
        Cons {
            fsize: (rd32(s, 0), rd32(s, 4)),
            ep: (rd32(s, 8), rd32(s, 12)),
            nsect: (rd32(s, 16), rd32(s, 20)),
            container: rd32(s, 24),
        }
    }

    pub fn subpat(&self, id: u32) -> SubPat<'_> {
        let s = self.section(SEC_SUBPATS);
        SubPat(&s[id as usize * SUBPAT_SIZE..(id as usize + 1) * SUBPAT_SIZE])
    }

    pub fn prog(&self, sp: &SubPat) -> &[u8] {
        &self.section(SEC_PROGS)[sp.prog_off()..sp.prog_off() + sp.prog_len()]
    }

    pub fn refs(&self, sp: &SubPat) -> &[u32] {
        &as_u32s(self.section(SEC_REFS))[sp.refs_off()..sp.refs_off() + sp.refs_cnt()]
    }

    pub fn expr(&self, sig: &Sig) -> &[u8] {
        &self.section(SEC_EXPRS)[sig.expr_off()..sig.expr_off() + sig.expr_len()]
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

    pub fn anchor_table(&self, target: u32, nocase: bool, short: bool) -> Option<AnchorTable<'_>> {
        let s = self.section(if short { SEC_SHORT } else { SEC_ANCHOR } + target * 2 + nocase as u32);
        if s.len() < 16 {
            return None;
        }
        let bm_bits = rd32(s, 0);
        let bk_bits = rd32(s, 4);
        let n = rd32(s, 8) as usize;
        let bm_len = (1usize << bm_bits) / 8;
        let st_off = 16 + bm_len;
        let st_len = ((1usize << bk_bits) + 1) * 4;
        let en_off = st_off + st_len;
        Some(AnchorTable {
            bm_shift: 32 - bm_bits,
            bk_shift: 32 - bk_bits,
            bitmap: &s[16..st_off],
            starts: as_u32s(&s[st_off..en_off]),
            entries: as_u32s(&s[en_off..en_off + n * 16]),
        })
    }
}
