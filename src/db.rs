//! Compiled signature database (`.scdb` v8): a single file, memory-mapped read-only.
//!
//! Layout: 8-byte magic, section count, then a directory of (id, offset, length).
//! All integers are little-endian; sections are 8-byte aligned so u32/u64 arrays
//! can be read in place without copying.

use anyhow::{bail, Context, Result};
use fancy_regex::{Regex as FancyRegex, RegexBuilder as FancyBuilder};
use memmap2::Mmap;
use regex::bytes::{Regex, RegexBuilder};
use std::collections::HashMap;
use std::fs::File;
use std::path::Path;
use std::sync::{Arc, RwLock};

#[cfg(not(target_endian = "little"))]
compile_error!("scour reads its database in place and requires a little-endian CPU");

pub const MAGIC: &[u8; 8] = b"SCDB\x0f\0\0\0";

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
/// Sorted 64-bit fuzzy image hashes: `[hash_lo: u32, hash_hi: u32, sig_id: u32, 0]` (16 bytes each).
pub const SEC_FUZZY_IMG: u32 = 12;
/// PE `.idb` icon database: `[group1_hash: u32, group2_hash: u32, sig_62: [u8; 62], pad: [u8; 2]]` (72 bytes each).
pub const SEC_ICONS: u32 = 13;
/// Unanchorable fallback LDBs (small list): `[target: u32, sig_id: u32]` (8 bytes each).
pub const SEC_FALLBACK_LDB: u32 = 14;
/// Byte-compare subsignatures (`0(>>26#ib2#>512)`): 24 bytes each.
pub const SEC_BYTECMP: u32 = 15;
/// Hash tables: SEC_HASH + kind * 3 + algo (16..25). Header `[entries, hash_len, unsized_entries, nsizes]`;
/// `unsized_entries` counts signatures with an unknown file size (`*`).
pub const SEC_HASH: u32 = 16;
/// Container metadata rules (`.cdb`): 56 bytes each.
pub const SEC_CDB: u32 = 26;
/// Regex pattern bytes for `.cdb` filename matchers.
pub const SEC_CDB_DATA: u32 = 27;
/// Phishing check entries from `.pdb` / `.wdb`: lines of a kind byte (`H R M X Y`) and the pattern
/// (see `url::phish`).
pub const SEC_PHISH: u32 = 28;
/// File type rules from `.ftm` (`filetype::TypeRule` lines); empty: scour's built-in rules.
pub const SEC_FTM: u32 = 29;
/// 4-byte anchor tables (64-bit word-blocked 3-bit Bloom filter, nocase folded in): SEC_ANCHOR + target (32..46).
/// Subpattern ids of the variant lists of `SUB_HEXN` entries (u32 each).
pub const SEC_SUB_LISTS: u32 = 30;
pub const SEC_ANCHOR: u32 = 32;
/// Short (2-byte and 3-byte) anchor entries, indexed once at open (`ShortIndex`): SEC_SHORT + target (48..61).
/// Layout: `[n, 0, 0, 0]`, then n entries `[key | SHORT_IS2_BIT for 2-byte keys, meta, conf_val, conf_mask]`.
pub const SEC_SHORT: u32 = 48;
/// Fixed-offset triggers: SEC_FIXED + target (64..77). Layout: `[nregions, a4_len, short_len, 0]`, nregions
/// windows `[kind | sec << 8, lo, hi, 0]` sorted by (tag, lo) and disjoint per tag, a 4-byte anchor table,
/// padding to 8 bytes, then a short anchor section.
pub const SEC_FIXED: u32 = 64;
/// Content identifier of a full database (32 bytes, `compile::input_id`): BLAKE3 of the scour
/// version, the compile options and every input file in order. Absent in a delta database.
pub const SEC_DB_ID: u32 = 80;
/// Marks a delta database (`compile::compile_delta`) and makes it unusable as a full one:
/// `[from: 32 bytes, to: 32 bytes, checksum: 32 bytes]`, the content identifiers of the full
/// database it leads from and of the one it leads to, and BLAKE3 of the whole file with the
/// checksum field zeroed.
pub const SEC_DELTA: u32 = 81;
pub const DELTA_INFO_LEN: usize = 96;
pub const MAX_SECTION: usize = 96;
/// Content targets are `filetype::Kind` values 0..=12, `TARGET_YARA` and `TARGET_TEXT_GENERIC`.
pub const NUM_TARGETS: u32 = 15;
/// The signatures compiled from YARA rules: evaluated once on the raw bytes of every scanned object
/// and never on a normalised buffer, as YARA evaluates a rule on the data it is given.
pub const TARGET_YARA: u32 = 13;
/// The Target 0 signatures that can match text normalised by `filetype::normalize_text` (each
/// trigger that can occur there, indexed a second time): scanned instead of Target 0 on
/// normalised text, which gives the same matches from a much smaller index.
pub const TARGET_TEXT_GENERIC: u32 = 14;
/// Most fixed-offset windows one target may have (the compiler widens its merge gap to stay below).
pub const MAX_FIXED_REGIONS: usize = 1 << 16;

pub const HK_FILE: u32 = 0;
pub const HK_PESECT: u32 = 1;
pub const HK_FP: u32 = 2;
pub const HA_MD5: u32 = 0;
pub const HA_SHA1: u32 = 1;
pub const HA_SHA256: u32 = 2;
pub const HASH_LEN: [usize; 3] = [16, 20, 32];

pub const SIG_SIZE: usize = 20;
pub const CONS_SIZE: usize = 40;
pub const SUBPAT_SIZE: usize = 32;
pub const PCRE_SIZE: usize = 28;
pub const ICON_REC_SIZE: usize = 72;
pub const BYTECMP_SIZE: usize = 40;
pub const CDB_REC_SIZE: usize = 56;
pub const CDB_FLAG_CRC: u32 = 1 << 0;
pub const CDB_FLAG_ENC: u32 = 1 << 1;
pub const CDB_FLAG_ENC_WANT: u32 = 1 << 2;

pub const KIND_NDB: u8 = 0;
pub const KIND_LDB: u8 = 1;

/// Cross-platform change-detection fingerprint for `.scdb` reload checks.
pub fn metadata_file_id(md: &std::fs::Metadata) -> (u64, u64, i64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (md.dev(), md.ino(), md.mtime())
    }
    #[cfg(not(unix))]
    {
        let (secs, nanos) = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos() as i64))
            .unwrap_or((0, 0));
        (md.len(), secs, nanos)
    }
}

/// Checksum of a delta database: BLAKE3 of the file with the 32-byte checksum field of its
/// `SEC_DELTA` section (at `info_off`) zeroed.
pub fn delta_checksum(file: &[u8], info_off: usize) -> [u8; 32] {
    let field = info_off + 64;
    let mut h = blake3::Hasher::new();
    h.update(&file[..field]);
    h.update(&[0u8; 32]);
    h.update(&file[field + 32..]);
    *h.finalize().as_bytes()
}

/// A signature's subsignature entry is two u32 words: the kind in the top bits of the first
/// (`>> SUB_TAG_SHIFT`), an id below them (`& SUB_ID_MASK`), and a second id where the kind has one.
pub const SUB_TAG_SHIFT: u32 = 29;
pub const SUB_ID_MASK: u32 = (1 << SUB_TAG_SHIFT) - 1;
pub const SUB_HEX1: u32 = 0;
pub const SUB_HEX2: u32 = 1;
pub const SUB_PCRE: u32 = 2;
pub const SUB_BYTECMP: u32 = 3;
/// An integer test (YARA): the id is the offset of its program in the expression code, the
/// second word its length.
pub const SUB_INTTEST: u32 = 4;
/// A string searched in many forms (YARA `xor`): the id is the index of its first subpattern in
/// `SEC_SUB_LISTS`, the second word the number of subpatterns; its count is theirs added up.
pub const SUB_HEXN: u32 = 5;

/// Integer test programs (`SigSub::IntTest`), for YARA conditions such as
/// `uint32(uint32(0x3C)) == 0x4550`: postfix operations on a stack of 64-bit signed values, each
/// possibly undefined. A read that does not lie wholly within the object is undefined, and so is
/// every result computed from an undefined value. The test holds when the program leaves one
/// value, defined and non-zero.
/// `IT_NUM` is followed by the value (i64, little endian); `IT_READ` by a byte with the width
/// (1, 2 or 4) and the flags `IT_BE`, `IT_SIGNED`, and pops the offset; the binary operators pop
/// the right operand, then the left one; the comparisons push 1 or 0.
pub const IT_NUM: u8 = 1;
pub const IT_SIZE: u8 = 2;
pub const IT_READ: u8 = 3;
pub const IT_ADD: u8 = 4;
pub const IT_SUB: u8 = 5;
pub const IT_MUL: u8 = 6;
pub const IT_AND: u8 = 7;
pub const IT_OR: u8 = 8;
pub const IT_XOR: u8 = 9;
pub const IT_NEG: u8 = 10;
pub const IT_NOT: u8 = 11;
pub const IT_EQ: u8 = 16;
pub const IT_NE: u8 = 17;
pub const IT_LT: u8 = 18;
pub const IT_LE: u8 = 19;
pub const IT_GT: u8 = 20;
pub const IT_GE: u8 = 21;
/// Module opcodes for YARA `pe`, `dotnet`, and `elf` conditions:
/// - `IT_PE_PROP` + `u8 prop`: pushes `Option<i64>` (`None` on non-PE except `PE_PROP_IS_PE` = 0).
/// - `IT_PE_IMPHASH` + `u8 neg` + `u16 count` + `count * 16` MD5 bytes: pushes `Some(1/0)` or `None`.
/// - `IT_PE_IMPORTS` + `u8 dll_len` + `dll_lower` + `u8 fn_len` + `fn_lower`: pushes `Some(1/0)` or `None`.
/// - `IT_PE_EXPORTS` + `u8 fn_len` + `fn_exact`: pushes `Some(1/0)` or `None`.
/// - `IT_PE_SEC_IDX` + `u8 name_len` + `name`: pushes `Some(idx)` or `None`.
/// - `IT_DOTNET_IS`: pushes `Some(1)` on .NET PE, `Some(0)` on non-.NET PE, `None` on non-PE.
/// - `IT_ELF_PROP` + `u8 prop`: pushes `Option<i64>` (`None` on non-ELF).
pub const IT_PE_PROP: u8 = 32;
pub const IT_PE_IMPHASH: u8 = 33;
pub const IT_PE_IMPORTS: u8 = 34;
pub const IT_PE_EXPORTS: u8 = 35;
pub const IT_PE_SEC_IDX: u8 = 36;
pub const IT_DOTNET_IS: u8 = 37;
pub const IT_ELF_PROP: u8 = 38;
pub const PE_PROP_IS_PE: u8 = 0;
pub const PE_PROP_IS_DLL: u8 = 1;
pub const PE_PROP_IS_32: u8 = 2;
pub const PE_PROP_IS_64: u8 = 3;
pub const PE_PROP_NUM_SECTIONS: u8 = 4;
pub const PE_PROP_NUM_EXPORTS: u8 = 5;
pub const PE_PROP_NUM_SIGS: u8 = 6;
pub const PE_PROP_CHARS: u8 = 7;
pub const PE_PROP_TIMESTAMP: u8 = 8;
pub const PE_PROP_MACHINE: u8 = 9;
pub const PE_PROP_SUBSYSTEM: u8 = 10;
pub const ELF_PROP_TYPE: u8 = 0;
pub const ELF_PROP_MACHINE: u8 = 1;
pub const ELF_PROP_NUM_SECTIONS: u8 = 2;
pub const ELF_PROP_NUM_SEGMENTS: u8 = 3;
pub const IT_BE: u8 = 8;
pub const IT_SIGNED: u8 = 16;
/// Deepest stack an integer test program may use.
pub const IT_STACK: usize = 16;

pub const PCRE_I: u8 = 1 << 0;
pub const PCRE_S: u8 = 1 << 1;
pub const PCRE_M: u8 = 1 << 2;
pub const PCRE_G: u8 = 1 << 3;
pub const PCRE_U: u8 = 1 << 4;
pub const PCRE_FANCY: u8 = 1 << 5;
pub const PCRE_ROLLING: u8 = 1 << 6;
/// YARA flags of a regular expression (`PcreRec::yflags`): no word character (ASCII letter or
/// digit) may stand next to a match (`fullword`), and the expression is a wide form, whose
/// neighbours are two-byte characters (one with a non-zero high byte, or cut off by the edge of
/// the data, is no word character).
pub const PCRE_YFULLWORD: u8 = 1;
pub const PCRE_YWIDE: u8 = 2;

pub const OFF_ANY: u8 = 0;
pub const OFF_ABS: u8 = 1;
pub const OFF_EOF: u8 = 2;
pub const OFF_EP: u8 = 3;
pub const OFF_SEC: u8 = 4;
pub const OFF_SL: u8 = 5;
pub const OFF_SE: u8 = 6;
pub const OFF_VI: u8 = 7;

pub const SP_NOCASE: u8 = 1;
pub const SP_FULLWORD: u8 = 2;
pub const SP_WIDE: u8 = 4;
/// `fullword` as YARA has it (wide YARA strings): a two-byte character cut off by the end of the
/// data is no word character (for ClamAV `::wf` a missing high byte counts as NUL).
pub const SP_HALF_CHAR_FREE: u8 = 8;

pub const ENT_NOCASE_BIT: u32 = 1 << 23;
pub const ENT_RECID_MASK: u32 = (1 << 23) - 1;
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
pub const CONT_RTF: u32 = 17;
pub const CONT_MSEXE: u32 = 18;
pub const CONT_DMG: u32 = 19;
pub const CONT_AUTOIT: u32 = 20;
pub const CONT_NULSFT: u32 = 21;
pub const CONT_ISO: u32 = 22;
pub const CONT_TAR: u32 = 23;

pub const EX_SUB: u8 = 1;
pub const EX_AND: u8 = 2;
pub const EX_OR: u8 = 3;
pub const EX_CMP: u8 = 4;

/// Deterministic 32-bit FNV-1a hash (non-zero) for IconGroup1 / IconGroup2 names.
pub fn fnv1a_32(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in s.as_bytes() {
        h ^= b.to_ascii_uppercase() as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    if h == 0 { 1 } else { h }
}

/// Hash of a 4-byte anchor key: one multiply-shift product (Dietzfelbinger et al.). Its top bits
/// select the filter word and the bucket, bits 32..44 the two filter bits (`bloom_mask`); every
/// one of those bits depends on all key bits.
#[inline(always)]
pub fn anchor_hash(k: u32) -> u64 {
    (k as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// The two bits a key sets in its filter word.
#[inline(always)]
pub fn bloom_mask(h: u64) -> u64 {
    (1u64 << ((h >> 32) & 63)) | (1u64 << ((h >> 38) & 63))
}

#[inline(always)]
pub fn rd32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline(always)]
pub fn rd16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

#[inline(always)]
pub fn rd64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn as_u32s(b: &[u8]) -> &[u32] {
    let (pre, mid, _) = unsafe { b.align_to::<u32>() };
    debug_assert!(pre.is_empty(), "misaligned u32 section");
    mid
}

fn as_u64s(b: &[u8]) -> &[u64] {
    let (pre, mid, _) = unsafe { b.align_to::<u64>() };
    debug_assert!(pre.is_empty(), "misaligned u64 section");
    mid
}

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
    pub handler_type: u32, // 0 = any, else Kind as u32 + 1
    pub icon_group1: u32,  // 0 = any, else fnv1a_32(group1)
    pub icon_group2: u32,  // 0 = any, else fnv1a_32(group2)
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
    ByteCmp(u32),
    /// Offset and length of an integer test program in the expression code.
    IntTest(u32, u32),
    /// First index and length of a subpattern list in `SEC_SUB_LISTS`.
    HexN(u32, u32),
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
    pub fn yflags(&self) -> u8 { self.0[25] }
}

/// Byte-compare numeric types (`ByteCmpRec::kind`): text in hexadecimal, decimal, either one
/// (decided per field by a `0x` prefix) and raw binary; 0 when the options name none (such a
/// subsignature loads but never matches).
pub const BC_HEX: u8 = 1;
pub const BC_DEC: u8 = 2;
pub const BC_AUTO: u8 = 3;
pub const BC_BIN: u8 = 4;
/// Byte-compare option flags (`ByteCmpRec::flags`): endianness as written (`l`, `b`) and `e`
/// (implied for binary).
pub const BC_LITTLE: u8 = 1;
pub const BC_BIG: u8 = 2;
pub const BC_EXACT: u8 = 4;

/// A compiled byte-compare subsignature `trigger(offset#options#comparisons)`. On disk
/// (`BYTECMP_SIZE` bytes, little endian): u8 trigger subsignature index (`BC_NO_TRIGGER` when
/// it names none), u8 kind, u8 flags, u8 comparison count, u8 x2 comparison operators (`<`,
/// `>`, `=`), 2 bytes zero, i64 offset from the trigger's match start, u64 byte count, i64 x2
/// comparison values.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ByteCmpRec {
    pub trig_sub: u8,
    pub kind: u8,
    pub flags: u8,
    pub ncomps: u8,
    pub rel_off: i64,
    pub byte_len: u64,
    pub comps: [(u8, i64); 2],
}

pub const BC_NO_TRIGGER: u8 = u8::MAX;

impl ByteCmpRec {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.trig_sub, self.kind, self.flags, self.ncomps, self.comps[0].0, self.comps[1].0, 0, 0]);
        out.extend_from_slice(&self.rel_off.to_le_bytes());
        out.extend_from_slice(&self.byte_len.to_le_bytes());
        out.extend_from_slice(&self.comps[0].1.to_le_bytes());
        out.extend_from_slice(&self.comps[1].1.to_le_bytes());
    }

    /// The record in `b` (at least `BYTECMP_SIZE` bytes).
    pub fn decode(b: &[u8]) -> Self {
        ByteCmpRec {
            trig_sub: b[0],
            kind: b[1],
            flags: b[2],
            ncomps: b[3],
            rel_off: rd64(b, 8) as i64,
            byte_len: rd64(b, 16),
            comps: [(b[4], rd64(b, 24) as i64), (b[5], rd64(b, 32) as i64)],
        }
    }
}

pub enum CompiledRegex {
    Fast(Regex),
    Fancy(FancyRegex),
}

pub struct HashTable<'a> {
    hlen: usize,
    /// Entries with an unknown file size (`*`) take part: every object size is wanted.
    any_size: bool,
    sizes: &'a [u32],
    index: &'a [u32],
    entries: &'a [u8],
}

impl<'a> HashTable<'a> {
    /// Ignore entries with an unknown file size, so only sizes from the size list are wanted.
    pub fn sized_only(self) -> Self {
        HashTable { any_size: false, ..self }
    }

    pub fn wants_size(&self, size: u64) -> bool {
        self.any_size || (size < u32::MAX as u64 && self.sizes.binary_search(&(size as u32)).is_ok())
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
            let size_ok = if sz == u32::MAX { self.any_size } else { sz as u64 == size };
            if size_ok {
                return Some(rd32(e, self.hlen + 4));
            }
            i += 1;
        }
        None
    }
}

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
    pub fn test_hash(&self, h: u64) -> bool {
        // In bounds: `words` holds 2^word_bits entries and `word_shift` is 64 - word_bits (`validate_anchor`).
        let w = unsafe { *self.words.get_unchecked((h >> self.word_shift) as usize) };
        bloom_mask(h) & !w == 0
    }

    #[inline(never)]
    pub fn probe_bucket(&self, key: u32, h: u64, buf: &[u8], pos: usize, out: &mut Vec<u32>) {
        let b = (h >> self.bk_shift) as usize;
        let (Some(&s), Some(&e)) = (self.starts.get(b), self.starts.get(b + 1)) else { return };
        // Bucket bounds come from the file: an out-of-order or oversized bucket is skipped, not trusted.
        let Some(ents) = self.entries.get(s as usize * 4..e as usize * 4) else { return };
        for ent in ents.as_chunks::<4>().0 {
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

/// Short-anchor entries that share a key and a confirmation shape; `vals[start..end]` (with
/// the matching `metas`) are sorted by confirmation value.
struct ShortGroup {
    mask: u32,
    rel: i8,
    nocase: bool,
    start: u32,
    end: u32,
}

/// Keys that share one 16-bit prefix.
struct ShortPrefix {
    /// Third bytes of the 3-byte keys with this prefix.
    third: [u64; 4],
    /// Key index of the first 3-byte key with this prefix (the others follow in third-byte order).
    third_base: u32,
    /// Key index of the 2-byte key equal to this prefix, or `u32::MAX`.
    key2: u32,
}

/// Index over one short (2-byte and 3-byte) anchor section, built once at database open.
///
/// `gate` is the per-position filter on the first two bytes. `probe` then checks the whole
/// key exactly and only for a real key visits entries: one binary search per confirmation shape
/// of that key, so the work follows real matches instead of every entry sharing the prefix.
pub struct ShortIndex {
    /// Bit k16: some key starts with the bytes k16.
    gate: Box<[u64; 1024]>,
    /// Set `gate` bits in the words before each word: `rank + popcount` gives the prefix index.
    rank: Box<[u16; 1024]>,
    prefixes: Vec<ShortPrefix>,
    /// The 16-bit prefixes, in order (the set bits of `gate`).
    prefix_list: Vec<u16>,
    /// Range in `groups` per key.
    keys: Vec<(u32, u32)>,
    groups: Vec<ShortGroup>,
    vals: Vec<u32>,
    metas: Vec<u32>,
}

impl ShortIndex {
    /// Index `[key, meta, conf_val, conf_mask]` entries. Every derived index stays in range by
    /// construction, whatever the entry values are.
    fn build(ents: &[u32]) -> ShortIndex {
        // (16-bit prefix, third byte or 256 for a 2-byte key): 3-byte keys sort before the 2-byte key.
        let key_of = |e: &[u32; 4]| -> (u32, u32) {
            if e[0] & SHORT_IS2_BIT != 0 { (e[0] & 0xFFFF, 256) } else { (e[0] & 0xFFFF, (e[0] >> 16) & 0xFF) }
        };
        // Confirmation shape: (rel << 1 | nocase, mask).
        let shape_of = |e: &[u32; 4]| (e[1] >> 23, e[3]);
        let mut v: Vec<[u32; 4]> = ents.as_chunks::<4>().0.iter().map(|e| [e[0], e[1], e[2], e[3]]).collect();
        v.sort_unstable_by_key(|e| (key_of(e), shape_of(e), e[2], e[1]));
        let mut idx = ShortIndex {
            gate: Box::new([0; 1024]),
            rank: Box::new([0; 1024]),
            prefixes: Vec::new(),
            prefix_list: Vec::new(),
            keys: Vec::new(),
            groups: Vec::new(),
            vals: Vec::with_capacity(v.len()),
            metas: Vec::with_capacity(v.len()),
        };
        let mut i = 0;
        while i < v.len() {
            let key = key_of(&v[i]);
            let (k16, third) = (key.0 as usize, key.1 as usize);
            if idx.gate[k16 >> 6] & (1 << (k16 & 63)) == 0 {
                idx.gate[k16 >> 6] |= 1 << (k16 & 63);
                idx.prefix_list.push(k16 as u16);
                idx.prefixes.push(ShortPrefix { third: [0; 4], third_base: idx.keys.len() as u32, key2: u32::MAX });
            }
            let key_idx = idx.keys.len() as u32;
            let pre = idx.prefixes.last_mut().expect("prefix pushed above");
            if third == 256 { pre.key2 = key_idx; } else { pre.third[third >> 6] |= 1 << (third & 63); }
            let g0 = idx.groups.len() as u32;
            while i < v.len() && key_of(&v[i]) == key {
                let shape = shape_of(&v[i]);
                let start = idx.vals.len() as u32;
                while i < v.len() && key_of(&v[i]) == key && shape_of(&v[i]) == shape {
                    idx.vals.push(v[i][2]);
                    idx.metas.push(v[i][1]);
                    i += 1;
                }
                let rel = (shape.0 >> 1) as u8 as i8;
                idx.groups.push(ShortGroup { mask: shape.1, rel, nocase: shape.0 & 1 != 0, start, end: idx.vals.len() as u32 });
            }
            idx.keys.push((g0, idx.groups.len() as u32));
        }
        let mut acc = 0u32;
        for (r, w) in idx.rank.iter_mut().zip(idx.gate.iter()) {
            *r = acc as u16;
            acc += w.count_ones();
        }
        idx
    }

    /// Bit k16 set: some key starts with the two bytes `k16` (little-endian).
    pub fn gate(&self) -> &[u64; 1024] {
        &self.gate
    }

    /// The 16-bit prefixes of the keys (the set bits of `gate`).
    pub fn prefixes(&self) -> &[u16] {
        &self.prefix_list
    }

    /// Append the record ids of entries whose whole key and confirmation match at `pos`.
    /// `k` holds the bytes at `pos` (little-endian); `full3` says whether a third byte exists.
    #[inline(always)]
    pub fn probe(&self, k: u32, full3: bool, buf: &[u8], pos: usize, out: &mut Vec<u32>) {
        let k16 = (k & 0xFFFF) as usize;
        let w = self.gate[k16 >> 6];
        let bit = 1u64 << (k16 & 63);
        if w & bit == 0 {
            return;
        }
        let p = self.rank[k16 >> 6] as usize + (w & (bit - 1)).count_ones() as usize;
        let Some(pre) = self.prefixes.get(p) else { return };
        let b2 = ((k >> 16) & 0xFF) as usize;
        let has3 = full3 && (pre.third[b2 >> 6] >> (b2 & 63)) & 1 != 0;
        if has3 || pre.key2 != u32::MAX {
            self.collect(pre, has3.then_some(b2), buf, pos, out);
        }
    }

    #[inline(never)]
    fn collect(&self, pre: &ShortPrefix, b2: Option<usize>, buf: &[u8], pos: usize, out: &mut Vec<u32>) {
        if let Some(b2) = b2 {
            let below: u32 = pre.third[..b2 >> 6].iter().map(|w| w.count_ones()).sum::<u32>()
                + (pre.third[b2 >> 6] & ((1u64 << (b2 & 63)) - 1)).count_ones();
            self.collect_key(pre.third_base + below, buf, pos, out);
        }
        if pre.key2 != u32::MAX {
            self.collect_key(pre.key2, buf, pos, out);
        }
    }

    fn collect_key(&self, key: u32, buf: &[u8], pos: usize, out: &mut Vec<u32>) {
        let (g0, g1) = self.keys[key as usize];
        let first = out.len();
        for g in &self.groups[g0 as usize..g1 as usize] {
            let (s, e) = (g.start as usize, g.end as usize);
            if g.mask == 0 {
                out.extend_from_slice(&self.metas[s..e]);
                continue;
            }
            let p = pos as isize + g.rel as isize;
            if p < 0 || (p as usize) + 4 > buf.len() {
                continue;
            }
            let p = p as usize;
            let v = u32::from_le_bytes([buf[p], buf[p + 1], buf[p + 2], buf[p + 3]]);
            let v = (if g.nocase { swar_lower4(v) } else { v }) & g.mask;
            let vals = &self.vals[s..e];
            let mut j = vals.partition_point(|&x| x < v);
            while j < vals.len() && vals[j] == v {
                out.push(self.metas[s + j]);
                j += 1;
            }
        }
        // Report candidates in metadata order, as a walk over the sorted entries did.
        let found = &mut out[first..];
        if found.len() > 1 {
            found.sort_unstable();
        }
        for m in found {
            *m &= ENT_RECID_MASK;
        }
    }
}

/// Fixed-offset windows that share one offset base (offset kind and PE section index).
pub struct FixedGroup {
    pub kind: u8,
    pub sec: u8,
    /// Anchor start positions `[lo, hi)` relative to the base, sorted and disjoint.
    pub wins: Vec<(i32, i32)>,
}

/// Parsed fixed-offset section of one target.
struct FixedIndex {
    groups: Vec<FixedGroup>,
    /// Byte range of the 4-byte anchor table inside the section.
    anchor4: Option<(usize, usize)>,
    short: Option<ShortIndex>,
}

pub struct FixedTable<'a> {
    pub groups: &'a [FixedGroup],
    pub anchor4: Option<AnchorTable<'a>>,
    pub short: Option<&'a ShortIndex>,
}

/// Per-target indexes built at open.
#[derive(Default)]
struct TargetIndex {
    short: Option<ShortIndex>,
    fixed: Option<FixedIndex>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SignatureStats {
    pub total: usize,
    pub content_rules: usize,
    pub hash_sigs: usize,
    pub cdb_rules: usize,
    pub fuzzy_sigs: usize,
    pub db_bytes: usize,
}

pub struct Db {
    pattern_targets: u32,
    map: Mmap,
    sec: [(usize, usize); MAX_SECTION],
    pub file_id: (u64, u64, i64),
    pcre_cache: RwLock<HashMap<u32, Option<Arc<CompiledRegex>>>>,
    cdb_cache: RwLock<HashMap<u32, Option<Arc<Regex>>>>,
    targets: Vec<TargetIndex>,
    phish: std::sync::OnceLock<Option<crate::url::phish::PhishDb>>,
    file_types: Option<crate::filetype::FileTypes>,
}

impl Db {
    /// Open a full database; a delta database (`SEC_DELTA`) is refused.
    pub fn open(path: &Path) -> Result<Db> {
        let db = Self::open_any(path)?;
        if !db.section(SEC_DELTA).is_empty() {
            bail!("{}: a delta database, usable only next to the full database it leads to", path.display());
        }
        Ok(db)
    }

    /// Open the delta database at `path` that leads from the full database `from` to `to`:
    /// refused unless its identifiers name both and its checksum holds.
    pub fn open_delta(path: &Path, from: &Db, to: &Db) -> Result<Db> {
        let db = Self::open_any(path)?;
        let (Some(from_id), Some(to_id)) = (from.db_id(), to.db_id()) else {
            bail!("the full databases carry no content identifier");
        };
        Self::check_delta(&db.map, db.sec[SEC_DELTA as usize], Some((&from_id, &to_id)))?;
        Ok(db)
    }

    /// Check the `SEC_DELTA` section `info` (offset, length) of the database bytes `map`: a delta
    /// database (leading from `ids.0` to `ids.1`, when given) whose checksum holds.
    fn check_delta(map: &[u8], info: (usize, usize), ids: Option<(&[u8; 32], &[u8; 32])>) -> Result<()> {
        if info.1 != DELTA_INFO_LEN {
            bail!("not a delta database");
        }
        let rec = &map[info.0..info.0 + DELTA_INFO_LEN];
        if let Some((from, to)) = ids && (rec[..32] != from[..] || rec[32..64] != to[..]) {
            bail!("leads from {} to {}, not from the loaded database {} to the new one {}",
                crate::cvd::hex(&rec[..12]), crate::cvd::hex(&rec[32..44]), crate::cvd::hex(&from[..12]), crate::cvd::hex(&to[..12]));
        }
        if delta_checksum(map, info.0) != rec[64..96] {
            bail!("checksum mismatch (corrupt delta database)");
        }
        Ok(())
    }

    /// Validate raw delta database bytes as `open_delta` does, apart from the identifiers.
    pub fn validate_delta_bytes(map: &[u8]) -> Result<()> {
        Self::validate_scdb_bytes(map)?;
        let n = rd32(map, 8) as usize;
        let info = (0..n).rev().map(|i| 16 + i * 24).find(|&d| rd32(map, d) == SEC_DELTA)
            .map(|d| (rd64(map, d + 8) as usize, rd64(map, d + 16) as usize)).unwrap_or((0, 0));
        Self::check_delta(map, info, None)
    }

    fn open_any(path: &Path) -> Result<Db> {
        let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let md = f.metadata()?;
        let map = unsafe { Mmap::map(&f)? };
        #[cfg(unix)]
        let _ = map.advise(memmap2::Advice::Random);
        if map.len() < 16 || &map[..8] != MAGIC {
            bail!("{}: not a scour v{} database (recompile with `scour compile`)", path.display(), MAGIC[4]);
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
        let mut db = Db {
            pattern_targets: 0,
            map,
            sec,
            file_id: metadata_file_id(&md),
            pcre_cache: RwLock::new(HashMap::new()),
            cdb_cache: RwLock::new(HashMap::new()),
            targets: Vec::new(),
            phish: std::sync::OnceLock::new(),
            file_types: None,
        };
        db.targets = Self::validate_sections(&db.map, &db.sec).with_context(|| format!("validating {}", path.display()))?;
        db.file_types = Self::parse_file_types(db.section(SEC_FTM)).with_context(|| format!("validating {}", path.display()))?;
        for target in 0..NUM_TARGETS {
            if [SEC_ANCHOR, SEC_SHORT, SEC_FIXED].iter().any(|id| !db.section(id + target).is_empty()) {
                db.pattern_targets |= 1 << target;
            }
        }
        let fallbacks = db.fallback_ldbs().as_chunks::<2>().0.iter().filter(|p| p[0] < NUM_TARGETS)
            .fold(0u32, |bits, p| bits | (1 << p[0]));
        db.pattern_targets |= fallbacks;
        Ok(db)
    }

    fn validate_anchor(s: &[u8]) -> Result<AnchorTable<'_>> {
        if s.len() < 16 { bail!("truncated anchor table"); }
        let word_bits = rd32(s, 0);
        let bk_bits = rd32(s, 4);
        let n = rd32(s, 8) as usize;
        if !(1..=25).contains(&word_bits) || !(1..=28).contains(&bk_bits) { bail!("invalid anchor bit widths"); }
        let words_len = (1usize << word_bits) * 8;
        let st_len = ((1usize << bk_bits) + 1) * 4;
        let en_len = n.checked_mul(16).context("anchor entries overflow")?;
        let total = 16usize.checked_add(words_len).and_then(|x| x.checked_add(st_len)).and_then(|x| x.checked_add(en_len)).context("overflow")?;
        if total > s.len() { bail!("truncated anchor table body"); }
        let st_off = 16 + words_len;
        let en_off = st_off + st_len;
        let starts = as_u32s(&s[st_off..en_off]);
        if starts.last().copied().unwrap_or(0) as usize > n { bail!("anchor starts out of range"); }
        Ok(AnchorTable { word_shift: 64 - word_bits, bk_shift: 64 - bk_bits, words: as_u64s(&s[16..st_off]), starts, entries: as_u32s(&s[en_off..en_off + en_len]) })
    }

    fn parse_short(s: &[u8]) -> Result<ShortIndex> {
        if s.len() < 16 { bail!("truncated short table"); }
        let n = rd32(s, 0) as usize;
        let end = n.checked_mul(16).and_then(|x| x.checked_add(16)).context("short entries overflow")?;
        if end > s.len() { bail!("truncated short table body"); }
        Ok(ShortIndex::build(as_u32s(&s[16..end])))
    }

    fn parse_fixed(s: &[u8]) -> Result<FixedIndex> {
        if s.len() < 16 { bail!("truncated fixed table"); }
        let nreg = rd32(s, 0) as usize;
        let a4_len = rd32(s, 4) as usize;
        let sh_len = rd32(s, 8) as usize;
        if nreg > MAX_FIXED_REGIONS { bail!("too many fixed-offset regions"); }
        let a4_off = 16 + nreg * 16;
        let a4_end = a4_off.checked_add(a4_len).context("overflow")?;
        let sh_off = a4_end.checked_add(7).context("overflow")? & !7;
        let sh_end = sh_off.checked_add(sh_len).context("overflow")?;
        if sh_end > s.len() { bail!("truncated fixed table body"); }
        let mut groups: Vec<FixedGroup> = Vec::new();
        let mut prev: Option<(u32, i32)> = None;
        for r in s[16..a4_off].as_chunks::<16>().0 {
            let tag = rd32(r, 0);
            let (lo, hi) = (rd32(r, 4) as i32, rd32(r, 8) as i32);
            let kind = (tag & 0xFF) as u8;
            if tag >> 16 != 0 || !matches!(kind, OFF_ABS | OFF_EOF | OFF_EP | OFF_SEC | OFF_SL) || lo >= hi {
                bail!("invalid fixed-offset region");
            }
            match (prev, groups.last_mut()) {
                (Some((ptag, phi)), Some(g)) if ptag == tag => {
                    if lo < phi { bail!("overlapping fixed-offset regions"); }
                    g.wins.push((lo, hi));
                }
                (Some((ptag, _)), _) if ptag > tag => bail!("unsorted fixed-offset regions"),
                _ => groups.push(FixedGroup { kind, sec: (tag >> 8) as u8, wins: vec![(lo, hi)] }),
            }
            prev = Some((tag, hi));
        }
        let anchor4 = if a4_len > 0 {
            Self::validate_anchor(&s[a4_off..a4_end])?;
            Some((a4_off, a4_end))
        } else {
            None
        };
        let short = if sh_len > 0 { Some(Self::parse_short(&s[sh_off..sh_end])?) } else { None };
        Ok(FixedIndex { groups, anchor4, short })
    }

    /// Validate raw `.scdb` bytes in memory using the exact same checks as `Db::open`.
    pub fn validate_scdb_bytes(map: &[u8]) -> Result<()> {
        if map.len() < 16 || &map[..8] != MAGIC {
            bail!("not a scour v{} database", MAGIC[4]);
        }
        let n = rd32(map, 8) as usize;
        let dir_end = 16usize
            .checked_add(n.checked_mul(24).context("corrupt section count")?)
            .context("corrupt directory")?;
        if dir_end > map.len() || n > MAX_SECTION {
            bail!("corrupt section directory length");
        }
        let mut sec = [(0usize, 0usize); MAX_SECTION];
        for i in 0..n {
            let d = 16 + i * 24;
            let id = rd32(map, d) as usize;
            let off = u64::from_le_bytes(map[d + 8..d + 16].try_into()?) as usize;
            let len = u64::from_le_bytes(map[d + 16..d + 24].try_into()?) as usize;
            if id >= MAX_SECTION || off.checked_add(len).is_none_or(|e| e > map.len()) || off % 8 != 0 {
                bail!("corrupt section directory entry {i}");
            }
            sec[id] = (off, len);
        }
        Self::validate_sections(map, &sec)?;
        let (o, l) = sec[SEC_FTM as usize];
        Self::parse_file_types(&map[o..o + l]).map(drop)
    }

    fn parse_file_types(s: &[u8]) -> Result<Option<crate::filetype::FileTypes>> {
        if s.is_empty() { return Ok(None); }
        let text = std::str::from_utf8(s).context("corrupt FTM")?;
        crate::filetype::FileTypes::parse(text).map(Some).context("corrupt FTM")
    }

    /// The file type rules: the database's, or scour's built-in ones.
    pub fn file_types(&self) -> &crate::filetype::FileTypes {
        self.file_types.as_ref().unwrap_or_else(|| crate::filetype::FileTypes::builtin())
    }

    /// Check every section and build the per-target short and fixed-offset indexes.
    fn validate_sections(map: &[u8], sec: &[(usize, usize); MAX_SECTION]) -> Result<Vec<TargetIndex>> {
        let get_sec = |id: u32| -> &[u8] {
            let Some(&(o, l)) = sec.get(id as usize) else { return &[] };
            &map[o..o + l]
        };
        if get_sec(SEC_SIGS).len() % SIG_SIZE != 0 { bail!("corrupt SIGS"); }
        if get_sec(SEC_CONS).len() % CONS_SIZE != 0 { bail!("corrupt CONS"); }
        if get_sec(SEC_SUBPATS).len() % SUBPAT_SIZE != 0 { bail!("corrupt SUBPATS"); }
        if get_sec(SEC_REFS).len() % 4 != 0 { bail!("corrupt REFS"); }
        if get_sec(SEC_SIG_SUBS).len() % 8 != 0 { bail!("corrupt SIG_SUBS"); }
        if get_sec(SEC_SUB_LISTS).len() % 4 != 0 { bail!("corrupt SUB_LISTS"); }
        if get_sec(SEC_PCRES).len() % PCRE_SIZE != 0 { bail!("corrupt PCRES"); }
        if get_sec(SEC_FUZZY_IMG).len() % 16 != 0 { bail!("corrupt FUZZY_IMG"); }
        if get_sec(SEC_ICONS).len() % ICON_REC_SIZE != 0 { bail!("corrupt ICONS"); }
        if get_sec(SEC_FALLBACK_LDB).len() % 8 != 0 { bail!("corrupt FALLBACK_LDB"); }
        if get_sec(SEC_BYTECMP).len() % BYTECMP_SIZE != 0 { bail!("corrupt BYTECMP"); }
        if get_sec(SEC_CDB).len() % CDB_REC_SIZE != 0 { bail!("corrupt CDB"); }
        if ![0, 32].contains(&get_sec(SEC_DB_ID).len()) { bail!("corrupt DB_ID"); }
        if ![0, DELTA_INFO_LEN].contains(&get_sec(SEC_DELTA).len()) { bail!("corrupt DELTA"); }
        for kind in 0..3u32 {
            for algo in 0..3u32 {
                let s = get_sec(SEC_HASH + kind * 3 + algo);
                if s.is_empty() { continue; }
                if s.len() < 16 { bail!("truncated hash table"); }
                let n = rd32(s, 0) as usize;
                let hlen = rd32(s, 4) as usize;
                let nsizes = rd32(s, 12) as usize;
                if hlen != HASH_LEN[algo as usize] { bail!("bad hash len"); }
                if rd32(s, 8) as usize > n { bail!("bad unsized hash count"); }
                let expected = 16usize
                    .checked_add(nsizes.checked_mul(4).context("overflow")?)
                    .and_then(|x| x.checked_add(65537 * 4))
                    .and_then(|x| x.checked_add(n.checked_mul(hlen + 8)?))
                    .context("hash table overflow")?;
                if expected > s.len() { bail!("truncated hash table body"); }
            }
        }
        let mut targets = Vec::with_capacity(NUM_TARGETS as usize);
        for t in 0..NUM_TARGETS {
            let sa = get_sec(SEC_ANCHOR + t);
            if !sa.is_empty() { Self::validate_anchor(sa)?; }
            let ss = get_sec(SEC_SHORT + t);
            let short = if ss.is_empty() { None } else { Some(Self::parse_short(ss)?) };
            let sf = get_sec(SEC_FIXED + t);
            let fixed = if sf.is_empty() { None } else { Some(Self::parse_fixed(sf)?) };
            targets.push(TargetIndex { short, fixed });
        }
        Ok(targets)
    }

    pub fn section(&self, id: u32) -> &[u8] {
        let Some(&(o, l)) = self.sec.get(id as usize) else { return &[] };
        &self.map[o..o + l]
    }

    /// Phishing check entries (`.pdb` / `.wdb`), read on first use; `None` without protected domains.
    pub fn phish(&self) -> Option<&crate::url::phish::PhishDb> {
        self.phish.get_or_init(|| crate::url::phish::PhishDb::from_section(self.section(SEC_PHISH))).as_ref()
    }

    pub fn meta(&self) -> &str {
        std::str::from_utf8(self.section(SEC_META)).unwrap_or("")
    }

    /// Content identifier of a full database (`SEC_DB_ID`).
    pub fn db_id(&self) -> Option<[u8; 32]> {
        self.section(SEC_DB_ID).try_into().ok()
    }

    pub fn signature_stats(&self) -> SignatureStats {
        let content_rules = self.section(SEC_SIGS).len() / SIG_SIZE;
        let mut hash_sigs = 0usize;
        for kind in [HK_FILE, HK_PESECT] {
            for algo in [HA_MD5, HA_SHA1, HA_SHA256] {
                let s = self.section(SEC_HASH + kind * 3 + algo);
                if s.len() >= 4 {
                    hash_sigs += rd32(s, 0) as usize;
                }
            }
        }
        let cdb_rules = self.section(SEC_CDB).len() / CDB_REC_SIZE;
        let fuzzy_sigs = self.section(SEC_FUZZY_IMG).len() / 16;
        SignatureStats {
            total: content_rules + hash_sigs + cdb_rules + fuzzy_sigs,
            content_rules,
            hash_sigs,
            cdb_rules,
            fuzzy_sigs,
            db_bytes: self.map.len(),
        }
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
            handler_type: rd32(c, 28),
            icon_group1: rd32(c, 32),
            icon_group2: rd32(c, 36),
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
        if idx >= sig.nsub() { return None; }
        let s = as_u32s(self.section(SEC_SIG_SUBS));
        let off = (sig.subs_off() + idx).checked_mul(2)?;
        let a = *s.get(off)?;
        let b = *s.get(off + 1)?;
        let tag = a >> SUB_TAG_SHIFT;
        let id0 = a & SUB_ID_MASK;
        match tag {
            SUB_HEX1 => Some(SigSub::Hex1(id0)),
            SUB_HEX2 => Some(SigSub::Hex2(id0, b)),
            SUB_PCRE => Some(SigSub::Pcre(id0)),
            SUB_BYTECMP => Some(SigSub::ByteCmp(id0)),
            SUB_INTTEST => Some(SigSub::IntTest(id0, b)),
            SUB_HEXN => Some(SigSub::HexN(id0, b)),
            _ => None,
        }
    }

    /// The subpatterns of a `SigSub::HexN` (empty when the list lies outside its section).
    pub fn sub_list(&self, first: u32, n: u32) -> &[u32] {
        let s = as_u32s(self.section(SEC_SUB_LISTS));
        let (first, n) = (first as usize, n as usize);
        first.checked_add(n).and_then(|e| s.get(first..e)).unwrap_or(&[])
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

    pub fn pcre_regex(&self, id: u32) -> Option<Arc<CompiledRegex>> {
        if let Ok(g) = self.pcre_cache.read()
            && let Some(v) = g.get(&id) {
                return v.clone();
            }
        let rec = self.pcre_rec(id)?;
        let pat = self.pcre_pattern(&rec)?;
        let flags = rec.flags();
        let built = build_pcre_compiled(pat, flags).ok().map(Arc::new);
        if let Ok(mut g) = self.pcre_cache.write() {
            g.insert(id, built.clone());
        }
        built
    }

    pub fn bytecmp_rec(&self, id: u32) -> Option<ByteCmpRec> {
        let s = self.section(SEC_BYTECMP);
        let off = (id as usize).checked_mul(BYTECMP_SIZE)?;
        let b = s.get(off..off + BYTECMP_SIZE)?;
        Some(ByteCmpRec::decode(b))
    }

    /// Look up matching `sig_id`s for a 64-bit fuzzy image hash.
    pub fn fuzzy_img_lookup(&self, hash: u64, out: &mut Vec<u32>) {
        let s = self.section(SEC_FUZZY_IMG);
        let n = s.len() / 16;
        if n == 0 { return; }
        let (mut lo, mut hi) = (0usize, n);
        while lo < hi {
            let mid = (lo + hi) / 2;
            let k = rd64(s, mid * 16);
            if k < hash { lo = mid + 1; } else { hi = mid; }
        }
        let mut i = lo;
        while i < n && rd64(s, i * 16) == hash {
            out.push(rd32(s, i * 16 + 8));
            i += 1;
        }
    }

    pub fn has_fuzzy_imgs(&self) -> bool {
        !self.section(SEC_FUZZY_IMG).is_empty()
    }

    /// Check if any extracted PE icon matches `.idb` entries belonging to `g1` / `g2`.
    pub fn icon_group_matches(&self, pe_icons: &[[u8; 62]], want_g1: u32, want_g2: u32) -> bool {
        if pe_icons.is_empty() { return false; }
        let s = self.section(SEC_ICONS);
        for chunk in s.as_chunks::<ICON_REC_SIZE>().0 {
            let g1 = rd32(chunk, 0);
            let g2 = rd32(chunk, 4);
            if (want_g1 != 0 && g1 != want_g1) || (want_g2 != 0 && g2 != want_g2) {
                continue;
            }
            let sig: &[u8; 62] = chunk[8..70].try_into().unwrap();
            if pe_icons.iter().any(|ic| crate::img::icon_matches(ic, sig)) {
                return true;
            }
        }
        false
    }

    pub fn fallback_ldbs(&self) -> &[u32] {
        as_u32s(self.section(SEC_FALLBACK_LDB))
    }

    pub(crate) fn has_patterns_for(&self, target: u32) -> bool {
        self.pattern_targets & (1 << target) != 0
    }

    pub fn has_cdbs(&self) -> bool {
        !self.section(SEC_CDB).is_empty()
    }

    fn cdb_regex(&self, id: u32, off: usize, len: usize) -> Option<Arc<Regex>> {
        if let Some(hit) = self.cdb_cache.read().unwrap().get(&id) {
            return hit.clone();
        }
        let raw = self.section(SEC_CDB_DATA).get(off..off + len)?;
        let pat = std::str::from_utf8(raw).ok()?;
        let compiled = RegexBuilder::new(pat).unicode(false).size_limit(1 << 20).build().ok().map(Arc::new);
        self.cdb_cache.write().unwrap().insert(id, compiled.clone());
        compiled
    }

    /// Match a container entry against `.cdb` container metadata rules.
    #[allow(clippy::too_many_arguments)]
    pub fn match_cdb(
        &self,
        container: u32,
        container_size: u64,
        fname: &str,
        csize: u64,
        rsize: u64,
        encrypted: bool,
        fpos: u32,
        crc32: Option<u32>,
        out: &mut Vec<u32>,
    ) {
        let s = self.section(SEC_CDB);
        if s.is_empty() {
            return;
        }
        let within = |v: u64, lo: u32, hi: u32| v >= lo as u64 && v <= hi as u64;
        for (idx, rec) in s.as_chunks::<CDB_REC_SIZE>().0.iter().enumerate() {
            let want_cont = rd32(rec, 4);
            if want_cont != CONT_NONE && want_cont != container {
                continue;
            }
            let (cs_lo, cs_hi) = (rd32(rec, 8), rd32(rec, 12));
            if !within(container_size, cs_lo, cs_hi) {
                continue;
            }
            let (fc_lo, fc_hi) = (rd32(rec, 16), rd32(rec, 20));
            if !within(csize, fc_lo, fc_hi) {
                continue;
            }
            let (fr_lo, fr_hi) = (rd32(rec, 24), rd32(rec, 28));
            if !within(rsize, fr_lo, fr_hi) {
                continue;
            }
            let (fp_lo, fp_hi) = (rd32(rec, 32), rd32(rec, 36));
            if !within(fpos as u64, fp_lo, fp_hi) {
                continue;
            }
            let flags = rd32(rec, 44);
            if (flags & CDB_FLAG_CRC) != 0
                && crc32 != Some(rd32(rec, 40)) {
                    continue;
                }
            if (flags & CDB_FLAG_ENC) != 0 {
                let want_enc = (flags & CDB_FLAG_ENC_WANT) != 0;
                if encrypted != want_enc {
                    continue;
                }
            }
            let roff = rd32(rec, 48) as usize;
            let rlen = rd32(rec, 52) as usize;
            if rlen > 0 {
                let Some(re) = self.cdb_regex(idx as u32, roff, rlen) else { continue };
                if !re.is_match(fname.as_bytes()) {
                    continue;
                }
            }
            out.push(rd32(rec, 0));
        }
    }

    pub fn hash_table(&self, kind: u32, algo: u32) -> Option<HashTable<'_>> {
        let s = self.section(SEC_HASH + kind * 3 + algo);
        if s.len() < 16 { return None; }
        let n = rd32(s, 0) as usize;
        let hlen = rd32(s, 4) as usize;
        let any_size = rd32(s, 8) != 0;
        let nsizes = rd32(s, 12) as usize;
        let sizes_end = 16 + nsizes * 4;
        let idx_end = sizes_end + 65537 * 4;
        let sizes = as_u32s(&s[16..sizes_end]);
        let index = as_u32s(&s[sizes_end..idx_end]);
        let entries = &s[idx_end..idx_end + n * (hlen + 8)];
        Some(HashTable { hlen, any_size, sizes, index, entries })
    }

    /// File and PE section hash signatures with an unknown size (`*`); allow-list entries are not counted.
    pub fn unsized_hash_sigs(&self) -> usize {
        let mut n = 0;
        for kind in [HK_FILE, HK_PESECT] {
            for algo in [HA_MD5, HA_SHA1, HA_SHA256] {
                let s = self.section(SEC_HASH + kind * 3 + algo);
                if s.len() >= 16 {
                    n += rd32(s, 8) as usize;
                }
            }
        }
        n
    }

    pub fn anchor_table(&self, target: u32) -> Option<AnchorTable<'_>> {
        let s = self.section(SEC_ANCHOR + target);
        if s.len() < 16 { return None; }
        Self::validate_anchor(s).ok()
    }

    pub fn short_table(&self, target: u32) -> Option<&ShortIndex> {
        self.targets.get(target as usize)?.short.as_ref()
    }

    pub fn fixed_table(&self, target: u32) -> Option<FixedTable<'_>> {
        let fx = self.targets.get(target as usize)?.fixed.as_ref()?;
        let s = self.section(SEC_FIXED + target);
        let anchor4 = fx.anchor4.and_then(|(a, b)| s.get(a..b)).and_then(|a4| Self::validate_anchor(a4).ok());
        Some(FixedTable { groups: &fx.groups, anchor4, short: fx.short.as_ref() })
    }
}

/// Compile a PCRE pattern: prefers linear-time `regex::bytes`, falls back to
/// backtrack-bounded `fancy-regex` when `PCRE_FANCY` is set (for backreferences / lookarounds).
pub fn build_pcre_compiled(pat: &str, flags: u8) -> Result<CompiledRegex> {
    let cleaned = pat.replace(r"\/", "/");
    if flags & PCRE_FANCY == 0 {
        let mut b = RegexBuilder::new(&cleaned);
        b.unicode(false)
            .case_insensitive(flags & PCRE_I != 0)
            .dot_matches_new_line(flags & PCRE_S != 0)
            .multi_line(flags & PCRE_M != 0)
            .swap_greed(flags & PCRE_U != 0)
            .size_limit(2 << 20)
            .dfa_size_limit(2 << 20);
        return Ok(CompiledRegex::Fast(b.build()?));
    }
    // Fancy-regex fallback for backreferences / lookarounds: prepend inline flags & cap backtracking.
    // Note: fancy-regex operates on UTF-8 &str (Latin-1 mapped U+0000..U+00FF), so do NOT disable Unicode (?-u),
    // which regex::Regex rejects whenever a pattern can match non-ASCII bytes like `[^\s]` or `.`.
    let mut prefix = String::new();
    if flags & (PCRE_I | PCRE_S | PCRE_M | PCRE_U) != 0 {
        prefix.push_str("(?");
        if flags & PCRE_I != 0 { prefix.push('i'); }
        if flags & PCRE_S != 0 { prefix.push('s'); }
        if flags & PCRE_M != 0 { prefix.push('m'); }
        if flags & PCRE_U != 0 { prefix.push('U'); }
        prefix.push(')');
    }
    // Convert PCRE `(?P=name)` to fancy-regex `\k<name>`
    let mut fixed = String::with_capacity(cleaned.len() + 16);
    let mut rest = cleaned.as_str();
    while let Some(pos) = rest.find("(?P=") {
        fixed.push_str(&rest[..pos]);
        rest = &rest[pos + 4..];
        if let Some(end) = rest.find(')') {
            fixed.push_str(r"\k<");
            fixed.push_str(&rest[..end]);
            fixed.push('>');
            rest = &rest[end + 1..];
        } else {
            fixed.push_str("(?P=");
        }
    }
    fixed.push_str(rest);
    let full = format!("{prefix}{fixed}");
    let re = FancyBuilder::new(&full)
        .backtrack_limit(100_000)
        .delegate_size_limit(2 << 20)
        .build()?;
    Ok(CompiledRegex::Fancy(re))
}
