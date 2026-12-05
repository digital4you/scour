//! Similarity database file: known-bad import hashes, TLSH and ssdeep digests in a separate,
//! memory-mapped file (like the URL database, not a `.scdb` section), written to a temporary
//! file and renamed into place by `scour sim-compile`, validated on open as untrusted input.
//!
//! Layout (integers little-endian, sections 8-byte aligned):
//! ```text
//!   0  magic "SCOURSIM"
//!   8  u32 format version (1)
//!  12  u32 zero
//!  16  u64 sample count NM        (a listed sample: feed, label, optional SHA-256)
//!  24  u64 import-hash entries NI
//!  32  u64 TLSH entries NT
//!  40  u64 ssdeep entries NS
//!  48  u64 ssdeep postings NP
//!  56  u64 ssdeep buckets NB      (power of two; 0 without ssdeep entries)
//!  64  i64 build time (Unix seconds)
//!  72  u64 string block length S
//!  80  u64 info block length L
//!  88  8 zero bytes
//!  96  BLAKE3 of bytes 0..96 followed by bytes 128..end
//! 128  NM x 40: SHA-256 (32, zero if unknown), u32 label offset in the string block (label is
//!               NUL-terminated), u16 feed index, u16 flags (bit 0: SHA-256 known)
//!      NI x 24: MD5 (16), u32 hashed-string length (u32::MAX: any), u32 sample; ascending MD5
//!      if NT > 0: 65537 x u32 bucket starts, bucket = length byte << 8 | q1 << 4 | q2
//!      NT x 40: checksum, length byte, q1 << 4 | q2, 0, u32 sample, code as two 128-bit planes
//!               (high bits, low bits; see `tlsh::Planes`), in bucket order
//!      NS x 12: u32 sample, u8 log2(block size / 3), u8 part-1 length, u8 part-2 length, 0,
//!               u32 offset of part 1 + part 2 in the string block
//!      if NS > 0: NB + 1 x u32 bucket starts, NP x u32 postings: entry index (bits 0-23) and
//!               an 8-bit fingerprint of the key (bits 24-31); a key is a 7-character substring
//!               of a part (after runs of more than three equal characters are cut to three)
//!               with the part's block size, or a whole first part with its block size
//!      S bytes: string block; L bytes: info block, UTF-8 lines of tab-separated fields:
//!        feed      NAME FORMAT ENTRIES MTIME SIZE
//!        skipped   FEED_INDEX REASON COUNT
//!        excluded  KIND COUNT
//! ```

use super::{ssdeep, tlsh};
use anyhow::{bail, Context, Result};
use memmap2::Mmap;
use std::fs::File;
use std::path::Path;

pub const MAGIC: &[u8; 8] = b"SCOURSIM";
pub const VERSION: u32 = 1;
pub const HEADER_LEN: usize = 128;
pub const SAMPLE_LEN: usize = 40;
pub const IMP_LEN: usize = 24;
pub const TLSH_LEN: usize = 40;
pub const SSDEEP_LEN: usize = 12;
pub const TLSH_BUCKETS: usize = 65536;
/// Entry indexes of the ssdeep postings have 24 bits.
pub const MAX_SSDEEP: u64 = 1 << 24;
pub const MAX_FEEDS: usize = 4096;
pub const MAX_INFO_LEN: u64 = 16 << 20;
pub const ANY_SIZE: u32 = u32::MAX;

pub fn align8(x: u64) -> u64 {
    (x + 7) & !7
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn rd_u128(b: &[u8], off: usize) -> u128 {
    u128::from_le_bytes(b[off..off + 16].try_into().unwrap())
}

pub fn checksum(header96: &[u8], body: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(header96);
    h.update(body);
    *h.finalize().as_bytes()
}

/// Key of an ssdeep posting: block-size exponent and a 7-character substring, or (`whole`) a
/// whole first part.
pub fn gram_key(exp: u8, s: &[u8], whole: bool) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ (exp as u64) << 8 ^ whole as u64;
    for &c in s {
        h = (h ^ c as u64).wrapping_mul(0x0000_0100_0000_01b3);
    }
    // Final mix (bucket index uses the low bits, the fingerprint the top byte).
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ h >> 33
}

/// Every posting key of a part (deduplicated by the caller).
pub fn part_keys(exp: u8, part: &[u8], out: &mut Vec<u64>) {
    if part.len() >= 7 {
        for w in part.windows(7) {
            out.push(gram_key(exp, w, false));
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FeedInfo {
    pub name: String,
    pub format: String,
    pub entries: u64,
    pub mtime: i64,
    pub size: u64,
    pub skipped: Vec<(String, u64)>,
}

#[derive(Debug, Clone, Default)]
pub struct Info {
    pub built: i64,
    pub feeds: Vec<FeedInfo>,
    /// (kind, count) of entries dropped by the exclusion list.
    pub excluded: Vec<(String, u64)>,
}

impl Info {
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        for f in &self.feeds {
            s.push_str(&format!("feed\t{}\t{}\t{}\t{}\t{}\n", f.name, f.format, f.entries, f.mtime, f.size));
        }
        for (i, f) in self.feeds.iter().enumerate() {
            for (reason, n) in &f.skipped {
                s.push_str(&format!("skipped\t{i}\t{reason}\t{n}\n"));
            }
        }
        for (k, n) in &self.excluded {
            s.push_str(&format!("excluded\t{k}\t{n}\n"));
        }
        s
    }

    fn parse(text: &str, built: i64) -> Result<Info> {
        let mut info = Info { built, ..Info::default() };
        let token_ok = |t: &str| !t.is_empty() && t.len() <= 64 && t.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        for (no, line) in text.lines().enumerate() {
            let f: Vec<&str> = line.split('\t').collect();
            let bad = || anyhow::anyhow!("info line {}: malformed", no + 1);
            match (f[0], f.len()) {
                ("feed", 6) => {
                    if info.feeds.len() >= MAX_FEEDS || !token_ok(f[1]) || !token_ok(f[2]) {
                        return Err(bad());
                    }
                    info.feeds.push(FeedInfo {
                        name: f[1].to_string(),
                        format: f[2].to_string(),
                        entries: f[3].parse().map_err(|_| bad())?,
                        mtime: f[4].parse().map_err(|_| bad())?,
                        size: f[5].parse().map_err(|_| bad())?,
                        skipped: Vec::new(),
                    });
                }
                ("skipped", 4) => {
                    let idx: usize = f[1].parse().map_err(|_| bad())?;
                    let n: u64 = f[3].parse().map_err(|_| bad())?;
                    let feed = info.feeds.get_mut(idx).ok_or_else(bad)?;
                    if !token_ok(f[2]) || feed.skipped.len() >= 64 {
                        return Err(bad());
                    }
                    feed.skipped.push((f[2].to_string(), n));
                }
                ("excluded", 3) => {
                    if !token_ok(f[1]) || info.excluded.len() >= 16 {
                        return Err(bad());
                    }
                    info.excluded.push((f[1].to_string(), f[2].parse().map_err(|_| bad())?));
                }
                _ => return Err(bad()),
            }
        }
        Ok(info)
    }
}

/// Section offsets of a validated image.
#[derive(Clone, Copy, Debug, Default)]
pub struct Layout {
    nm: usize,
    ni: usize,
    nt: usize,
    ns: usize,
    np: usize,
    nb: usize,
    samples: usize,
    imp: usize,
    tdir: usize,
    tlsh: usize,
    sent: usize,
    sdir: usize,
    post: usize,
    strings: usize,
    strings_len: usize,
    info: usize,
}

fn layout(b: &[u8]) -> Result<(Layout, u64, u64)> {
    if b.len() < HEADER_LEN || &b[..8] != MAGIC {
        bail!("not a scour similarity database");
    }
    let version = rd_u32(b, 8);
    if version != VERSION {
        bail!("unsupported similarity database version {version} (expected {VERSION})");
    }
    if rd_u32(b, 12) != 0 || b[88..96].iter().any(|&x| x != 0) {
        bail!("corrupt header (reserved bytes)");
    }
    let (nm, ni, nt, ns, np, nb) = (rd_u64(b, 16), rd_u64(b, 24), rd_u64(b, 32), rd_u64(b, 40), rd_u64(b, 48), rd_u64(b, 56));
    let built = rd_u64(b, 64);
    let (sl, il) = (rd_u64(b, 72), rd_u64(b, 80));
    let len = b.len() as u64;
    // Every count is bounded by the file length before any multiplication.
    if [nm, ni, nt, ns, np, nb, sl, il].iter().any(|&x| x > len) || il > MAX_INFO_LEN || ns > MAX_SSDEEP {
        bail!("corrupt header (counts)");
    }
    if (ns == 0) != (nb == 0) || nb != 0 && !nb.is_power_of_two() {
        bail!("corrupt header (ssdeep buckets)");
    }
    let mut o = HEADER_LEN as u64;
    let mut l = Layout { nm: nm as usize, ni: ni as usize, nt: nt as usize, ns: ns as usize, np: np as usize, nb: nb as usize, ..Layout::default() };
    l.samples = o as usize;
    o += nm * SAMPLE_LEN as u64;
    l.imp = o as usize;
    o += ni * IMP_LEN as u64;
    l.tdir = o as usize;
    if nt > 0 {
        o += (TLSH_BUCKETS as u64 + 1) * 4;
        o = align8(o);
    }
    l.tlsh = o as usize;
    o += nt * TLSH_LEN as u64;
    l.sent = o as usize;
    o += ns * SSDEEP_LEN as u64;
    l.sdir = o as usize;
    if ns > 0 {
        o += (nb + 1) * 4;
    }
    l.post = o as usize;
    o += np * 4;
    o = align8(o);
    l.strings = o as usize;
    l.strings_len = sl as usize;
    o += sl;
    l.info = o as usize;
    o += il;
    if o != len {
        bail!("corrupt or truncated file: header describes {o} bytes, file has {len}");
    }
    Ok((l, built, il))
}

/// Validate a complete similarity database image (structure, checksum, every entry).
pub fn validate(b: &[u8]) -> Result<(Layout, Info)> {
    let (l, built, _) = layout(b)?;
    if checksum(&b[..96], &b[HEADER_LEN..]) != b[96..128] {
        bail!("checksum mismatch (damaged file)");
    }
    let text = std::str::from_utf8(&b[l.info..]).context("info block is not UTF-8")?;
    let info = Info::parse(text, built as i64)?;
    let strings = &b[l.strings..l.strings + l.strings_len];
    for i in 0..l.nm {
        let o = l.samples + i * SAMPLE_LEN;
        let lab = rd_u32(b, o + 32) as usize;
        let feed = u16::from_le_bytes([b[o + 36], b[o + 37]]) as usize;
        let flags = u16::from_le_bytes([b[o + 38], b[o + 39]]);
        let label_ok = lab < strings.len() && memchr::memchr(0, &strings[lab..]).is_some_and(|n| n <= 64 && std::str::from_utf8(&strings[lab..lab + n]).is_ok());
        if !label_ok || feed >= info.feeds.len() || flags > 1 {
            bail!("sample {i}: invalid record");
        }
    }
    let sample_ok = |s: u32| (s as usize) < l.nm;
    for i in 0..l.ni {
        let o = l.imp + i * IMP_LEN;
        if i > 0 && b[o - IMP_LEN..o - IMP_LEN + 16] > b[o..o + 16] {
            bail!("import-hash table not sorted at entry {i}");
        }
        if !sample_ok(rd_u32(b, o + 20)) {
            bail!("import-hash entry {i}: invalid sample");
        }
    }
    if l.nt > 0 {
        let mut prev = 0u32;
        for k in 0..=TLSH_BUCKETS {
            let v = rd_u32(b, l.tdir + 4 * k);
            if v < prev || v as usize > l.nt || k == 0 && v != 0 || k == TLSH_BUCKETS && v as usize != l.nt {
                bail!("TLSH bucket table corrupt");
            }
            prev = v;
        }
        for i in 0..l.nt {
            let o = l.tlsh + i * TLSH_LEN;
            let bucket = (b[o + 1] as usize) << 8 | b[o + 2] as usize;
            let (s, e) = (rd_u32(b, l.tdir + 4 * bucket) as usize, rd_u32(b, l.tdir + 4 * bucket + 4) as usize);
            if !(s..e).contains(&i) || b[o + 3] != 0 || !sample_ok(rd_u32(b, o + 4)) {
                bail!("TLSH entry {i}: invalid");
            }
        }
    }
    for i in 0..l.ns {
        let o = l.sent + i * SSDEEP_LEN;
        let (exp, l1, l2) = (b[o + 4] as usize, b[o + 5] as usize, b[o + 6] as usize);
        let so = rd_u32(b, o + 8) as usize;
        let parts_ok = l1 <= 64 && l2 <= 64 && so.checked_add(l1 + l2).is_some_and(|e| e <= strings.len()) && strings[so..so + l1 + l2].iter().all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/');
        if !sample_ok(rd_u32(b, o)) || exp > 30 || b[o + 7] != 0 || !parts_ok {
            bail!("ssdeep entry {i}: invalid");
        }
    }
    if l.ns > 0 {
        let mut prev = 0u32;
        for k in 0..=l.nb {
            let v = rd_u32(b, l.sdir + 4 * k);
            if v < prev || v as usize > l.np || k == 0 && v != 0 || k == l.nb && v as usize != l.np {
                bail!("ssdeep bucket table corrupt");
            }
            prev = v;
        }
        for i in 0..l.np {
            if (rd_u32(b, l.post + 4 * i) & 0xff_ffff) as usize >= l.ns {
                bail!("ssdeep posting {i}: invalid entry");
            }
        }
    } else if l.np != 0 {
        bail!("ssdeep postings without entries");
    }
    Ok((l, info))
}

/// A listed sample.
#[derive(Clone, Debug)]
pub struct Sample<'a> {
    pub feed: &'a str,
    pub label: &'a str,
    pub sha256: Option<[u8; 32]>,
}

/// A TLSH entry within the distance threshold.
pub struct TlshHit {
    pub entry: usize,
    pub sample: u32,
    pub distance: u32,
}

pub struct SimDb {
    map: Mmap,
    l: Layout,
    pub info: Info,
    pub file_id: (u64, u64, i128, u64),
    /// Distinct for every database opened by this process (keys cached scan results).
    pub load_id: u64,
}

impl SimDb {
    pub fn open(path: &Path) -> Result<SimDb> {
        let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let md = f.metadata()?;
        if !md.is_file() {
            bail!("{}: not a regular file", path.display());
        }
        if md.len() < HEADER_LEN as u64 {
            bail!("{}: not a scour similarity database (too short)", path.display());
        }
        let map = unsafe { Mmap::map(&f)? };
        let (l, info) = validate(&map).with_context(|| format!("validating {}", path.display()))?;
        #[cfg(unix)]
        let _ = map.advise(memmap2::Advice::Random);
        static LOADS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let load_id = LOADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(SimDb { map, l, info, file_id: crate::url::db::file_id(&md), load_id })
    }

    pub fn counts(&self) -> (usize, usize, usize, usize) {
        (self.l.nm, self.l.ni, self.l.nt, self.l.ns)
    }

    pub fn file_bytes(&self) -> usize {
        self.map.len()
    }

    pub fn sample(&self, i: u32) -> Sample<'_> {
        let o = self.l.samples + i as usize * SAMPLE_LEN;
        let b = &self.map;
        let lab = self.l.strings + rd_u32(b, o + 32) as usize;
        let end = lab + memchr::memchr(0, &b[lab..]).unwrap_or(0);
        let feed = u16::from_le_bytes([b[o + 36], b[o + 37]]) as usize;
        let known = b[o + 38] & 1 == 1;
        Sample {
            feed: self.info.feeds.get(feed).map_or("-", |f| f.name.as_str()),
            label: std::str::from_utf8(&b[lab..end]).unwrap_or(""),
            sha256: known.then(|| b[o..o + 32].try_into().unwrap()),
        }
    }

    /// Samples listed with this import hash (and a matching or unspecified size).
    /// Listed entries with this MD5 and this size or no size: (sample, listed size or ANY_SIZE).
    pub fn find_imphash(&self, md5: &[u8; 16], size: u64) -> Vec<(u32, u32)> {
        let b = &self.map;
        let at = |i: usize| &b[self.l.imp + i * IMP_LEN..self.l.imp + i * IMP_LEN + 16];
        let (mut lo, mut hi) = (0usize, self.l.ni);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if at(mid) < &md5[..] {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut out = Vec::new();
        while lo < self.l.ni && at(lo) == &md5[..] {
            let o = self.l.imp + lo * IMP_LEN;
            let sz = rd_u32(b, o + 16);
            if sz == ANY_SIZE || sz as u64 == size {
                out.push((rd_u32(b, o + 20), sz));
            }
            lo += 1;
        }
        out
    }

    /// TLSH entries within `max` of `q` (length included): only buckets whose header part of the
    /// distance is at most `max` are read. Returns the hits and the number of entries compared.
    pub fn find_tlsh(&self, q: &tlsh::Tlsh, max: u32, limit: usize) -> (Vec<TlshHit>, usize) {
        let mut hits = Vec::new();
        let mut compared = 0;
        if self.l.nt == 0 {
            return (hits, 0);
        }
        let b = &self.map;
        let qp = tlsh::Planes::from_code(&q.code);
        let dir = |k: usize| rd_u32(b, self.l.tdir + 4 * k) as usize;
        for dl in -4i32..=4 {
            let lv = (q.lvalue as i32 + dl).rem_euclid(256) as u8;
            let lc = tlsh::length_cost(q.lvalue, lv);
            if lc > max {
                continue;
            }
            for q1 in 0..16u8 {
                let c1 = lc + tlsh::ratio_cost(q.q1, q1);
                if c1 > max {
                    continue;
                }
                for q2 in 0..16u8 {
                    let hc = c1 + tlsh::ratio_cost(q.q2, q2);
                    if hc > max {
                        continue;
                    }
                    let k = (lv as usize) << 8 | (q1 as usize) << 4 | q2 as usize;
                    for i in dir(k)..dir(k + 1) {
                        let o = self.l.tlsh + i * TLSH_LEN;
                        compared += 1;
                        let d = hc + (b[o] != q.checksum) as u32 + tlsh::code_distance(&qp, &tlsh::Planes { hi: rd_u128(b, o + 8), lo: rd_u128(b, o + 24) });
                        if d <= max {
                            hits.push(TlshHit { entry: i, sample: rd_u32(b, o + 4), distance: d });
                            if hits.len() >= limit {
                                return (hits, compared);
                            }
                        }
                    }
                }
            }
        }
        (hits, compared)
    }

    pub fn tlsh_entry(&self, i: usize) -> tlsh::Tlsh {
        let b = &self.map;
        let o = self.l.tlsh + i * TLSH_LEN;
        let p = tlsh::Planes { hi: rd_u128(b, o + 8), lo: rd_u128(b, o + 24) };
        let mut code = [0u8; 32];
        for (k, c) in code.iter_mut().enumerate() {
            for j in 0..4 {
                let bit = 4 * k + j;
                let v = ((p.hi >> bit) & 1) << 1 | (p.lo >> bit) & 1;
                *c |= (v as u8) << (2 * j);
            }
        }
        tlsh::Tlsh { checksum: b[o], lvalue: b[o + 1], q1: b[o + 2] >> 4, q2: b[o + 2] & 15, code }
    }

    pub fn ssdeep_entry(&self, i: usize) -> (u32, ssdeep::Digest) {
        let b = &self.map;
        let o = self.l.sent + i * SSDEEP_LEN;
        let (exp, l1, l2) = (b[o + 4], b[o + 5] as usize, b[o + 6] as usize);
        let so = self.l.strings + rd_u32(b, o + 8) as usize;
        let s = |x: &[u8]| String::from_utf8_lossy(x).into_owned();
        (rd_u32(b, o), ssdeep::Digest { block_size: 3 << exp, part1: s(&b[so..so + l1]), part2: s(&b[so + l1..so + l1 + l2]) })
    }

    /// ssdeep entries sharing a posting key with `q` (a 7-character substring of a part at a
    /// compatible block size, or the same first part): every entry that can score above 0.
    /// Returns the candidate entry indexes (at most `limit`; `true` when cut).
    pub fn ssdeep_candidates(&self, q: &ssdeep::Digest, limit: usize) -> (Vec<u32>, bool) {
        let mut out = Vec::new();
        if self.l.ns == 0 {
            return (out, false);
        }
        let exp = (q.block_size / 3).trailing_zeros() as u8;
        let mut keys = Vec::with_capacity(128);
        let p1 = ssdeep::eliminate_sequences(q.part1.as_bytes());
        let p2 = ssdeep::eliminate_sequences(q.part2.as_bytes());
        part_keys(exp, &p1, &mut keys);
        if exp < 30 {
            part_keys(exp + 1, &p2, &mut keys);
        }
        keys.push(gram_key(exp, &p1, true));
        keys.sort_unstable();
        keys.dedup();
        let b = &self.map;
        let mask = self.l.nb as u64 - 1;
        for k in keys {
            let bucket = (k & mask) as usize;
            let fp = (k >> 56) as u32;
            let (s, e) = (rd_u32(b, self.l.sdir + 4 * bucket) as usize, rd_u32(b, self.l.sdir + 4 * bucket + 4) as usize);
            for i in s..e {
                let p = rd_u32(b, self.l.post + 4 * i);
                if p >> 24 == fp {
                    out.push(p & 0xff_ffff);
                }
            }
            if out.len() > limit {
                break;
            }
        }
        out.sort_unstable();
        out.dedup();
        let cut = out.len() > limit;
        out.truncate(limit);
        (out, cut)
    }
}
