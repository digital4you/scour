//! URL database file: a separate, memory-mapped file (not a `.scdb` section) so feeds can be
//! recompiled every few minutes without touching the signature database. Written to a
//! temporary file and renamed into place; validated on open as untrusted input.
//!
//! Layout (integers little-endian):
//! ```text
//!   0  magic "SCOURURL"
//!   8  u32 format version (2)
//!  12  u32 hash width in bytes (8)
//!  16  u64 entry count N
//!  24  i64 build time (Unix seconds)
//!  32  u64 info block length L
//!  40  u64 popular-domain section length P
//!  48  u64 suffix section length S
//!  56  8 zero bytes
//!  64  BLAKE3 of bytes 0..64 followed by bytes 96..end
//!  96  N x 8 bytes: first 8 bytes of SHA-256(expression), ascending
//!      N x u32: kind (bits 0-7: 0 url, 1 host, 2 ip, 3 allow, 4 redirector, 5 exact-host allow),
//!               feed index (bits 8-23, 0xffff for allow/redirector), bits 24-31 zero
//!      L bytes: info block, UTF-8 lines of tab-separated fields:
//!        feed      NAME FORMAT ENTRIES MTIME SIZE
//!        rejected  FEED_INDEX REASON COUNT   (popular-domain: dropped by the popular-domain
//!                                             guard, listed in DATABASE.popular-dropped.tsv)
//!        unknown-tld FEED_INDEX COUNT   (accepted host names whose TLD is not in the
//!                                        Public Suffix List used at compile time)
//!        changed   FEED_INDEX TIME      (when the feed's entries last changed, Unix seconds,
//!                                        as the updater observed it; absent if unknown)
//!        static    FEED_INDEX           (the list may legitimately stay unchanged: never stale)
//!        allow     COUNT
//!        redirectors COUNT
//!        popular   COUNT                (domains in the popular-domain guard, 0 without)
//!        stale-days DAYS                (updater's staleness threshold; absent if none)
//!      P bytes: popular domains in rank order, one per line (empty without a popularity
//!               list: the lookalike, confusable and brand heuristics are then disabled)
//!      S bytes: Public Suffix List rules used at compile time, one per line, ICANN rules,
//!               then the private section between `// ===BEGIN PRIVATE DOMAINS===` and
//!               `// ===END PRIVATE DOMAINS===` (used by the heuristics, [`super::heur`])
//! ```
//!
//! Version 1 files (no popular-domain and suffix sections) are rejected: rebuild them with
//! `scour url-compile` or `scour update --url-only`.

use anyhow::{bail, Context, Result};
use memmap2::Mmap;
use std::fs::File;
use std::path::Path;

pub const MAGIC: &[u8; 8] = b"SCOURURL";
pub const VERSION: u32 = 2;
pub const HASH_BYTES: usize = 8;
pub const HEADER_LEN: usize = 96;
pub const MAX_INFO_LEN: usize = 16 << 20;
/// Largest popular-domain and suffix sections.
pub const MAX_POPULAR_LEN: usize = 64 << 20;
pub const MAX_SUFFIX_LEN: usize = 16 << 20;
pub const MAX_FEEDS: usize = 4096;
/// Feed index used by allow-list and redirector entries.
pub const NO_FEED: u16 = u16::MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// A full URL from a URL feed: same host and path, any query.
    Url = 0,
    /// A host or domain: that host and its subdomains.
    Host = 1,
    /// An IP address as host.
    Ip = 2,
    /// Allow-list host: host and IP entries never apply to it or its subdomains.
    Allow = 3,
    /// Opaque redirector (shortener or click tracker): host or host/path prefix.
    Redirector = 4,
    /// Allow-list host, exact host only (platforms that also have tenant subdomains).
    AllowExact = 5,
}

impl Kind {
    pub fn from_u8(v: u8) -> Option<Kind> {
        Some(match v {
            0 => Kind::Url,
            1 => Kind::Host,
            2 => Kind::Ip,
            3 => Kind::Allow,
            4 => Kind::Redirector,
            5 => Kind::AllowExact,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Url => "url",
            Kind::Host => "host",
            Kind::Ip => "ip",
            Kind::Allow => "allow",
            Kind::Redirector => "redirector",
            Kind::AllowExact => "allow-exact",
        }
    }
}

pub fn pack_meta(kind: Kind, feed: u16) -> u32 {
    kind as u32 | (feed as u32) << 8
}

#[derive(Debug, Clone, Default)]
pub struct FeedInfo {
    pub name: String,
    pub format: String,
    pub entries: u64,
    pub mtime: i64,
    pub size: u64,
    pub rejected: Vec<(String, u64)>,
    /// Accepted host names whose TLD is missing from the Public Suffix List.
    pub unknown_tld: u64,
    /// When the feed's entries last changed (Unix seconds, 0 if unknown).
    pub changed: i64,
    /// The list may legitimately stay unchanged for months; never reported stale.
    pub may_be_static: bool,
}

impl FeedInfo {
    /// Entries dropped by the popular-domain guard.
    pub fn popular_dropped(&self) -> u64 {
        self.rejected.iter().filter(|(r, _)| r == "popular-domain").map(|(_, n)| n).sum()
    }

    /// Days since the entries last changed, if known and at least `stale_days` (> 0), unless
    /// the list may legitimately stay unchanged.
    pub fn stale(&self, stale_days: u64, now: i64) -> Option<i64> {
        if self.may_be_static {
            return None;
        }
        super::stale(self.changed, stale_days, now)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Info {
    pub built: i64,
    pub feeds: Vec<FeedInfo>,
    pub allow: u64,
    pub redirectors: u64,
    /// Domains in the popular-domain guard (0: no guard).
    pub popular: u64,
    /// Staleness threshold in days (0: none).
    pub stale_days: u64,
}

impl Info {
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        for f in &self.feeds {
            s.push_str(&format!("feed\t{}\t{}\t{}\t{}\t{}\n", f.name, f.format, f.entries, f.mtime, f.size));
        }
        for (i, f) in self.feeds.iter().enumerate() {
            for (reason, n) in &f.rejected {
                s.push_str(&format!("rejected\t{i}\t{reason}\t{n}\n"));
            }
            if f.unknown_tld > 0 {
                s.push_str(&format!("unknown-tld\t{i}\t{}\n", f.unknown_tld));
            }
            if f.changed > 0 {
                s.push_str(&format!("changed\t{i}\t{}\n", f.changed));
            }
            if f.may_be_static {
                s.push_str(&format!("static\t{i}\n"));
            }
        }
        s.push_str(&format!("allow\t{}\nredirectors\t{}\npopular\t{}\n", self.allow, self.redirectors, self.popular));
        if self.stale_days > 0 {
            s.push_str(&format!("stale-days\t{}\n", self.stale_days));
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
                        rejected: Vec::new(),
                        unknown_tld: 0,
                        changed: 0,
                        may_be_static: false,
                    });
                }
                ("unknown-tld", 3) => {
                    let idx: usize = f[1].parse().map_err(|_| bad())?;
                    info.feeds.get_mut(idx).ok_or_else(bad)?.unknown_tld = f[2].parse().map_err(|_| bad())?;
                }
                ("rejected", 4) => {
                    let idx: usize = f[1].parse().map_err(|_| bad())?;
                    let n: u64 = f[3].parse().map_err(|_| bad())?;
                    if !token_ok(f[2]) {
                        return Err(bad());
                    }
                    let feed = info.feeds.get_mut(idx).ok_or_else(bad)?;
                    if feed.rejected.len() >= 64 {
                        return Err(bad());
                    }
                    feed.rejected.push((f[2].to_string(), n));
                }
                ("changed", 3) => {
                    let idx: usize = f[1].parse().map_err(|_| bad())?;
                    info.feeds.get_mut(idx).ok_or_else(bad)?.changed = f[2].parse().map_err(|_| bad())?;
                }
                ("static", 2) => {
                    let idx: usize = f[1].parse().map_err(|_| bad())?;
                    info.feeds.get_mut(idx).ok_or_else(bad)?.may_be_static = true;
                }
                ("allow", 2) => info.allow = f[1].parse().map_err(|_| bad())?,
                ("redirectors", 2) => info.redirectors = f[1].parse().map_err(|_| bad())?,
                ("popular", 2) => info.popular = f[1].parse().map_err(|_| bad())?,
                ("stale-days", 2) => info.stale_days = f[1].parse().map_err(|_| bad())?,
                _ => return Err(bad()),
            }
        }
        Ok(info)
    }
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

/// Checksum over the header (without the checksum field) and the body.
pub fn checksum(header64: &[u8], body: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(header64);
    h.update(body);
    *h.finalize().as_bytes()
}

/// A validated URL database image.
pub struct Validated<'a> {
    pub entries: usize,
    pub info: Info,
    /// Popular domains in rank order.
    pub popular: Vec<&'a str>,
    /// Public Suffix List rules.
    pub suffixes: &'a str,
}

/// Validate a complete URL database image.
pub fn validate(b: &[u8]) -> Result<Validated<'_>> {
    if b.len() < HEADER_LEN || &b[..8] != MAGIC {
        bail!("not a scour URL database");
    }
    let version = rd_u32(b, 8);
    if version == 1 {
        bail!("URL database format version 1 is no longer supported (this scour reads version {VERSION}, which adds the popular-domain and suffix sections for the URL heuristics); rebuild it with scour url-compile or scour update --url-only");
    }
    if version != VERSION {
        bail!("unsupported URL database version {version} (expected {VERSION})");
    }
    if rd_u32(b, 12) as usize != HASH_BYTES {
        bail!("unsupported hash width {}", rd_u32(b, 12));
    }
    let n64 = rd_u64(b, 16);
    let built = rd_u64(b, 24) as i64;
    let info_len64 = rd_u64(b, 32);
    let popular_len64 = rd_u64(b, 40);
    let suffix_len64 = rd_u64(b, 48);
    if b[56..64].iter().any(|&x| x != 0) {
        bail!("corrupt header (reserved bytes)");
    }
    if info_len64 > MAX_INFO_LEN as u64 || popular_len64 > MAX_POPULAR_LEN as u64 || suffix_len64 > MAX_SUFFIX_LEN as u64 {
        bail!("corrupt header (section length)");
    }
    let expect = n64
        .checked_mul((HASH_BYTES + 4) as u64)
        .and_then(|x| x.checked_add(HEADER_LEN as u64))
        .and_then(|x| x.checked_add(info_len64 + popular_len64 + suffix_len64))
        .context("corrupt header (entry count)")?;
    if expect != b.len() as u64 {
        bail!("corrupt or truncated file: header describes {expect} bytes, file has {}", b.len());
    }
    if checksum(&b[..64], &b[HEADER_LEN..]) != b[64..96] {
        bail!("checksum mismatch (damaged file)");
    }
    let n = n64 as usize;
    let meta_off = HEADER_LEN + n * HASH_BYTES;
    let info_off = meta_off + n * 4;
    let popular_off = info_off + info_len64 as usize;
    let suffix_off = popular_off + popular_len64 as usize;
    let text = std::str::from_utf8(&b[info_off..popular_off]).context("info block is not UTF-8")?;
    let info = Info::parse(text, built)?;
    let popular_text = std::str::from_utf8(&b[popular_off..suffix_off]).context("popular-domain section is not UTF-8")?;
    let mut popular = Vec::new();
    for (no, d) in popular_text.lines().enumerate() {
        if popular.len() >= super::build::POPULAR_MAX_TOP || super::build::check_name(d).is_err() {
            bail!("popular-domain section line {}: malformed", no + 1);
        }
        popular.push(d);
    }
    if popular.len() as u64 != info.popular {
        bail!("popular-domain section has {} domains, info block says {}", popular.len(), info.popular);
    }
    let suffixes = std::str::from_utf8(&b[suffix_off..]).context("suffix section is not UTF-8")?;
    let mut prev = 0u64;
    for i in 0..n {
        let h = u64::from_be_bytes(b[HEADER_LEN + i * 8..HEADER_LEN + i * 8 + 8].try_into()?);
        if i > 0 && h < prev {
            bail!("hash table not sorted at entry {i}");
        }
        prev = h;
        let m = rd_u32(b, meta_off + i * 4);
        let kind = Kind::from_u8(m as u8).with_context(|| format!("entry {i}: unknown kind"))?;
        let feed = (m >> 8) as u16;
        let feed_ok = match kind {
            Kind::Url | Kind::Host | Kind::Ip => (feed as usize) < info.feeds.len(),
            Kind::Allow | Kind::AllowExact | Kind::Redirector => feed == NO_FEED,
        };
        if m >> 24 != 0 || !feed_ok {
            bail!("entry {i}: invalid metadata");
        }
    }
    Ok(Validated { entries: n, info, popular, suffixes })
}

/// Change-detection fingerprint (device, inode, mtime ns, size).
pub fn file_id(md: &std::fs::Metadata) -> (u64, u64, i128, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (md.dev(), md.ino(), md.mtime() as i128 * 1_000_000_000 + md.mtime_nsec() as i128, md.len())
    }
    #[cfg(not(unix))]
    {
        let ns = md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos() as i128);
        (0, 0, ns, md.len())
    }
}

pub struct UrlDb {
    map: Mmap,
    n: usize,
    pub info: Info,
    /// Public Suffix List and popular-domain index for the heuristics.
    pub heur: super::heur::Index,
    pub file_id: (u64, u64, i128, u64),
    /// Distinct for every database opened by this process (keys cached scan results).
    pub load_id: u64,
}

impl UrlDb {
    pub fn open(path: &Path) -> Result<UrlDb> {
        let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let md = f.metadata()?;
        if !md.is_file() {
            bail!("{}: not a regular file", path.display());
        }
        if md.len() < HEADER_LEN as u64 {
            bail!("{}: not a scour URL database (too short)", path.display());
        }
        let map = unsafe { Mmap::map(&f)? };
        let v = validate(&map).with_context(|| format!("validating {}", path.display()))?;
        let heur = super::heur::Index::new(super::build::Psl::parse(v.suffixes), &v.popular);
        let (n, info) = (v.entries, v.info);
        #[cfg(unix)]
        let _ = map.advise(memmap2::Advice::Random);
        static LOADS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let load_id = LOADS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(UrlDb { map, n, info, heur, file_id: file_id(&md), load_id })
    }

    pub fn entries(&self) -> usize {
        self.n
    }

    pub fn file_bytes(&self) -> usize {
        self.map.len()
    }

    // Indices below are < n, which `validate` checked against the file length.
    fn hash_at(&self, i: usize) -> u64 {
        let o = HEADER_LEN + i * HASH_BYTES;
        let mut a = [0u8; 8];
        a.copy_from_slice(&self.map[o..o + 8]);
        u64::from_be_bytes(a)
    }

    fn meta_at(&self, i: usize) -> u32 {
        rd_u32(&self.map, HEADER_LEN + self.n * HASH_BYTES + i * 4)
    }

    /// All (kind, feed index) entries stored under a hash.
    pub fn find(&self, h: u64) -> Vec<(Kind, u16)> {
        let (mut lo, mut hi) = (0usize, self.n);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if self.hash_at(mid) < h {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut out = Vec::new();
        while lo < self.n && self.hash_at(lo) == h {
            let m = self.meta_at(lo);
            if let Some(k) = Kind::from_u8(m as u8) {
                out.push((k, (m >> 8) as u16));
            }
            lo += 1;
        }
        out
    }

    pub fn feed_name(&self, idx: u16) -> &str {
        self.info.feeds.get(idx as usize).map_or("-", |f| f.name.as_str())
    }

    /// Entries contributed by feeds (excluding allow-list and redirector entries).
    pub fn feed_entries(&self) -> u64 {
        self.info.feeds.iter().map(|f| f.entries).sum()
    }
}
