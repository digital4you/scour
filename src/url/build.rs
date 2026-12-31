//! Compile local blocklist feeds into a URL database file.
//!
//! Each feed line yields candidate entries ([`Candidate`]); a new feed format only needs a
//! [`FeedFormat`] variant and a branch in [`LineParser::candidates`]. Every candidate goes
//! through the same canonicalisation as lookups and the over-breadth guards below, and
//! rejections are counted per feed and reason. Host and root-page entries for well-known
//! sites (a popularity list, [`Popular`]) are dropped and listed in a report next to the
//! database.

use super::canon::{canonical_host, canonicalize, hash_expr, unescape_all, CanonError, HostKind, MAX_URL_LEN};
use super::db::{self, pack_meta, FeedInfo, Info, Kind, NO_FEED};
use anyhow::{bail, Context, Result};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Most entries in one URL database (12 bytes each on disk).
pub const MAX_ENTRIES: usize = 64 << 20;
const MAX_LINE: usize = MAX_URL_LEN + 1024;

/// Built-in allow-list: platforms where unrelated tenants share one host and the tenant is in
/// the path (code hosting, cloud storage, document and site builders), plus URL shorteners.
/// Host and IP entries never apply to these hosts or their subdomains; URL entries still do.
/// `=host` covers that exact host only, for platforms that also give tenants their own
/// subdomains (bucket.storage.googleapis.com), so tenant-level entries keep working.
/// Platforms with only tenant subdomains (github.io, blogspot.com, ...) are not listed: the
/// Public Suffix List already rejects platform-wide entries for most of them.
pub const DEFAULT_ALLOW: &[&str] = &[
    // code hosting
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org", "codeberg.org", "sourceforge.net",
    // cloud storage and file transfer
    "drive.google.com", "docs.google.com", "=storage.googleapis.com", "firebasestorage.googleapis.com",
    "dropbox.com", "dropboxusercontent.com", "onedrive.live.com", "1drv.ms", "mega.nz",
    "mediafire.com", "wetransfer.com", "we.tl",
    // document, form and site builders
    "sites.google.com", "script.google.com", "forms.gle", "forms.office.com", "canva.com", "notion.so",
    "linktr.ee", "telegra.ph", "pastebin.com", "ipfs.io",
    // URL shorteners
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "v.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "t.ly", "rb.gy", "tiny.cc", "s.id", "lnkd.in", "qrco.de", "aka.ms",
];

/// Built-in opaque redirectors: hosts (and subdomains) or host/path prefixes whose links
/// cannot be resolved offline. A lookup that ends on one reports "destination unknown".
pub const DEFAULT_REDIRECTORS: &[&str] = &[
    // URL shorteners
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "v.gd", "buff.ly", "rebrand.ly",
    "cutt.ly", "shorturl.at", "t.ly", "rb.gy", "tiny.cc", "s.id", "lnkd.in", "qrco.de", "aka.ms",
    "1drv.ms", "forms.gle",
    // e-mail click trackers with opaque tokens
    "sendgrid.net",           // SendGrid: ct.sendgrid.net/ls/click, /wf/click
    "list-manage.com/track/", // Mailchimp: usN.list-manage.com/track/click
    "mandrillapp.com/track/", // Mailchimp Transactional
    "hubspotlinks.com",       // HubSpot
    "mimecast.com/s/",        // Mimecast URL Protect: protect-REGION.mimecast.com/s/TOKEN
    "rs6.net",                // Constant Contact
    "pstmrk.it",              // Postmark
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedFormat {
    /// One URL per line.
    Urls,
    /// One domain per line (`*.` or `.` prefix allowed).
    Domains,
    /// hosts file: `IP name [name...]`.
    Hosts,
    /// One IPv4/IPv6 address per line.
    Ips,
    /// URLhaus CSV export: `url` column; rows whose `url_status` is `offline` are skipped.
    UrlhausCsv,
    /// ThreatFox CSV export: `ioc_value` of `url`, `domain` and `ip:port` IOCs (`ioc_type`);
    /// other IOC types (file hashes) are ignored.
    ThreatfoxCsv,
    /// PhishTank CSV: `url` column; rows not `verified` or not `online` are skipped.
    PhishtankCsv,
}

impl FeedFormat {
    pub const ALL: [FeedFormat; 7] = [
        FeedFormat::Urls,
        FeedFormat::Domains,
        FeedFormat::Hosts,
        FeedFormat::Ips,
        FeedFormat::UrlhausCsv,
        FeedFormat::ThreatfoxCsv,
        FeedFormat::PhishtankCsv,
    ];

    pub fn parse(s: &str) -> Result<FeedFormat> {
        Ok(match s {
            "urls" | "url" => FeedFormat::Urls,
            "domains" | "domain" => FeedFormat::Domains,
            "hosts" => FeedFormat::Hosts,
            "ips" | "ip" => FeedFormat::Ips,
            "urlhaus-csv" => FeedFormat::UrlhausCsv,
            "threatfox-csv" => FeedFormat::ThreatfoxCsv,
            "phishtank-csv" => FeedFormat::PhishtankCsv,
            _ => bail!("unknown feed format {s:?} (expected urls, domains, hosts, ips, urlhaus-csv, threatfox-csv or phishtank-csv)"),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            FeedFormat::Urls => "urls",
            FeedFormat::Domains => "domains",
            FeedFormat::Hosts => "hosts",
            FeedFormat::Ips => "ips",
            FeedFormat::UrlhausCsv => "urlhaus-csv",
            FeedFormat::ThreatfoxCsv => "threatfox-csv",
            FeedFormat::PhishtankCsv => "phishtank-csv",
        }
    }

    /// CSV header names of the value, status and verification columns ("" if unused).
    fn csv_columns(self) -> Option<[&'static str; 3]> {
        match self {
            FeedFormat::UrlhausCsv => Some(["url", "url_status", ""]),
            FeedFormat::ThreatfoxCsv => Some(["ioc_value", "ioc_type", ""]),
            FeedFormat::PhishtankCsv => Some(["url", "online", "verified"]),
            _ => None,
        }
    }
}

/// Most CSV fields read from one line.
const MAX_CSV_FIELDS: usize = 64;

/// Line parser of one feed. CSV formats take their column positions from the header line
/// (also when commented out with `#`); until one is seen, the documented layout applies.
pub struct LineParser {
    format: FeedFormat,
    cols: [usize; 3],
}

impl LineParser {
    pub fn new(format: FeedFormat) -> LineParser {
        let cols = match format {
            FeedFormat::UrlhausCsv | FeedFormat::ThreatfoxCsv => [2, 3, usize::MAX],
            FeedFormat::PhishtankCsv => [1, 6, 4],
            _ => [usize::MAX; 3],
        };
        LineParser { format, cols }
    }

    /// Candidate entries of one line (comments and blank lines yield none).
    fn candidates<'a>(&mut self, line: &'a [u8], out: &mut Vec<Candidate<'a>>) -> Result<(), &'static str> {
        let line = trim(line);
        if line.is_empty() {
            return Ok(());
        }
        if let Some(names) = self.format.csv_columns() {
            return self.csv_row(names, line, out);
        }
        if line[0] == b'#' || line[0] == b'!' {
            return Ok(());
        }
        match self.format {
            FeedFormat::Urls => out.extend(tokens(line).next().map(|t| Candidate::Url(t.into()))),
            FeedFormat::Domains => out.extend(tokens(uncommented(line)).next().map(|t| Candidate::Host(t.into()))),
            FeedFormat::Ips => out.extend(tokens(uncommented(line)).next().map(|t| Candidate::Ip(t.into()))),
            FeedFormat::Hosts => {
                let mut t = tokens(uncommented(line));
                let Some(ip) = t.next() else { return Ok(()) };
                let v6 = std::str::from_utf8(ip).is_ok_and(|s| s.parse::<std::net::Ipv6Addr>().is_ok());
                if !v6 && !canonical_host(&unescape_all(ip)).is_ok_and(|(_, k)| k != HostKind::Name) {
                    return Err("malformed-line");
                }
                out.extend(t.map(|h| Candidate::Host(h.into())));
            }
            FeedFormat::UrlhausCsv | FeedFormat::ThreatfoxCsv | FeedFormat::PhishtankCsv => {}
        }
        Ok(())
    }

    fn csv_row<'a>(&mut self, names: [&str; 3], line: &'a [u8], out: &mut Vec<Candidate<'a>>) -> Result<(), &'static str> {
        let comment = line[0] == b'#';
        let body = if comment { trim(&line[1..]) } else { line };
        let Some(mut fields) = csv_fields(body) else {
            return if comment { Ok(()) } else { Err("malformed-line") };
        };
        let pos = |name: &str| fields.iter().position(|f| !name.is_empty() && f.as_ref() == name.as_bytes());
        if pos(names[0]).is_some() && pos(names[1]).is_some() {
            self.cols = names.map(|n| pos(n).unwrap_or(usize::MAX));
            return Ok(());
        }
        if comment {
            return Ok(());
        }
        let [value, status, verified] = self.cols;
        if value >= fields.len() {
            return Err("malformed-line");
        }
        let flag = |i: usize, yes: &[u8]| fields.get(i).map(|f| f.as_ref() == yes);
        let cand = match self.format {
            FeedFormat::UrlhausCsv => {
                if flag(status, b"offline") == Some(true) {
                    return Err("offline");
                }
                Candidate::Url
            }
            FeedFormat::PhishtankCsv => {
                if flag(verified, b"yes") == Some(false) {
                    return Err("unverified");
                }
                if flag(status, b"yes") == Some(false) {
                    return Err("offline");
                }
                Candidate::Url
            }
            _ => match fields.get(status).map(|f| f.as_ref()) {
                Some(b"url") => Candidate::Url,
                Some(b"domain") => Candidate::Host,
                Some(b"ip:port") => {
                    out.push(Candidate::Ip(strip_port(fields.swap_remove(value))));
                    return Ok(());
                }
                Some(_) => return Ok(()),
                None => return Err("malformed-line"),
            },
        };
        out.push(cand(fields.swap_remove(value)));
        Ok(())
    }
}

/// Fields of one CSV line: RFC 4180 quoting without line breaks inside fields, blanks around
/// fields ignored, at most [`MAX_CSV_FIELDS`]. `None` for an unterminated quote or text after
/// a closing quote.
fn csv_fields(line: &[u8]) -> Option<Vec<Cow<'_, [u8]>>> {
    let blank = |b: &u8| *b == b' ' || *b == b'\t';
    let mut out = Vec::new();
    let mut i = 0;
    while out.len() < MAX_CSV_FIELDS {
        while line.get(i).is_some_and(blank) {
            i += 1;
        }
        if line.get(i) != Some(&b'"') {
            let end = memchr::memchr(b',', &line[i..]).map_or(line.len(), |p| i + p);
            out.push(Cow::Borrowed(trim(&line[i..end])));
            if end == line.len() {
                break;
            }
            i = end + 1;
            continue;
        }
        let start = i + 1;
        let mut j = start;
        let mut owned: Option<Vec<u8>> = None;
        let close = loop {
            let k = j + memchr::memchr(b'"', &line[j..])?;
            if line.get(k + 1) != Some(&b'"') {
                break k;
            }
            owned.get_or_insert_with(Vec::new).extend_from_slice(&line[j..=k]);
            j = k + 2;
        };
        out.push(match owned {
            Some(mut v) => {
                v.extend_from_slice(&line[j..close]);
                Cow::Owned(v)
            }
            None => Cow::Borrowed(&line[start..close]),
        });
        i = close + 1;
        while line.get(i).is_some_and(blank) {
            i += 1;
        }
        match line.get(i) {
            None => break,
            Some(b',') => i += 1,
            Some(_) => return None,
        }
    }
    Some(out)
}

/// `1.2.3.4:443` -> `1.2.3.4`, `[2001:db8::1]:443` -> `2001:db8::1`; anything else unchanged.
fn strip_port(v: Cow<'_, [u8]>) -> Cow<'_, [u8]> {
    let range = if v.first() == Some(&b'[') {
        v.iter().position(|&b| b == b']').map(|e| 1..e)
    } else {
        match v.iter().rposition(|&b| b == b':') {
            Some(p) if !v[..p].contains(&b':') && v[p + 1..].iter().all(u8::is_ascii_digit) => Some(0..p),
            _ => None,
        }
    };
    match (range, v) {
        (Some(r), Cow::Borrowed(b)) => Cow::Borrowed(&b[r]),
        (Some(r), Cow::Owned(o)) => Cow::Owned(o[r].to_vec()),
        (None, v) => v,
    }
}

enum Candidate<'a> {
    Url(Cow<'a, [u8]>),
    Host(Cow<'a, [u8]>),
    Ip(Cow<'a, [u8]>),
}

fn uncommented(l: &[u8]) -> &[u8] {
    trim(&l[..l.iter().position(|&b| b == b'#').unwrap_or(l.len())])
}

fn tokens(l: &[u8]) -> impl Iterator<Item = &[u8]> {
    l.split(|b| b.is_ascii_whitespace()).filter(|t| !t.is_empty())
}

fn trim(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let e = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(s, |p| p + 1);
    &b[s..e]
}

pub struct FeedSpec {
    pub name: String,
    pub format: FeedFormat,
    pub path: PathBuf,
    /// When the feed's entries last changed (Unix seconds, 0 if unknown), as the updater
    /// observed it.
    pub changed: i64,
    /// The provider's list can legitimately stay unchanged for months: never reported stale.
    pub may_be_static: bool,
}

impl FeedSpec {
    /// `NAME:FORMAT:PATH`
    pub fn parse(arg: &str) -> Result<FeedSpec> {
        let mut it = arg.splitn(3, ':');
        let (Some(name), Some(format), Some(path)) = (it.next(), it.next(), it.next()) else {
            bail!("feed {arg:?}: expected NAME:FORMAT:FILE");
        };
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
            bail!("feed name {name:?}: use 1-64 characters from A-Z a-z 0-9 - _ .");
        }
        if path.is_empty() {
            bail!("feed {name}: missing file");
        }
        Ok(FeedSpec { name: name.to_string(), format: FeedFormat::parse(format)?, path: PathBuf::from(path), changed: 0, may_be_static: false })
    }
}

pub struct CompileOptions {
    pub feeds: Vec<FeedSpec>,
    pub allow_files: Vec<PathBuf>,
    pub default_allow: bool,
    pub redirector_files: Vec<PathBuf>,
    pub default_redirectors: bool,
    /// Public Suffix List to use instead of the embedded one (falls back to the embedded
    /// one, with a warning, when the file is missing, incomplete or unreadable).
    pub psl_file: Option<PathBuf>,
    /// Popularity list for the popular-domain guard and the rows used from it. Without a
    /// usable list nothing is dropped and the summary warns.
    pub popular_file: Option<PathBuf>,
    pub popular_top: usize,
    /// Days without a content change after which the updater calls a feed stale (0: never);
    /// stored for `/health`.
    pub stale_days: u64,
}

/// FNV-1a hasher for tables built once from database or list content and then only read
/// (Public Suffix List, popular domains): cheaper than SipHash for the many short lookups.
#[derive(Default)]
pub struct Fnv(u64);

impl std::hash::Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 { 0xcbf2_9ce4_8422_2325 } else { self.0 };
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h;
    }
}

pub type FnvMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<Fnv>>;

/// Public Suffix List (ICANN and private sections). Each rule maps to `true` when it comes
/// from the private section (hosting platforms, dynamic DNS, site builders).
pub struct Psl {
    rules: FnvMap<String, bool>,
    wildcards: FnvMap<String, bool>,
    exceptions: FnvMap<String, bool>,
    tlds: HashSet<String>,
    /// `// VERSION:` line of the list, if any.
    pub version: Option<String>,
}

static PSL_TEXT: &str = include_str!("public_suffix_list.dat");
/// Marker line at the end of a complete list.
pub const PSL_END_MARKER: &str = "===END PRIVATE DOMAINS===";
const PSL_PRIVATE_MARKER: &str = "===BEGIN PRIVATE DOMAINS===";
/// Largest list file read.
pub const PSL_MAX_BYTES: u64 = 16 << 20;
const PSL_MIN_RULES: usize = 1000;

impl Psl {
    pub fn parse(text: &str) -> Psl {
        let mut p = Psl { rules: FnvMap::default(), wildcards: FnvMap::default(), exceptions: FnvMap::default(), tlds: HashSet::new(), version: None };
        let mut private = false;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("// VERSION:") {
                p.version.get_or_insert_with(|| v.trim().chars().take(64).collect());
            }
            if line.starts_with("//") {
                if line.contains(PSL_PRIVATE_MARKER) {
                    private = true;
                } else if line.contains(PSL_END_MARKER) {
                    private = false;
                }
            }
            let rule = line.split_whitespace().next().unwrap_or("");
            if rule.is_empty() || rule.starts_with("//") {
                continue;
            }
            let (set, name) = if let Some(r) = rule.strip_prefix('!') {
                (&mut p.exceptions, r)
            } else if let Some(r) = rule.strip_prefix("*.") {
                (&mut p.wildcards, r)
            } else {
                (&mut p.rules, rule)
            };
            // Rules already in canonical form (as stored in a URL database) skip canonicalisation.
            let plain = !name.is_empty()
                && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
                && !name.starts_with('.')
                && !name.ends_with('.')
                && !name.contains("..")
                && super::canon::parse_ipv4(name.as_bytes()).is_none();
            let host = if plain {
                name.to_string()
            } else {
                let Ok((host, HostKind::Name)) = canonical_host(name.as_bytes()) else { continue };
                host
            };
            if let Some(tld) = host.rsplit('.').next() {
                p.tlds.insert(tld.to_string());
            }
            set.insert(host, private);
        }
        p
    }

    /// The rules as list text (sorted, ICANN section first), for the URL database.
    pub fn to_text(&self) -> String {
        let mut icann = Vec::new();
        let mut private = Vec::new();
        for (prefix, set) in [("", &self.rules), ("*.", &self.wildcards), ("!", &self.exceptions)] {
            for (rule, &p) in set {
                if p { private.push(format!("{prefix}{rule}")) } else { icann.push(format!("{prefix}{rule}")) }
            }
        }
        icann.sort_unstable();
        private.sort_unstable();
        let mut s = String::new();
        if let Some(v) = &self.version {
            s.push_str(&format!("// VERSION: {v}\n"));
        }
        for r in icann {
            s.push_str(&r);
            s.push('\n');
        }
        s.push_str(&format!("// {PSL_PRIVATE_MARKER}\n"));
        for r in private {
            s.push_str(&r);
            s.push('\n');
        }
        s.push_str(&format!("// {PSL_END_MARKER}\n"));
        s
    }

    /// Length in bytes of the public suffix of a canonical host name, and whether the rule
    /// that decided it is a private one. Rules from the private section are skipped with
    /// `icann_only`. Without a matching rule the last label is the suffix (the `*` rule).
    pub fn suffix(&self, host: &str, icann_only: bool) -> (usize, bool) {
        let usable = |m: &FnvMap<String, bool>, k: &str| m.get(k).copied().filter(|&p| !(icann_only && p));
        let mut start = 0usize;
        loop {
            let s = &host[start..];
            let next = s.find('.').map(|i| start + i + 1);
            if let Some(p) = usable(&self.exceptions, s) {
                return (next.map_or(0, |n| host.len() - n), p);
            }
            if let Some(p) = usable(&self.rules, s) {
                return (s.len(), p);
            }
            if let Some(p) = next.and_then(|n| usable(&self.wildcards, &host[n..])) {
                return (s.len(), p);
            }
            match next {
                Some(n) => start = n,
                None => return (s.len(), false),
            }
        }
    }

    /// The list embedded at build time.
    pub fn embedded() -> Psl {
        Psl::parse(PSL_TEXT)
    }

    /// Parse a downloaded list, rejecting incomplete or implausibly short ones.
    pub fn parse_checked(text: &str) -> Result<Psl> {
        if !text.contains(PSL_END_MARKER) {
            bail!("incomplete Public Suffix List (no {PSL_END_MARKER} line)");
        }
        let p = Psl::parse(text);
        if p.rule_count() < PSL_MIN_RULES {
            bail!("Public Suffix List has only {} rules", p.rule_count());
        }
        Ok(p)
    }

    pub fn load(path: &Path) -> Result<Psl> {
        let mut buf = Vec::new();
        std::fs::File::open(path)?.take(PSL_MAX_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > PSL_MAX_BYTES {
            bail!("larger than {} MiB", PSL_MAX_BYTES >> 20);
        }
        Psl::parse_checked(std::str::from_utf8(&buf).context("not UTF-8")?)
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len() + self.wildcards.len() + self.exceptions.len()
    }

    pub fn is_public_suffix(&self, host: &str) -> bool {
        if self.rules.contains_key(host) {
            return true;
        }
        match host.split_once('.') {
            Some((_, parent)) => self.wildcards.contains_key(parent) && !self.exceptions.contains_key(host),
            None => true,
        }
    }

    pub fn is_known_tld(&self, tld: &str) -> bool {
        self.tlds.contains(tld)
    }
}

/// Rows of a popularity list used by default (`--popular-top`, `--url-popular-top`).
pub const POPULAR_DEFAULT_TOP: usize = 10_000;
/// Most rows used from a popularity list.
pub const POPULAR_MAX_TOP: usize = 1_000_000;
/// Largest popularity list file read (the Majestic Million is about 80 MB).
pub const POPULAR_MAX_BYTES: u64 = 128 << 20;

/// Popularity ranking for the popular-domain guard: the first `top` rows of a list in rank
/// order. A host entry whose host is one of these domains, or `www.` plus one, is dropped at
/// compile time, since one feed listing a well-known site is far more likely a mistake than
/// the whole site being malicious; so is a URL entry for such a host's root page (path `/`
/// with a query), which matches its home page. Other subdomains, URL entries with a longer
/// path and IP entries stay, so a phishing page on a path or a tenant subdomain is still
/// listed.
pub struct Popular {
    /// Domain -> rank (row number, from 1).
    pub ranks: HashMap<String, u32>,
    /// Rows read (at most `top`).
    pub rows: u64,
    /// Rows that are not a plausible host name.
    pub invalid: u64,
    /// Rows whose rank column does not continue 1, 2, 3, ...
    pub misranked: u64,
}

impl Popular {
    /// Read the first `top` rows: `DOMAIN`, `RANK,DOMAIN` (Tranco, Cisco Umbrella) or CSV with
    /// a header row naming a `Domain` column and optionally a `GlobalRank` or `Rank` column
    /// (Majestic Million). Blank lines and `#` comments are skipped.
    pub fn read(r: &mut impl BufRead, top: usize) -> std::io::Result<Popular> {
        let mut p = Popular { ranks: HashMap::new(), rows: 0, invalid: 0, misranked: 0 };
        // (domain column, rank column) named by a header row.
        let mut header: Option<(usize, Option<usize>)> = None;
        for_each_line(r, MAX_LINE, |line| {
            if p.rows >= top as u64 {
                return;
            }
            let line = line.map(trim);
            if line.is_some_and(|l| l.is_empty() || l[0] == b'#') {
                return;
            }
            let fields = line.and_then(|l| if l.contains(&b',') { csv_fields(l) } else { Some(vec![Cow::Borrowed(tokens(l).next().unwrap_or(l))]) });
            let Some(fields) = fields else {
                p.rows += 1;
                p.invalid += 1;
                return;
            };
            let col = |names: &[&str]| fields.iter().position(|f| names.iter().any(|n| f.eq_ignore_ascii_case(n.as_bytes())));
            if p.rows == 0
                && header.is_none()
                && let Some(d) = col(&["domain"])
            {
                header = Some((d, col(&["globalrank", "rank"])));
                return;
            }
            let numeric = |f: &[u8]| !f.is_empty() && f.iter().all(u8::is_ascii_digit);
            let (rank, domain) = match header {
                Some((d, r)) => (r.and_then(|i| fields.get(i)), fields.get(d)),
                None if fields.len() >= 2 && numeric(&fields[0]) => (fields.first(), fields.get(1)),
                None => (None, fields.first()),
            };
            p.rows += 1;
            if rank.is_some_and(|r| std::str::from_utf8(r).ok().and_then(|s| s.parse::<u64>().ok()) != Some(p.rows)) {
                p.misranked += 1;
            }
            match domain.and_then(|d| canonical_host(d).ok()).filter(|(h, k)| *k == HostKind::Name && check_name(h).is_ok()) {
                Some((host, _)) => {
                    p.ranks.entry(host).or_insert(p.rows as u32);
                }
                None => p.invalid += 1,
            }
        })?;
        Ok(p)
    }

    /// The domains in rank order.
    pub fn in_rank_order(&self) -> Vec<&str> {
        let mut v: Vec<(u32, &str)> = self.ranks.iter().map(|(d, &r)| (r, d.as_str())).collect();
        v.sort_unstable();
        v.into_iter().map(|(_, d)| d).collect()
    }

    /// Read a popularity list file, rejecting one that is mostly not domains.
    pub fn load(path: &Path, top: usize) -> Result<Popular> {
        let file = std::fs::File::open(path)?;
        if file.metadata()?.len() > POPULAR_MAX_BYTES {
            bail!("larger than {} MiB", POPULAR_MAX_BYTES >> 20);
        }
        let p = Popular::read(&mut BufReader::with_capacity(256 << 10, file), top)?;
        if p.ranks.is_empty() {
            bail!("no domains");
        }
        if p.invalid * 2 > p.rows {
            bail!("{} of {} rows are not domains", p.invalid, p.rows);
        }
        Ok(p)
    }
}

/// Reject hosts that cannot be a public DNS name worth listing. A TLD missing from the
/// Public Suffix List is accepted (a stale list must not drop real listings); `Ctx` counts it.
pub fn check_name(host: &str) -> Result<(), &'static str> {
    if host.len() > 253 || !host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')) {
        return Err("invalid-host");
    }
    if host.split('.').any(|l| l.is_empty() || l.len() > 63) {
        return Err("invalid-host");
    }
    if !host.contains('.') {
        return Err("single-label");
    }
    Ok(())
}

fn reserved_ip(host: &str, kind: HostKind) -> bool {
    match kind {
        HostKind::Ipv4 => host.parse::<std::net::Ipv4Addr>().map_or(true, |ip| {
            let o = ip.octets();
            o[0] == 0 || o[0] == 127 || o[0] >= 224
        }),
        HostKind::Ipv6 => host.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>().map_or(true, |ip| {
            ip.is_unspecified() || ip.is_loopback() || ip.is_multicast()
        }),
        HostKind::Name => false,
    }
}

const LOCAL_NAMES: &[&str] = &["localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts"];

/// An accepted feed entry.
struct Entry {
    hash: u64,
    kind: Kind,
    /// Host name whose TLD is not in the Public Suffix List.
    unknown_tld: bool,
    /// Host or root-page entry for a well-known site: (host, rank in the popularity list).
    /// Dropped.
    guarded: Option<(String, u32)>,
}

struct Ctx<'p> {
    psl: &'p Psl,
    allow: HashSet<String>,
    allow_exact: HashSet<String>,
    popular: Option<&'p Popular>,
}

impl Ctx<'_> {
    /// Rank of `host` in the popularity list when it is a listed domain or `www.` plus one.
    fn popular_rank(&self, host: &str) -> Option<u32> {
        let p = self.popular?;
        p.ranks.get(host).or_else(|| host.strip_prefix("www.").and_then(|h| p.ranks.get(h))).copied()
    }

    fn allow_listed(&self, host: &str) -> bool {
        if self.allow_exact.contains(host) {
            return true;
        }
        let mut h = host;
        loop {
            if self.allow.contains(h) {
                return true;
            }
            match h.split_once('.') {
                Some((_, parent)) => h = parent,
                None => return false,
            }
        }
    }

    fn unknown_tld(&self, host: &str) -> bool {
        host.rsplit_once('.').is_some_and(|(_, tld)| !self.psl.is_known_tld(tld))
    }

    fn host_entry(&self, host: &str, kind: HostKind) -> Result<Entry, &'static str> {
        if kind != HostKind::Name {
            if reserved_ip(host, kind) {
                return Err("reserved-ip");
            }
            if self.allow.contains(host) || self.allow_exact.contains(host) {
                return Err("allow-listed");
            }
            return Ok(Entry { hash: hash_expr(&format!("{host}/")), kind: Kind::Ip, unknown_tld: false, guarded: None });
        }
        if LOCAL_NAMES.contains(&host) {
            return Err("local-name");
        }
        check_name(host)?;
        if self.psl.is_public_suffix(host) {
            return Err("public-suffix");
        }
        if self.allow_listed(host) {
            return Err("allow-listed");
        }
        let guarded = self.popular_rank(host).map(|rank| (host.to_string(), rank));
        Ok(Entry { hash: hash_expr(&format!("{host}/")), kind: Kind::Host, unknown_tld: self.unknown_tld(host), guarded })
    }

    fn entry(&self, c: &Candidate) -> Result<Entry, &'static str> {
        match c {
            Candidate::Url(raw) => {
                let u = canonicalize(raw).map_err(|e| if e == CanonError::TooLong { "too-long" } else { "unparseable" })?;
                if u.path == "/" && u.query.is_none() {
                    return self.host_entry(&u.host, u.host_kind);
                }
                match u.host_kind {
                    HostKind::Name => check_name(&u.host)?,
                    k if reserved_ip(&u.host, k) => return Err("reserved-ip"),
                    _ => {}
                }
                let unknown_tld = u.host_kind == HostKind::Name && self.unknown_tld(&u.host);
                // The root page with a query matches the site's home page, like a host entry.
                let guarded = if u.path == "/" { self.popular_rank(&u.host).map(|rank| (u.host.clone(), rank)) } else { None };
                Ok(Entry { hash: hash_expr(&format!("{}{}", u.host, u.path)), kind: Kind::Url, unknown_tld, guarded })
            }
            Candidate::Host(raw) => {
                let raw: &[u8] = raw;
                let raw = raw.strip_prefix(b"*.").or_else(|| raw.strip_prefix(b".")).unwrap_or(raw);
                let v6 = std::str::from_utf8(raw).ok().and_then(|s| s.parse::<std::net::Ipv6Addr>().ok());
                if let Some(ip) = v6 {
                    return self.host_entry(&format!("[{ip}]"), HostKind::Ipv6);
                }
                if raw.iter().any(|b| matches!(b, b'/' | b'\\' | b'?' | b'@' | b':')) {
                    return Err("not-a-host");
                }
                let (host, kind) = canonical_host(&unescape_all(raw)).map_err(|_| "invalid-host")?;
                self.host_entry(&host, kind)
            }
            Candidate::Ip(raw) => {
                let raw: &[u8] = raw;
                let raw = raw.strip_suffix(b"/32").or_else(|| raw.strip_suffix(b"/128")).unwrap_or(raw);
                if raw.contains(&b'/') {
                    return Err("cidr-unsupported");
                }
                let v6 = std::str::from_utf8(raw).ok().and_then(|s| s.parse::<std::net::Ipv6Addr>().ok());
                let (host, kind) = match v6 {
                    Some(ip) => (format!("[{ip}]"), HostKind::Ipv6),
                    None => canonical_host(&unescape_all(raw)).map_err(|_| "not-an-ip")?,
                };
                if kind == HostKind::Name {
                    return Err("not-an-ip");
                }
                self.host_entry(&host, kind)
            }
        }
    }
}

/// Rejection reasons that mean a line could not be read, as opposed to policy rejections
/// (public suffixes, allow-list, reserved addresses, offline rows, ...).
const MALFORMED: &[&str] = &["too-long", "malformed-line", "unparseable", "invalid-host", "not-a-host", "not-an-ip"];

/// Line and entry counts of one feed.
#[derive(Default, Debug)]
pub struct FeedStats {
    pub lines: u64,
    /// Accepted entries, before duplicates are merged.
    pub entries: u64,
    pub rejected: BTreeMap<&'static str, u64>,
    /// Accepted host names whose TLD is not in the Public Suffix List.
    pub unknown_tld: u64,
    /// Entries dropped by the popular-domain guard: (line, kind, host, rank).
    pub guarded: Vec<(u64, Kind, String, u32)>,
}

impl FeedStats {
    /// Rejected because unreadable (see [`MALFORMED`]).
    pub fn malformed(&self) -> u64 {
        MALFORMED.iter().filter_map(|r| self.rejected.get(r)).sum()
    }
}

/// Parse one feed; `add` receives every accepted entry and returns false to stop.
fn read_feed(r: &mut impl BufRead, format: FeedFormat, ctx: &Ctx, mut add: impl FnMut(u64, Kind) -> bool) -> std::io::Result<FeedStats> {
    let mut st = FeedStats::default();
    let mut parser = LineParser::new(format);
    let mut stopped = false;
    for_each_line(r, MAX_LINE, |line| {
        if stopped {
            return;
        }
        st.lines += 1;
        let Some(line) = line else {
            *st.rejected.entry("too-long").or_default() += 1;
            return;
        };
        let mut cands = Vec::new();
        if let Err(reason) = parser.candidates(line, &mut cands) {
            *st.rejected.entry(reason).or_default() += 1;
            return;
        }
        for c in &cands {
            match ctx.entry(c) {
                Ok(Entry { guarded: Some((host, rank)), kind, .. }) => {
                    *st.rejected.entry("popular-domain").or_default() += 1;
                    st.guarded.push((st.lines, kind, host, rank));
                }
                Ok(e) => {
                    if !add(e.hash, e.kind) {
                        stopped = true;
                        return;
                    }
                    st.entries += 1;
                    st.unknown_tld += e.unknown_tld as u64;
                }
                Err(reason) => *st.rejected.entry(reason).or_default() += 1,
            }
        }
    })?;
    Ok(st)
}

/// Parse a feed held in memory exactly as `compile` would (without allow-list and
/// popular-domain guard), for checking a download before it replaces the previous copy.
pub fn check_feed(format: FeedFormat, data: &[u8], psl: &Psl) -> FeedStats {
    let ctx = Ctx { psl, allow: HashSet::new(), allow_exact: HashSet::new(), popular: None };
    let mut r: &[u8] = data;
    read_feed(&mut r, format, &ctx, |_, _| true).unwrap_or_default()
}

/// Call `f` for every line; lines longer than `max` are reported as `None`.
fn for_each_line(r: &mut impl BufRead, max: usize, mut f: impl FnMut(Option<&[u8]>)) -> std::io::Result<()> {
    let mut line: Vec<u8> = Vec::with_capacity(512);
    let mut overflow = false;
    let mut first = true;
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            if overflow {
                f(None);
            } else if !line.is_empty() {
                f(Some(&line));
            }
            return Ok(());
        }
        let (chunk, used, eol) = match memchr::memchr(b'\n', buf) {
            Some(i) => (&buf[..i], i + 1, true),
            None => (buf, buf.len(), false),
        };
        if !overflow {
            if line.len() + chunk.len() <= max {
                line.extend_from_slice(chunk);
            } else {
                overflow = true;
                line.clear();
            }
        }
        r.consume(used);
        if eol {
            if overflow {
                f(None);
            } else {
                let mut l: &[u8] = &line;
                if first {
                    l = l.strip_prefix(b"\xef\xbb\xbf").unwrap_or(l);
                }
                f(Some(l.strip_suffix(b"\r").unwrap_or(l)));
            }
            first = false;
            line.clear();
            overflow = false;
        }
    }
}

fn open_buffered(path: &Path) -> Result<BufReader<std::fs::File>> {
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    Ok(BufReader::with_capacity(256 << 10, file))
}

fn mtime_secs(md: &std::fs::Metadata) -> i64 {
    md.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64)
}

/// Read an allow-list or redirector file: one entry per line, `#` comments.
fn list_lines(path: &Path) -> Result<Vec<String>> {
    let mut v = Vec::new();
    for_each_line(&mut open_buffered(path)?, MAX_LINE, |l| {
        if let Some(t) = l.map(trim).filter(|t| !t.is_empty() && t[0] != b'#') {
            let t = &t[..t.iter().position(|b| b.is_ascii_whitespace() || *b == b'#').unwrap_or(t.len())];
            v.push(String::from_utf8_lossy(t).into_owned());
        }
    })
    .with_context(|| format!("reading {}", path.display()))?;
    if v.len() > 1_000_000 {
        bail!("{}: more than 1000000 entries", path.display());
    }
    Ok(v)
}

/// Compile result: database info plus totals for the summary.
pub struct Compiled {
    pub info: Info,
    pub entries: usize,
    pub bytes: u64,
    pub lines: Vec<u64>,
    pub skipped_lists: Vec<String>,
    /// Public Suffix List used: file or "embedded", and its version.
    pub psl: String,
    /// Popularity list used by the guard, or "none".
    pub popular: String,
    /// Entries dropped by the guard, all listed in `report`.
    pub dropped: u64,
    pub report: PathBuf,
}

#[optimize(size)]
pub fn compile(opts: &CompileOptions, out: &Path) -> Result<Compiled> {
    if opts.feeds.is_empty() {
        bail!("no feeds given");
    }
    if opts.feeds.len() > db::MAX_FEEDS {
        bail!("at most {} feeds", db::MAX_FEEDS);
    }
    let mut names = HashSet::new();
    for f in &opts.feeds {
        if !names.insert(f.name.as_str()) {
            bail!("feed name {:?} given twice", f.name);
        }
    }
    let mut entries: Vec<(u64, u32)> = Vec::new();
    let mut skipped_lists = Vec::new();

    // Public Suffix List: the given file when usable, else the embedded copy.
    let loaded = opts.psl_file.as_ref().and_then(|p| match Psl::load(p) {
        Ok(psl) => Some((psl, p.display().to_string())),
        Err(e) => {
            skipped_lists.push(format!("Public Suffix List {}: {e:#}; using the embedded copy", p.display()));
            None
        }
    });
    let (psl, psl_src) = loaded.unwrap_or_else(|| (Psl::embedded(), "embedded".to_string()));
    let psl_desc = format!("{psl_src} ({}, {} rules)", psl.version.as_deref().unwrap_or("no version line"), psl.rule_count());

    // Popular-domain guard: without a usable list nothing is dropped, with a warning.
    let unguarded = "host entries are not checked against well-known sites";
    let popular = match &opts.popular_file {
        Some(p) if opts.popular_top > 0 => match Popular::load(p, opts.popular_top) {
            Ok(pl) => Some((pl, p.display().to_string())),
            Err(e) => {
                skipped_lists.push(format!("popular-domain list {}: {e:#}; {unguarded}", p.display()));
                None
            }
        },
        _ => {
            skipped_lists.push(format!("no popular-domain list: {unguarded}"));
            None
        }
    };
    let popular_desc = match &popular {
        Some((p, src)) => format!("{src} (first {} rows, {} domains)", p.rows, p.ranks.len()),
        None => "none".to_string(),
    };

    // Allow-list.
    let mut ctx = Ctx { psl: &psl, allow: HashSet::new(), allow_exact: HashSet::new(), popular: popular.as_ref().map(|(p, _)| p) };
    let mut allow_src: Vec<(String, String)> = Vec::new();
    if opts.default_allow {
        allow_src.extend(DEFAULT_ALLOW.iter().map(|h| ("built-in".to_string(), h.to_string())));
    }
    for p in &opts.allow_files {
        allow_src.extend(list_lines(p)?.into_iter().map(|h| (p.display().to_string(), h)));
    }
    for (src, h) in &allow_src {
        let (exact, raw) = match h.strip_prefix('=') {
            Some(r) => (true, r),
            None => (false, h.strip_prefix("*.").or_else(|| h.strip_prefix('.')).unwrap_or(h)),
        };
        let ok = canonical_host(&unescape_all(raw.as_bytes())).ok().filter(|(host, kind)| *kind != HostKind::Name || check_name(host).is_ok());
        match ok {
            Some((host, _)) => {
                let kind = if exact { Kind::AllowExact } else { Kind::Allow };
                entries.push((hash_expr(&format!("{host}/")), pack_meta(kind, NO_FEED)));
                if exact { ctx.allow_exact.insert(host) } else { ctx.allow.insert(host) };
            }
            None => skipped_lists.push(format!("allow-list {src}: {h:?} is not a plausible host")),
        }
    }

    // Opaque redirectors.
    let mut redirect_src: Vec<(String, String)> = Vec::new();
    if opts.default_redirectors {
        redirect_src.extend(DEFAULT_REDIRECTORS.iter().map(|h| ("built-in".to_string(), h.to_string())));
    }
    for p in &opts.redirector_files {
        redirect_src.extend(list_lines(p)?.into_iter().map(|h| (p.display().to_string(), h)));
    }
    let mut redirectors = HashSet::new();
    for (src, r) in &redirect_src {
        let parsed = canonicalize(format!("http://{r}").as_bytes()).ok().filter(|u| u.query.is_none() && (u.is_ip() || check_name(&u.host).is_ok()));
        match parsed {
            Some(u) => {
                let text = format!("{}{}", u.host, u.path);
                entries.push((hash_expr(&text), pack_meta(Kind::Redirector, NO_FEED)));
                redirectors.insert(text);
            }
            None => skipped_lists.push(format!("redirectors {src}: {r:?} is not HOST or HOST/PATH")),
        }
    }

    // Feeds.
    let mut info = Info::default();
    let mut lines_per_feed = Vec::new();
    let mut dropped: Vec<(usize, u64, Kind, String, u32)> = Vec::new();
    for (idx, spec) in opts.feeds.iter().enumerate() {
        let md = std::fs::metadata(&spec.path).with_context(|| format!("feed {}: {}", spec.name, spec.path.display()))?;
        let mut overflow = false;
        let st = read_feed(&mut open_buffered(&spec.path)?, spec.format, &ctx, |h, kind| {
            if entries.len() >= MAX_ENTRIES {
                overflow = true;
                return false;
            }
            entries.push((h, pack_meta(kind, idx as u16)));
            true
        })
        .with_context(|| format!("reading {}", spec.path.display()))?;
        if overflow {
            bail!("more than {MAX_ENTRIES} entries");
        }
        lines_per_feed.push(st.lines);
        dropped.extend(st.guarded.into_iter().map(|(line, kind, host, rank)| (idx, line, kind, host, rank)));
        info.feeds.push(FeedInfo {
            name: spec.name.clone(),
            format: spec.format.name().to_string(),
            entries: 0,
            mtime: mtime_secs(&md),
            size: md.len(),
            rejected: st.rejected.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
            unknown_tld: st.unknown_tld,
            changed: spec.changed,
            may_be_static: spec.may_be_static,
        });
    }

    entries.sort_unstable();
    entries.dedup();
    let (mut allow, mut redirect) = (0u64, 0u64);
    for &(_, m) in &entries {
        match Kind::from_u8(m as u8) {
            Some(Kind::Allow | Kind::AllowExact) => allow += 1,
            Some(Kind::Redirector) => redirect += 1,
            _ => info.feeds[(m >> 8) as usize].entries += 1,
        }
    }
    info.allow = allow;
    info.redirectors = redirect;
    info.popular = popular.as_ref().map_or(0, |(p, _)| p.ranks.len() as u64);
    info.stale_days = opts.stale_days;
    info.built = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);

    // The report goes into place together with the database, never without it.
    let report = report_path(out);
    let report_tmp = write_tmp(&report, guard_report(out, &info, &popular_desc, &dropped).as_bytes())?;
    let popular_text: String = popular.as_ref().map_or_else(String::new, |(p, _)| p.in_rank_order().iter().map(|d| format!("{d}\n")).collect());
    let bytes = match write_db(out, &entries, &info, &popular_text, &psl.to_text()) {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_file(&report_tmp);
            return Err(e);
        }
    };
    std::fs::rename(&report_tmp, &report).with_context(|| format!("renaming {} to {} (the database was written)", report_tmp.display(), report.display()))?;
    Ok(Compiled {
        info,
        entries: entries.len(),
        bytes,
        lines: lines_per_feed,
        skipped_lists,
        psl: psl_desc,
        popular: popular_desc,
        dropped: dropped.len() as u64,
        report,
    })
}

/// Report of the entries the popular-domain guard dropped: `DATABASE.popular-dropped.tsv`.
pub fn report_path(out: &Path) -> PathBuf {
    let mut name = out.file_name().unwrap_or_default().to_os_string();
    name.push(".popular-dropped.tsv");
    out.with_file_name(name)
}

fn guard_report(out: &Path, info: &Info, popular: &str, dropped: &[(usize, u64, Kind, String, u32)]) -> String {
    let name = out.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut s = format!("# scour URL database {}, built {}\n", super::display(name.as_bytes()), super::rfc3339(info.built));
    if info.popular == 0 {
        s.push_str("# No popular-domain list was used: no entry was dropped.\n");
        return s;
    }
    s.push_str(&format!(
        "# Popular-domain guard: {}\n\
         # Entries for these domains, or www. plus one, were dropped: host entries (kind host) and\n\
         # root-page URL entries (kind url, path / with a query). Other subdomains, URL entries\n\
         # with a longer path and IP entries were kept. {} dropped.\n\
         # feed\tline\tkind\thost\trank (line in the feed file, rank in the popularity list)\n",
        super::display(popular.as_bytes()),
        dropped.len()
    ));
    for (idx, line, kind, host, rank) in dropped {
        s.push_str(&format!("{}\t{line}\t{}\t{host}\t{rank}\n", info.feeds[*idx].name, kind.name()));
    }
    s
}

/// Write `data` to a temporary file next to `path` and fsync it; returns the temporary path.
fn write_tmp(path: &Path, data: &[u8]) -> Result<PathBuf> {
    let name = path.file_name().context("output path has no file name")?.to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing {}", tmp.display()));
    }
    Ok(tmp)
}

/// Write to a temporary file next to `out`, fsync, then rename over `out`.
fn write_db(out: &Path, entries: &[(u64, u32)], info: &Info, popular: &str, psl: &str) -> Result<u64> {
    let text = info.to_text();
    let mut header = [0u8; db::HEADER_LEN];
    header[..8].copy_from_slice(db::MAGIC);
    header[8..12].copy_from_slice(&db::VERSION.to_le_bytes());
    header[12..16].copy_from_slice(&(db::HASH_BYTES as u32).to_le_bytes());
    header[16..24].copy_from_slice(&(entries.len() as u64).to_le_bytes());
    header[24..32].copy_from_slice(&info.built.to_le_bytes());
    header[32..40].copy_from_slice(&(text.len() as u64).to_le_bytes());
    header[40..48].copy_from_slice(&(popular.len() as u64).to_le_bytes());
    header[48..56].copy_from_slice(&(psl.len() as u64).to_le_bytes());

    let dir = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let fname = out.file_name().context("output path has no file name")?.to_string_lossy();
    let tmp = dir.join(format!(".{fname}.tmp-{}", std::process::id()));
    let res = (|| -> Result<u64> {
        let file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
        let mut w = std::io::BufWriter::with_capacity(256 << 10, file);
        let mut hasher = blake3::Hasher::new();
        hasher.update(&header[..64]);
        w.write_all(&header)?;
        let mut put = |w: &mut std::io::BufWriter<std::fs::File>, b: &[u8]| -> std::io::Result<()> {
            hasher.update(b);
            w.write_all(b)
        };
        for &(h, _) in entries {
            put(&mut w, &h.to_be_bytes())?;
        }
        for &(_, m) in entries {
            put(&mut w, &m.to_le_bytes())?;
        }
        put(&mut w, text.as_bytes())?;
        put(&mut w, popular.as_bytes())?;
        put(&mut w, psl.as_bytes())?;
        let mut file = w.into_inner().map_err(|e| e.into_error())?;
        file.seek(SeekFrom::Start(64))?;
        file.write_all(hasher.finalize().as_bytes())?;
        file.sync_all()?;
        Ok(file.metadata()?.len())
    })();
    match res {
        Ok(n) => {
            std::fs::rename(&tmp, out).with_context(|| format!("renaming {} to {}", tmp.display(), out.display()))?;
            Ok(n)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}


/// Human-readable compile summary for stderr.
pub fn summary(c: &Compiled, out: &str) -> String {
    let mut s = String::from("Feeds:\n");
    for (f, lines) in c.info.feeds.iter().zip(&c.lines) {
        let rejected: u64 = f.rejected.iter().map(|(_, n)| n).sum();
        s.push_str(&format!("  {} ({}): {lines} lines, {} entries, {rejected} rejected", f.name, f.format, f.entries));
        if !f.rejected.is_empty() {
            let r: Vec<String> = f.rejected.iter().map(|(k, n)| format!("{k} {n}")).collect();
            s.push_str(&format!(" ({})", r.join(", ")));
        }
        if f.unknown_tld > 0 {
            s.push_str(&format!("; {} accepted with a TLD missing from the Public Suffix List", f.unknown_tld));
        }
        if f.changed > 0 {
            s.push_str(&format!("; content last changed {}", super::age_text(f.changed, c.info.built)));
        }
        s.push('\n');
    }
    for w in &c.skipped_lists {
        s.push_str(&format!("  warning: {w}\n"));
    }
    s.push_str(&format!(
        "Public Suffix List: {}\nPopular-domain guard: {}; {} entries dropped, listed in {}\nAllow-list hosts: {}; opaque redirectors: {}\nWrote {out}: {} entries, {:.1} MiB, built {}\n",
        c.psl,
        c.popular,
        c.dropped,
        c.report.display(),
        c.info.allow,
        c.info.redirectors,
        c.entries,
        c.bytes as f64 / 1048576.0,
        super::rfc3339(c.info.built)
    ));
    s
}

/// The built-in lists, for `scour url-compile --list-defaults`.
pub fn defaults_text() -> String {
    let mut s = String::from("# Built-in allow-list (host and IP entries never apply to these hosts or their subdomains;\n# =HOST: that exact host only)\n");
    for h in DEFAULT_ALLOW {
        s.push_str(&format!("{h}\n"));
    }
    s.push_str("\n# Built-in opaque redirectors (HOST or HOST/PATH prefix; destination unknown offline)\n");
    for h in DEFAULT_REDIRECTORS {
        s.push_str(&format!("{h}\n"));
    }
    s.push_str("\n# Wrapper decoders (unwrapped offline)\n");
    for d in super::unwrap::decoder_names() {
        s.push_str(&format!("{d}\n"));
    }
    s.push_str(&format!("\n# Heuristic signals (weight, id, meaning); a URL is suspicious at score {}\n", super::heur::THRESHOLD));
    for sig in super::heur::Sig::ALL {
        s.push_str(&format!("{}\t{}\t{}\n", sig.weight(), sig.id(), sig.about()));
    }
    s
}
