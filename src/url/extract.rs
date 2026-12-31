//! URL extraction from scanned content, checked against the local URL database.
//!
//! While a URL database is loaded, the scanner hands every object it looks at (the file
//! itself and everything decoded from it: archive members, mail parts, PDF streams, Office
//! parts, ...) to a [`Collector`], which takes URLs from it:
//! - generic: `http://` / `https://` URLs and `www.` hosts (followed by a path or a word
//!   boundary) in ASCII/UTF-8 and UTF-16LE text, in every object;
//! - markup attributes (`href`, `src`, `action`, `formaction`, OOXML relationship `Target`,
//!   meta refresh `content`, ...) in HTML, XML and mail, with entity decoding and the clean-up
//!   browsers apply (tabs and newlines removed, backslashes, missing or extra slashes,
//!   scheme-relative `//host`); percent-escapes are decoded by the canonicaliser;
//! - PDF `/URI` link actions (literal strings with escapes, hex strings, UTF-16BE, decrypted
//!   for empty-password encryption);
//! - RTF text after decoding `\'hh` and `\uN` escapes and dropping groups and control words,
//!   so hyperlink fields split into runs or escaped character by character are found;
//! - `.url` Internet shortcuts (`URL=`, `BASEURL=`).
//!
//! Windows shortcut targets and arguments, Office binary (OLE) hyperlink fields and URL
//! monikers are plain or UTF-16LE text in the objects the scanner extracts, so the generic
//! pass covers them.
//!
//! URLs are de-duplicated by canonical form per scanned file and looked up (with link
//! wrapper unwrapping) when the scan is done. Extraction and lookups are bounded per object
//! and per file; a result says when a limit was reached.
//!
//! Every looked-up URL also gets the heuristic signals of [`super::heur`] (unless they are
//! off); one whose score reaches the threshold becomes a `Url.Suspicious.SIGNAL` finding,
//! named after its strongest signal. Whether those count as detections is a setting of its own
//! ([`Collector::set_heuristics`]), independent of the policy for listed URLs.

use super::db::UrlDb;
use super::{canon, heur, lookup_with, Status};
use crate::filetype::Kind;
use aho_corasick::{packed, AhoCorasick, MatchKind};
use anyhow::{bail, Result};
use std::collections::HashSet;
use std::hash::{BuildHasher, RandomState};
use std::sync::OnceLock;

/// Longest URL taken from scanned content; longer ones are cut here (the host still counts).
pub const MAX_URL_BYTES: usize = 4096;
/// Most distinct URL candidates taken from one object (file, member, mail part, stream, ...).
pub const MAX_PER_OBJECT: usize = 1000;
/// Most distinct URLs (by canonical form) looked up per scanned file.
pub const MAX_PER_FILE: usize = 2000;
/// Most URL candidates, duplicates included, examined per scanned file.
pub const MAX_CANDIDATES: u64 = 100_000;
/// Listed URLs described in a result (all of them are counted); the same for suspicious ones.
pub const MAX_FINDINGS: usize = 32;
/// Canonical URLs in findings are shortened to this many bytes.
pub const MAX_SHOWN: usize = 512;
/// Markup attribute values longer than this (before entity decoding) are not examined.
const MAX_ATTR_BYTES: usize = 6 * MAX_URL_BYTES;

/// What URL findings do to a scan result.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    /// No URL extraction.
    Off,
    /// Findings are listed; the verdict is unchanged.
    #[default]
    Report,
    /// Findings are listed and count like heuristic detections (infected, clamd `FOUND`).
    Alert,
}

impl Policy {
    pub fn parse(s: &str) -> Result<Policy> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "off" => Policy::Off,
            "report" => Policy::Report,
            "alert" => Policy::Alert,
            other => bail!("URL policy {other:?}: use off, report or alert"),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Policy::Off => "off",
            Policy::Report => "report",
            Policy::Alert => "alert",
        }
    }
}

/// One listed URL.
#[derive(Clone, Debug)]
pub struct Finding {
    /// `Url.Listed.FEED.KIND`.
    pub name: String,
    pub feed: String,
    /// Entry kind that matched: `url`, `host` or `ip`.
    pub kind: &'static str,
    pub expression: String,
    /// Canonical form of the listed URL, at most [`MAX_SHOWN`] bytes.
    pub url: String,
    /// 0: the URL as found; 1 or more: embedded in a link wrapper.
    pub level: usize,
    /// Decoders from the URL as found to the listed one (`safelinks:url`), empty at level 0.
    pub via: String,
    /// Canonical form of the URL as found, when the listed URL is embedded in it.
    pub found_as: Option<String>,
    /// Object the URL came from: the file's type, then `/N:TYPE` per nesting level, N
    /// counting the objects extracted from the parent (`mail/2:html`, `zip/1:pdf/3:text`).
    pub object: String,
    pub object_type: &'static str,
    /// Extractor: `text`, `utf-16le`, `attribute`, `pdf-uri`, `rtf`, `internet-shortcut`.
    pub source: &'static str,
}

/// One suspicious URL (heuristic score at or above [`heur::THRESHOLD`]).
#[derive(Clone, Debug)]
pub struct SuspiciousFinding {
    /// `Url.Suspicious.SIGNAL`, after the signal with the highest weight.
    pub name: String,
    pub score: u32,
    /// (signal id, weight, detail).
    pub signals: Vec<(&'static str, u32, String)>,
    /// Canonical form of the suspicious URL, at most [`MAX_SHOWN`] bytes.
    pub url: String,
    pub level: usize,
    pub via: String,
    pub found_as: Option<String>,
    pub object: String,
    pub object_type: &'static str,
    pub source: &'static str,
}

/// URL check result of one scanned file.
#[derive(Clone, Debug, Default)]
pub struct UrlReport {
    pub policy: Policy,
    /// What suspicious URLs do: off (no heuristics), report or alert.
    pub heuristics: Policy,
    /// URL candidates found, duplicates included.
    pub candidates: u64,
    /// Distinct URLs (canonical form) looked up.
    pub checked: u64,
    /// Distinct URLs listed at some unwrapping level.
    pub listed: u64,
    /// Distinct URLs that are opaque redirectors (destination unknown offline, not a hit).
    pub opaque: u64,
    /// Candidates cut at [`MAX_URL_BYTES`].
    pub truncated: u64,
    /// Objects in which [`MAX_PER_OBJECT`] stopped extraction.
    pub objects_capped: u64,
    /// [`MAX_PER_FILE`] stopped extraction.
    pub file_capped: bool,
    /// [`MAX_CANDIDATES`] stopped extraction.
    pub candidates_capped: bool,
    /// Distinct finding names, in the order found.
    pub names: Vec<String>,
    /// At most [`MAX_FINDINGS`].
    pub findings: Vec<Finding>,
    /// Listed URLs not described in `findings`.
    pub more_findings: u64,
    /// Distinct URLs whose heuristic score reached the threshold.
    pub suspicious: u64,
    /// Distinct suspicious finding names, in the order found.
    pub suspicious_names: Vec<String>,
    /// At most [`MAX_FINDINGS`].
    pub suspicious_findings: Vec<SuspiciousFinding>,
    /// Suspicious URLs not described in `suspicious_findings`.
    pub more_suspicious: u64,
}

fn shorten(s: &str) -> String {
    if s.len() <= MAX_SHOWN {
        return s.to_string();
    }
    let mut end = MAX_SHOWN;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

impl UrlReport {
    /// Finding names that count as detections: listed names with the `alert` policy,
    /// suspicious names with `alert` heuristics.
    pub fn alert_names(&self) -> Vec<&String> {
        let mut v: Vec<&String> = Vec::new();
        if self.policy == Policy::Alert {
            v.extend(&self.names);
        }
        if self.heuristics == Policy::Alert {
            v.extend(&self.suspicious_names);
        }
        v
    }

    fn limits_text(&self) -> Option<String> {
        let mut parts = Vec::new();
        if self.candidates_capped {
            parts.push(format!("stopped after {MAX_CANDIDATES} URL candidates"));
        }
        if self.file_capped {
            parts.push(format!("stopped after {MAX_PER_FILE} distinct URLs"));
        }
        if self.objects_capped > 0 {
            parts.push(format!("{} object(s) had more than {MAX_PER_OBJECT} URLs", self.objects_capped));
        }
        if self.truncated > 0 {
            parts.push(format!("{} URL(s) longer than {MAX_URL_BYTES} bytes cut", self.truncated));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    /// Lines for `scour scan` output: one per listed URL and one if a limit was reached.
    pub fn text_lines(&self, path: &str) -> Vec<String> {
        let mut lines = Vec::new();
        for f in &self.findings {
            let mut s = format!("{path}: {} LISTED {} (expression {}", f.name, f.url, f.expression);
            if let Some(outer) = &f.found_as {
                s.push_str(&format!(", level {} via {} in {}", f.level, f.via, outer));
            }
            s.push_str(&format!(", object {}, {})", f.object, f.source));
            lines.push(s);
        }
        if self.more_findings > 0 {
            lines.push(format!("{path}: {} more listed URL(s) not shown", self.more_findings));
        }
        for f in &self.suspicious_findings {
            let reasons: Vec<String> = f.signals.iter().map(|(id, _, d)| format!("{id}: {d}")).collect();
            let mut s = format!("{path}: {} SUSPICIOUS {} (score {}: {}", f.name, f.url, f.score, reasons.join("; "));
            if let Some(outer) = &f.found_as {
                s.push_str(&format!(", level {} via {} in {}", f.level, f.via, outer));
            }
            s.push_str(&format!(", object {}, {})", f.object, f.source));
            lines.push(s);
        }
        if self.more_suspicious > 0 {
            lines.push(format!("{path}: {} more suspicious URL(s) not shown", self.more_suspicious));
        }
        if let Some(t) = self.limits_text() {
            lines.push(format!("{path}: URL check limits reached: {t}"));
        }
        lines
    }

    /// `"urls"` object of the `/scan` response.
    pub fn json(&self) -> String {
        let q = crate::http::json_escape;
        let findings: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"name\":{},\"feed\":{},\"kind\":\"{}\",\"expression\":{},\"url\":{},\"level\":{},\"via\":{},\"found_as\":{},\"object\":{},\"object_type\":\"{}\",\"source\":\"{}\"}}",
                    q(&f.name),
                    q(&f.feed),
                    f.kind,
                    q(&f.expression),
                    q(&f.url),
                    f.level,
                    if f.via.is_empty() { "null".to_string() } else { q(&f.via) },
                    f.found_as.as_deref().map_or_else(|| "null".to_string(), q),
                    q(&f.object),
                    f.object_type,
                    f.source,
                )
            })
            .collect();
        let names: Vec<String> = self.names.iter().map(|n| q(n)).collect();
        let suspicious: Vec<String> = self
            .suspicious_findings
            .iter()
            .map(|f| {
                let sig: Vec<String> = f.signals.iter().map(|(id, w, d)| format!("{{\"id\":\"{id}\",\"weight\":{w},\"detail\":{}}}", q(d))).collect();
                format!(
                    "{{\"name\":{},\"score\":{},\"signals\":[{}],\"url\":{},\"level\":{},\"via\":{},\"found_as\":{},\"object\":{},\"object_type\":\"{}\",\"source\":\"{}\"}}",
                    q(&f.name),
                    f.score,
                    sig.join(","),
                    q(&f.url),
                    f.level,
                    if f.via.is_empty() { "null".to_string() } else { q(&f.via) },
                    f.found_as.as_deref().map_or_else(|| "null".to_string(), q),
                    q(&f.object),
                    f.object_type,
                    f.source,
                )
            })
            .collect();
        let suspicious_names: Vec<String> = self.suspicious_names.iter().map(|n| q(n)).collect();
        let heur_json = format!(
            ",\"heuristics\":\"{}\",\"suspicious_threshold\":{},\"suspicious\":{},\"suspicious_names\":[{}],\"suspicious_findings\":[{}],\"more_suspicious\":{}",
            self.heuristics.name(),
            heur::THRESHOLD,
            self.suspicious,
            suspicious_names.join(","),
            suspicious.join(","),
            self.more_suspicious
        );
        format!(
            "{{\"policy\":\"{}\",\"candidates\":{},\"checked\":{},\"listed\":{},\"opaque_redirectors\":{},\"names\":[{}],\"findings\":[{}],\"more_findings\":{},\"truncated\":{},\"limits_reached\":{{\"objects\":{},\"file\":{},\"candidates\":{}}},\"limits\":{{\"url_bytes\":{MAX_URL_BYTES},\"per_object\":{MAX_PER_OBJECT},\"per_file\":{MAX_PER_FILE},\"candidates\":{MAX_CANDIDATES}}}{heur_json}}}",
            self.policy.name(),
            self.candidates,
            self.checked,
            self.listed,
            self.opaque,
            names.join(","),
            findings.join(","),
            self.more_findings,
            self.truncated,
            self.objects_capped,
            self.file_capped,
            self.candidates_capped,
        )
    }
}

/// A distinct URL waiting for its lookup.
struct Found {
    raw: Vec<u8>,
    object: u32,
    source: &'static str,
}

/// Per-file URL state held by the scanner while a URL database is loaded.
pub struct Collector<'a> {
    db: &'a UrlDb,
    policy: Policy,
    heuristics: Policy,
    hasher: RandomState,
    raw_seen: HashSet<u64>,
    canon_seen: HashSet<String>,
    found: Vec<Found>,
    /// Ordinal and type of the current object and its ancestors.
    path: Vec<(u32, &'static str)>,
    /// Objects seen so far at each depth under the current parent.
    counts: Vec<u32>,
    /// Path and type of each object that contributed a URL.
    objects: Vec<(String, &'static str)>,
    current: Option<u32>,
    taken: usize,
    capped_here: bool,
    rep: UrlReport,
}

impl<'a> Collector<'a> {
    pub fn new(db: &'a UrlDb, policy: Policy) -> Self {
        Collector {
            db,
            policy,
            heuristics: Policy::Report,
            hasher: RandomState::new(),
            raw_seen: HashSet::new(),
            canon_seen: HashSet::new(),
            found: Vec::new(),
            path: Vec::new(),
            counts: Vec::new(),
            objects: Vec::new(),
            current: None,
            taken: 0,
            capped_here: false,
            rep: UrlReport { policy, heuristics: Policy::Report, ..UrlReport::default() },
        }
    }

    /// What suspicious URLs do (default [`Policy::Report`]; [`Policy::Off`] skips the heuristics).
    pub fn set_heuristics(&mut self, heuristics: Policy) {
        self.heuristics = heuristics;
        self.rep.heuristics = heuristics;
    }

    /// Take URLs from one scanned object at nesting `depth` (0: the file).
    pub fn visit(&mut self, data: &[u8], kind: Kind, depth: u32, container: u32) {
        let d = depth as usize;
        self.counts.resize(d + 1, 0);
        self.counts[d] = self.counts[d].saturating_add(1);
        self.path.truncate(d);
        self.path.push((self.counts[d], crate::filetype::detected_label(data, kind)));
        self.current = None;
        self.taken = 0;
        self.capped_here = false;
        if self.rep.file_capped || self.rep.candidates_capped {
            return;
        }
        extract(data, kind, container, &mut |raw, source| self.add(raw, source));
    }

    fn add(&mut self, raw: &[u8], source: &'static str) -> bool {
        if self.rep.candidates >= MAX_CANDIDATES {
            self.rep.candidates_capped = true;
            return false;
        }
        self.rep.candidates += 1;
        let raw = if raw.len() > MAX_URL_BYTES {
            self.rep.truncated += 1;
            &raw[..MAX_URL_BYTES]
        } else {
            raw
        };
        if !self.raw_seen.insert(self.hasher.hash_one(raw)) {
            return true;
        }
        if self.taken >= MAX_PER_OBJECT {
            if !self.capped_here {
                self.capped_here = true;
                self.rep.objects_capped += 1;
            }
            return false;
        }
        self.taken += 1;
        let Ok(c) = canon::canonicalize(raw) else { return true };
        // Hosts without a dot (`localhost`, format strings, ...) cannot match a feed entry.
        if c.host_kind == canon::HostKind::Name && !c.host.contains('.') {
            return true;
        }
        if !self.canon_seen.insert(c.url()) {
            return true;
        }
        if self.found.len() >= MAX_PER_FILE {
            self.rep.file_capped = true;
            return false;
        }
        let object = match self.current {
            Some(i) => i,
            None => {
                let mut p = String::new();
                for (i, (n, label)) in self.path.iter().enumerate() {
                    if i == 0 {
                        p.push_str(label);
                    } else {
                        p.push_str(&format!("/{n}:{label}"));
                    }
                }
                let ty = self.path.last().map_or("binary", |e| e.1);
                self.objects.push((p, ty));
                let i = (self.objects.len() - 1) as u32;
                self.current = Some(i);
                i
            }
        };
        self.found.push(Found { raw: raw.to_vec(), object, source });
        true
    }

    /// Look up the URLs of the file and reset for the next one.
    pub fn finish(&mut self) -> UrlReport {
        let mut rep = std::mem::replace(&mut self.rep, UrlReport { policy: self.policy, heuristics: self.heuristics, ..UrlReport::default() });
        rep.checked = self.found.len() as u64;
        let mut seen: HashSet<(String, String)> = HashSet::new();
        for f in self.found.drain(..) {
            let r = lookup_with(self.db, &f.raw, self.heuristics != Policy::Off);
            let (object, object_type) = self.objects.get(f.object as usize).map_or(("", "binary"), |(p, t)| (p.as_str(), *t));
            if let Some((i, a)) = r.top().filter(|(_, a)| a.suspicious()) {
                rep.suspicious += 1;
                let name = format!("Url.Suspicious.{}", a.main().map_or("score", |m| m.sig.id()));
                let url = r.levels[i].canonical.as_deref().unwrap_or("");
                if seen.insert((name.clone(), url.to_string())) {
                    if !rep.suspicious_names.contains(&name) {
                        rep.suspicious_names.push(name.clone());
                    }
                    if rep.suspicious_findings.len() >= MAX_FINDINGS {
                        rep.more_suspicious += 1;
                    } else {
                        let mut signals: Vec<(&'static str, u32, String)> = a.signals.iter().map(|s| (s.sig.id(), s.weight, s.detail.clone())).collect();
                        signals.sort_by_key(|s| std::cmp::Reverse(s.1));
                        rep.suspicious_findings.push(SuspiciousFinding {
                            name,
                            score: a.score,
                            signals,
                            url: shorten(url),
                            level: r.levels[i].depth,
                            via: r.path_to(i),
                            found_as: (i > 0).then(|| shorten(r.levels[0].canonical.as_deref().unwrap_or(""))),
                            object: object.to_string(),
                            object_type,
                            source: f.source,
                        });
                    }
                }
            }
            match r.status {
                Status::Listed => rep.listed += 1,
                Status::DestinationUnknown => rep.opaque += 1,
                _ => continue,
            }
            for (i, l) in r.levels.iter().enumerate() {
                for h in &l.hits {
                    let name = format!("Url.Listed.{}.{}", h.feed, h.kind.name());
                    let url = l.canonical.as_deref().unwrap_or("");
                    if !seen.insert((name.clone(), url.to_string())) {
                        continue;
                    }
                    if !rep.names.contains(&name) {
                        rep.names.push(name.clone());
                    }
                    if rep.findings.len() >= MAX_FINDINGS {
                        rep.more_findings += 1;
                        continue;
                    }
                    rep.findings.push(Finding {
                        name,
                        feed: h.feed.clone(),
                        kind: h.kind.name(),
                        expression: h.expression.clone(),
                        url: shorten(url),
                        level: l.depth,
                        via: r.path_to(i),
                        found_as: (i > 0).then(|| shorten(r.levels[0].canonical.as_deref().unwrap_or(""))),
                        object: object.to_string(),
                        object_type,
                        source: f.source,
                    });
                }
            }
        }
        self.raw_seen.clear();
        self.canon_seen.clear();
        self.path.clear();
        self.counts.clear();
        self.objects.clear();
        self.current = None;
        rep
    }
}

/// Receives a URL candidate and the extractor's name; `false` stops the extraction.
type Sink<'s> = dyn FnMut(&[u8], &'static str) -> bool + 's;

/// Run the extractors that apply to an object.
fn extract(data: &[u8], kind: Kind, container: u32, add: &mut Sink) {
    if crate::containers::is_rtf(data) {
        let mut text = Vec::new();
        rtf_text(data, &mut text);
        generic(&text, "rtf", false, add);
        return;
    }
    let textual = matches!(kind, Kind::Html | Kind::Text | Kind::Mail);
    let markup = textual && (kind != Kind::Text || data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data).iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'<'));
    if markup && !attributes(data, add) {
        return;
    }
    if kind == Kind::Text && !internet_shortcut(data, add) {
        return;
    }
    if (kind == Kind::Pdf || container == crate::db::CONT_PDF) && !pdf_uris(data, add) {
        return;
    }
    if kind == Kind::Graphics {
        for qr in crate::qr::decode_qr_from_bytes(data) {
            generic(qr.text.as_bytes(), "qr-code", false, add);
        }
    }
    generic(data, "text", kind == Kind::Mail, add);
}

// ---- generic pass -------------------------------------------------------------------

const PATTERNS: [&[u8]; 6] = [b"://", b"www.", b"WWW.", b":\0/\0/\0", b"w\0w\0w\0.\0", b"W\0W\0W\0.\0"];

enum Finder {
    Packed(packed::Searcher),
    Automaton(AhoCorasick),
}

fn finder() -> &'static Finder {
    static FINDER: OnceLock<Finder> = OnceLock::new();
    FINDER.get_or_init(|| match packed::Searcher::new(PATTERNS) {
        Some(s) => Finder::Packed(s),
        None => Finder::Automaton(AhoCorasick::builder().match_kind(MatchKind::LeftmostFirst).build(PATTERNS).expect("static patterns")),
    })
}

/// Call `f(pattern index, start)` for each match; stops when `f` returns false.
fn for_each_match(data: &[u8], mut f: impl FnMut(usize, usize) -> bool) {
    match finder() {
        Finder::Packed(s) => {
            for m in s.find_iter(data) {
                if !f(m.pattern().as_usize(), m.start()) {
                    return;
                }
            }
        }
        Finder::Automaton(a) => {
            for m in a.find_iter(data) {
                if !f(m.pattern().as_usize(), m.start()) {
                    return;
                }
            }
        }
    }
}

/// Characters that can be part of a URL in running text.
fn is_url_byte(b: u8) -> bool {
    b > 0x20 && b < 0x7f && !matches!(b, b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}')
}

/// End of the URL characters from `from` (at most [`MAX_URL_BYTES`] + 1 after `start`);
/// a single quote before `start` makes a single quote end the URL.
fn url_end(t: &[u8], start: usize, from: usize) -> usize {
    let quoted = start > 0 && t[start - 1] == b'\'';
    let limit = t.len().min(start.saturating_add(MAX_URL_BYTES + 1));
    let mut e = from.min(limit);
    while e < limit && is_url_byte(t[e]) && !(quoted && t[e] == b'\'') {
        e += 1;
    }
    e
}

/// `http(s)://...` around a `://` at `p`: (start, end).
fn scheme_url(t: &[u8], p: usize) -> Option<(usize, usize)> {
    let start = if p >= 5 && t[p - 5..p].eq_ignore_ascii_case(b"https") {
        p - 5
    } else if p >= 4 && t[p - 4..p].eq_ignore_ascii_case(b"http") {
        p - 4
    } else {
        return None;
    };
    let h = *t.get(p + 3)?;
    if !(h.is_ascii_alphanumeric() || h == b'[' || h == b'%') {
        return None;
    }
    Some((start, url_end(t, start, p + 3)))
}

/// Host scan end for a `www.` at `p` (where a rejected match may skip to), and the URL.
fn www_url(t: &[u8], p: usize) -> (usize, Option<(usize, usize)>) {
    if p > 0 && (t[p - 1].is_ascii_alphanumeric() || matches!(t[p - 1], b'.' | b'-' | b'_' | b'/' | b'\\' | b'@' | b'%')) {
        return (p + 4, None);
    }
    let limit = t.len().min(p + 256);
    let mut e = p + 4;
    while e < limit && (t[e].is_ascii_alphanumeric() || t[e] == b'-' || t[e] == b'.') {
        e += 1;
    }
    let mut host_end = e;
    while host_end > p + 4 && matches!(t[host_end - 1], b'.' | b'-') {
        host_end -= 1;
    }
    let host = &t[p + 4..host_end];
    let Some(dot) = host.iter().rposition(|&b| b == b'.') else { return (e, None) };
    let tld = &host[dot + 1..];
    if dot == 0 || tld.len() < 2 || !tld.iter().all(u8::is_ascii_alphabetic) {
        return (e, None);
    }
    match t.get(host_end) {
        Some(b'/' | b':' | b'?' | b'#') if host_end == e => {
            let end = url_end(t, p, host_end);
            (end, Some((p, end)))
        }
        Some(&b) if b.is_ascii_alphanumeric() || b == b'_' => (e, None),
        _ => (e, Some((p, host_end))),
    }
}

/// A quoted XML namespace name (`xmlns="http://..."`, `xmlns:w="..."`): an identifier, not a link.
fn is_namespace(t: &[u8], start: usize) -> bool {
    let Some(mut i) = start.checked_sub(1) else { return false };
    if !matches!(t[i], b'"' | b'\'') {
        return false;
    }
    let mut ws = 0;
    while i > 0 && t[i - 1].is_ascii_whitespace() && ws < 16 {
        i -= 1;
        ws += 1;
    }
    if i == 0 || t[i - 1] != b'=' {
        return false;
    }
    i -= 1;
    ws = 0;
    while i > 0 && t[i - 1].is_ascii_whitespace() && ws < 16 {
        i -= 1;
        ws += 1;
    }
    let end = i;
    while i > 0 && end - i < 64 && (t[i - 1].is_ascii_alphanumeric() || matches!(t[i - 1], b':' | b'-' | b'_' | b'.')) {
        i -= 1;
    }
    let name = &t[i..end];
    name.eq_ignore_ascii_case(b"xmlns") || (name.len() > 6 && name[..6].eq_ignore_ascii_case(b"xmlns:"))
}

/// URL text in a raw mail that is quoted-printable encoded (`=3D`, soft line break): the
/// decoded part is scanned as its own object.
fn quoted_printable(t: &[u8], start: usize, end: usize) -> bool {
    let u = &t[start..end];
    (u.last() == Some(&b'=') && matches!(t.get(end), Some(b'\r' | b'\n'))) || memchr::memmem::find(u, b"=3D").is_some() || memchr::memmem::find(u, b"=3d").is_some()
}

/// Entity-decode a running-text candidate, cut it at the first non-URL character and drop
/// trailing punctuation and unbalanced closing brackets.
fn clean_text(raw: &[u8], out: &mut Vec<u8>) {
    out.clear();
    if memchr::memchr(b'&', raw).is_some() {
        decode_entities(raw, out);
        let cut = out.iter().position(|&b| !is_url_byte(b)).unwrap_or(out.len());
        out.truncate(cut);
    } else {
        out.extend_from_slice(raw);
    }
    let count = |c: u8, v: &[u8]| v.iter().filter(|&&b| b == c).count();
    let (mut paren, mut square) = (count(b')', out) as isize - count(b'(', out) as isize, count(b']', out) as isize - count(b'[', out) as isize);
    while let Some(&b) = out.last() {
        match b {
            b'.' | b',' | b';' | b':' | b'!' | b'?' | b'\'' | b'*' => {}
            b')' if paren > 0 => paren -= 1,
            b']' if square > 0 => square -= 1,
            _ => break,
        }
        out.pop();
    }
}

/// `http(s)://` URLs and `www.` hosts in ASCII/UTF-8 and UTF-16LE text.
fn generic(data: &[u8], source: &'static str, mail: bool, add: &mut Sink) -> bool {
    let mut next = 0usize;
    let mut next16 = 0usize;
    let mut cand = Vec::new();
    let mut narrow = Vec::new();
    let mut go = true;
    for_each_match(data, |pat, p| {
        if pat < 3 {
            if p < next {
                return true;
            }
            let found = if pat == 0 {
                let r = scheme_url(data, p);
                next = r.map_or(p + 3, |(_, e)| e);
                r
            } else {
                let (skip, r) = www_url(data, p);
                next = skip;
                r
            };
            let Some((s, e)) = found else { return true };
            if is_namespace(data, s) || (mail && quoted_printable(data, s, e)) {
                return true;
            }
            clean_text(&data[s..e], &mut cand);
            go = add(&cand, source);
            return go;
        }
        // UTF-16LE: check the start of the match, then decode the ASCII characters around it.
        if p < next16 {
            return true;
        }
        let ascii_at = |i: usize| -> Option<u8> { (data.get(i + 1) == Some(&0)).then(|| data[i]).filter(|&b| b != 0 && b < 0x80) };
        let back = if pat == 3 { 6 } else { 1 };
        let mut s = p;
        while (p - s) / 2 < back && s >= 2 && ascii_at(s - 2).is_some() {
            s -= 2;
        }
        let mp = (p - s) / 2;
        if pat == 3 && !(mp >= 4 && (data[p - 8..p].eq_ignore_ascii_case(b"h\0t\0t\0p\0") || (mp >= 5 && data[p - 10..p].eq_ignore_ascii_case(b"h\0t\0t\0p\0s\0")))) {
            next16 = p + 6;
            return true;
        }
        narrow.clear();
        narrow.extend(data[s..p].iter().step_by(2));
        let mut i = p;
        while narrow.len() <= MAX_URL_BYTES + 8 {
            let Some(b) = ascii_at(i).filter(|&b| is_url_byte(b)) else { break };
            narrow.push(b);
            i += 2;
        }
        next16 = i;
        let found = if pat == 3 { scheme_url(&narrow, mp) } else { www_url(&narrow, mp).1 };
        let Some((ns, ne)) = found else { return true };
        if is_namespace(&narrow, ns) {
            return true;
        }
        clean_text(&narrow[ns..ne], &mut cand);
        go = add(&cand, "utf-16le");
        go
    });
    go
}

// ---- entities and attribute values ---------------------------------------------------

const NAMED_ENTITIES: &[(&[u8], u8)] = &[
    (b"amp;", b'&'),
    (b"AMP;", b'&'),
    (b"lt;", b'<'),
    (b"LT;", b'<'),
    (b"gt;", b'>'),
    (b"GT;", b'>'),
    (b"quot;", b'"'),
    (b"QUOT;", b'"'),
    (b"apos;", b'\''),
    (b"colon;", b':'),
    (b"sol;", b'/'),
    (b"bsol;", b'\\'),
    (b"period;", b'.'),
    (b"quest;", b'?'),
    (b"equals;", b'='),
    (b"num;", b'#'),
    (b"percnt;", b'%'),
    (b"commat;", b'@'),
    (b"plus;", b'+'),
    (b"comma;", b','),
    (b"semi;", b';'),
    (b"excl;", b'!'),
    (b"dollar;", b'$'),
    (b"ast;", b'*'),
    (b"lowbar;", b'_'),
    (b"lpar;", b'('),
    (b"rpar;", b')'),
    (b"Tab;", b'\t'),
    (b"NewLine;", b'\n'),
];

/// HTML character reference at `s` (which starts with `&`): (code point, length).
fn entity(s: &[u8]) -> Option<(u32, usize)> {
    if s.get(1) == Some(&b'#') {
        let hex = matches!(s.get(2), Some(b'x' | b'X'));
        let mut j = if hex { 3 } else { 2 };
        while s.get(j) == Some(&b'0') {
            j += 1;
        }
        let start = j;
        let mut v: u32 = 0;
        while j - start < 8 {
            let Some(d) = s.get(j).and_then(|&b| (b as char).to_digit(if hex { 16 } else { 10 })) else { break };
            v = v * if hex { 16 } else { 10 } + d;
            j += 1;
        }
        if j == if hex { 3 } else { 2 } {
            return None;
        }
        if s.get(j) == Some(&b';') {
            j += 1;
        }
        let v = if v == 0 || v > 0x10FFFF || (0xD800..0xE000).contains(&v) { 0xFFFD } else { v };
        return Some((v, j));
    }
    NAMED_ENTITIES.iter().find(|(name, _)| s[1..].starts_with(name)).map(|(name, c)| (*c as u32, name.len() + 1))
}

pub(super) fn decode_entities(v: &[u8], out: &mut Vec<u8>) {
    let mut i = 0;
    while i < v.len() {
        if v[i] == b'&'
            && let Some((c, len)) = entity(&v[i..])
        {
            let mut buf = [0u8; 4];
            out.extend_from_slice(char::from_u32(c).unwrap_or('\u{FFFD}').encode_utf8(&mut buf).as_bytes());
            i += len;
            continue;
        }
        out.push(v[i]);
        i += 1;
    }
}

fn starts_ci(v: &[u8], prefix: &[u8]) -> bool {
    v.len() >= prefix.len() && v[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Strip the whitespace and control characters browsers ignore around and inside a URL.
fn browser_trim(v: &mut Vec<u8>) {
    v.retain(|&b| !matches!(b, b'\t' | b'\n' | b'\r'));
    let end = v.iter().rposition(|&b| b > 0x20).map_or(0, |p| p + 1);
    v.truncate(end);
    let start = v.iter().position(|&b| b > 0x20).unwrap_or(v.len());
    v.drain(..start);
}

/// An absolute web URL as a browser reads a link value: `http:` / `https:` followed by any
/// number of slashes or backslashes, or scheme-relative `//host`. Backslashes become slashes.
fn web_url(v: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    let rest = if starts_ci(v, b"https:") {
        out.extend_from_slice(b"https://");
        &v[6..]
    } else if starts_ci(v, b"http:") {
        out.extend_from_slice(b"http://");
        &v[5..]
    } else if v.len() > 2 && matches!(v[0], b'/' | b'\\') && matches!(v[1], b'/' | b'\\') {
        out.extend_from_slice(b"http://");
        v
    } else {
        return false;
    };
    let skip = rest.iter().take_while(|&&b| b == b'/' || b == b'\\').count();
    let rest = &rest[skip..];
    if !rest.first().is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'[' || b == b'%') {
        return false;
    }
    out.extend(rest.iter().take(MAX_URL_BYTES + 1).map(|&b| if b == b'\\' { b'/' } else { b }));
    true
}

/// Link-bearing attributes (local name, case-insensitive; `xlink:href` counts as `href`).
const ATTRS: &[&[u8]] = &[b"href", b"src", b"action", b"formaction", b"target", b"background", b"poster", b"data", b"codebase", b"cite", b"content"];

/// URL in a meta refresh value: `5; url=http://...`.
fn refresh_url(v: &[u8]) -> Option<&[u8]> {
    let i = v.iter().position(|&b| !(b.is_ascii_digit() || b == b'.' || b.is_ascii_whitespace()))?;
    let v = &v[i..];
    let v = v.strip_prefix(b";").or_else(|| v.strip_prefix(b","))?;
    let v = v.trim_ascii_start();
    if !starts_ci(v, b"url") {
        return None;
    }
    let v = v[3..].trim_ascii_start().strip_prefix(b"=")?.trim_ascii_start();
    Some(v.strip_prefix(b"'").or_else(|| v.strip_prefix(b"\"")).unwrap_or(v))
}

/// Link attributes in HTML, XML (OOXML relationships, SVG) and mail.
fn attributes(t: &[u8], add: &mut Sink) -> bool {
    let mut next = 0usize;
    let mut val = Vec::new();
    let mut url = Vec::new();
    for q in memchr::memchr_iter(b'=', t) {
        if q < next {
            continue;
        }
        let mut i = q;
        let mut ws = 0;
        while i > 0 && t[i - 1].is_ascii_whitespace() && ws < 16 {
            i -= 1;
            ws += 1;
        }
        let end = i;
        while i > 0 && end - i < 32 && (t[i - 1].is_ascii_alphanumeric() || matches!(t[i - 1], b':' | b'-' | b'_')) {
            i -= 1;
        }
        if i == end || (i > 0 && !(t[i - 1].is_ascii_whitespace() || matches!(t[i - 1], b'"' | b'\'' | b'/'))) {
            continue;
        }
        let name = &t[i..end];
        let local = name.iter().rposition(|&b| b == b':').map_or(name, |c| &name[c + 1..]);
        if !ATTRS.iter().any(|a| local.eq_ignore_ascii_case(a)) {
            continue;
        }
        let mut j = q + 1;
        ws = 0;
        while j < t.len() && t[j].is_ascii_whitespace() && ws < 16 {
            j += 1;
            ws += 1;
        }
        let limit = t.len().min(j + 1 + MAX_ATTR_BYTES);
        let (vs, ve) = match t.get(j) {
            Some(&quote @ (b'"' | b'\'')) => match memchr::memchr(quote, &t[j + 1..limit]) {
                Some(x) => (j + 1, j + 1 + x),
                None => {
                    next = limit;
                    continue;
                }
            },
            Some(_) => (j, j + t[j..limit].iter().position(|&b| b.is_ascii_whitespace() || b == b'>').unwrap_or(limit - j)),
            None => continue,
        };
        next = ve;
        val.clear();
        decode_entities(&t[vs..ve], &mut val);
        browser_trim(&mut val);
        let v: &[u8] = if local.eq_ignore_ascii_case(b"content") {
            match refresh_url(&val) {
                Some(v) => v,
                None => continue,
            }
        } else {
            &val
        };
        if web_url(v, &mut url) && !add(&url, "attribute") {
            return false;
        }
    }
    true
}

// ---- PDF, Internet shortcuts, RTF ----------------------------------------------------

/// PDF `/URI` link actions.
fn pdf_uris(data: &[u8], add: &mut Sink) -> bool {
    let mut url = Vec::new();
    for s in crate::pdf::uri_strings(data, MAX_PER_OBJECT, MAX_URL_BYTES * 2) {
        let mut v = if s.starts_with(&[0xFE, 0xFF]) {
            let units: Vec<u16> = s[2..].as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units).into_bytes()
        } else {
            s
        };
        browser_trim(&mut v);
        let ok = if web_url(&v, &mut url) {
            add(&url, "pdf-uri")
        } else if starts_ci(&v, b"www.") {
            add(&v, "pdf-uri")
        } else {
            true
        };
        if !ok {
            return false;
        }
    }
    true
}

/// `URL=` and `BASEURL=` lines of a `.url` Internet shortcut.
fn internet_shortcut(data: &[u8], add: &mut Sink) -> bool {
    let head = &data[..data.len().min(1024)];
    if !memchr::memchr_iter(b'[', head).any(|i| head.len() - i >= 18 && head[i..i + 18].eq_ignore_ascii_case(b"[InternetShortcut]")) {
        return true;
    }
    let mut url = Vec::new();
    for line in data.split(|&b| b == b'\n').take(1000) {
        let line = line.trim_ascii();
        let value = if starts_ci(line, b"URL=") {
            &line[4..]
        } else if starts_ci(line, b"BASEURL=") {
            &line[8..]
        } else {
            continue;
        };
        let mut v = value.to_vec();
        browser_trim(&mut v);
        let ok = if web_url(&v, &mut url) {
            add(&url, "internet-shortcut")
        } else if starts_ci(&v, b"www.") {
            add(&v, "internet-shortcut")
        } else {
            true
        };
        if !ok {
            return false;
        }
    }
    true
}

fn hexval(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Position of the `}` that closes the RTF group open at `from` (or the end of the data).
fn rtf_group_end(data: &[u8], from: usize) -> usize {
    let mut depth = 1usize;
    let mut k = from;
    while k < data.len() {
        match data[k] {
            b'\\' => k += 1,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return k;
                }
            }
            _ => {}
        }
        k += 1;
    }
    data.len()
}

/// Plain text of an RTF document: `\'hh` and `\uN` decoded, groups and control words
/// dropped (paragraph-level ones become line breaks), `\bin` data and hex-data
/// destinations (`\objdata`, `\pict`, ...) skipped.
fn rtf_text(data: &[u8], out: &mut Vec<u8>) {
    out.reserve(data.len() / 2);
    let mut uc = 1usize;
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        if b != b'\\' {
            if !matches!(b, b'{' | b'}' | b'\r' | b'\n') {
                out.push(b);
            }
            i += 1;
            continue;
        }
        match data.get(i + 1) {
            Some(b'\'') => {
                if let (Some(h), Some(l)) = (data.get(i + 2).copied().and_then(hexval), data.get(i + 3).copied().and_then(hexval)) {
                    out.push(h << 4 | l);
                    i += 4;
                } else {
                    i += 2;
                }
            }
            Some(c) if c.is_ascii_alphabetic() => {
                let s = i + 1;
                let mut j = s;
                while j < data.len() && data[j].is_ascii_alphabetic() && j - s < 32 {
                    j += 1;
                }
                let word = &data[s..j];
                let neg = data.get(j) == Some(&b'-');
                if neg {
                    j += 1;
                }
                let ds = j;
                let mut param: i64 = 0;
                while j < data.len() && data[j].is_ascii_digit() && j - ds < 10 {
                    param = param * 10 + (data[j] - b'0') as i64;
                    j += 1;
                }
                let has_param = j > ds;
                if neg {
                    param = -param;
                }
                if data.get(j) == Some(&b' ') {
                    j += 1;
                }
                match word {
                    b"u" if has_param => {
                        let cp = if param < 0 { param + 65536 } else { param };
                        let c = u32::try_from(cp).ok().and_then(char::from_u32).unwrap_or('\u{FFFD}');
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                        // Skip the fallback characters that follow.
                        for _ in 0..uc {
                            match data.get(j) {
                                Some(b'\\') if data.get(j + 1) == Some(&b'\'') => j += 4,
                                Some(b'\\' | b'{' | b'}') | None => break,
                                Some(_) => j += 1,
                            }
                        }
                    }
                    b"uc" if has_param => uc = param.clamp(0, 8) as usize,
                    b"bin" if has_param && param > 0 => j = j.saturating_add(param as usize),
                    // Hex data (embedded objects and pictures are scanned as objects of their own).
                    b"objdata" | b"pict" | b"datastore" | b"themedata" | b"colorschememapping" | b"blipuid" => j = rtf_group_end(data, j),
                    b"par" | b"line" | b"tab" | b"cell" | b"row" | b"sect" | b"page" => out.push(b'\n'),
                    _ => {}
                }
                i = j;
            }
            Some(&c) => {
                match c {
                    b'\\' | b'{' | b'}' => out.push(c),
                    b'~' => out.push(b' '),
                    b'\r' | b'\n' => out.push(b'\n'),
                    _ => {}
                }
                i += 2;
            }
            None => i += 1,
        }
    }
}

/// Fuzz entrypoint: every extractor on arbitrary bytes, as each object kind.
pub fn fuzz_extract(data: &[u8]) {
    let mut n = 0usize;
    let mut sink = |u: &[u8], _: &'static str| {
        let _ = canon::canonicalize(u);
        n += 1;
        n < 10_000
    };
    extract(data, crate::filetype::detect(data), crate::db::CONT_NONE, &mut sink);
    for kind in [Kind::Html, Kind::Text, Kind::Mail, Kind::Pdf] {
        extract(data, kind, crate::db::CONT_PDF, &mut sink);
    }
    let mut text = Vec::new();
    rtf_text(data, &mut text);
    generic(&text, "rtf", true, &mut sink);
}
