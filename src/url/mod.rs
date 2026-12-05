//! Local URL reputation lookup: canonicalise a URL (Google Safe Browsing rules), unwrap
//! destinations embedded in link wrappers, and check every level against a local blocklist
//! database. No network access at lookup time.
//!
//! A URL is reported as *listed* (feed, kind, matching expression and level) or *not listed*.
//! "Not listed" only means no local feed lists it; it does not mean the URL is safe. Every
//! level also gets the offline heuristic signals and score of [`heur`]; a score at or above
//! [`heur::THRESHOLD`] makes the URL *suspicious*.

pub mod build;
pub mod canon;
pub mod db;
pub mod extract;
pub mod heur;
pub mod phish;
pub mod unwrap;

use anyhow::{Context, Result};
use canon::{Expr, PathKind};
use db::{Kind, UrlDb};
use std::collections::{HashSet, VecDeque};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

/// Deepest unwrapping level (the input is level 0).
pub const MAX_DEPTH: usize = 5;
/// Most URLs looked up per input, including the input itself.
pub const MAX_LEVELS: usize = 16;
const MAX_CHAIN_BYTES: usize = 64 << 10;
/// `POST /url` limits.
pub const MAX_REQUEST_BODY: u64 = 1 << 20;
pub const MAX_REQUEST_URLS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub feed: String,
    pub kind: Kind,
    pub expression: String,
}

#[derive(Debug, Default)]
pub struct Level {
    pub depth: usize,
    pub parent: Option<usize>,
    /// Decoder that produced this level from its parent.
    pub via: Option<String>,
    pub input: String,
    pub canonical: Option<String>,
    pub error: Option<String>,
    pub expressions: Vec<Expr>,
    pub hits: Vec<Hit>,
    /// Allow-listed host (or parent) that disables host and IP entries for this URL.
    pub allow: Option<String>,
    /// Host and IP entries ignored because of the allow-list.
    pub suppressed: Vec<Hit>,
    /// Opaque redirector expression this URL falls under.
    pub redirector: Option<String>,
    /// Embedded destinations found in this URL.
    pub inner: usize,
    /// Heuristic signals and score (absent when the URL could not be canonicalised).
    pub heur: Option<heur::Assessment>,
}

impl Level {
    pub fn opaque(&self) -> bool {
        self.redirector.is_some() && self.inner == 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Listed,
    NotListed,
    DestinationUnknown,
    Error,
}

impl Status {
    pub fn code(self) -> &'static str {
        match self {
            Status::Listed => "listed",
            Status::NotListed => "not_listed",
            Status::DestinationUnknown => "not_listed_destination_unknown",
            Status::Error => "error",
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Status::Listed => "listed",
            Status::NotListed => "not listed",
            Status::DestinationUnknown => "not listed, destination unknown (opaque redirector)",
            Status::Error => "error",
        }
    }
}

#[derive(Debug)]
pub struct Report {
    pub input: String,
    pub levels: Vec<Level>,
    pub status: Status,
    /// Unwrapping stopped at a cap (levels, depth or chain size).
    pub capped: bool,
}

/// Printable form of untrusted bytes: lossy UTF-8 with control characters escaped.
pub fn display(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(s.len());
    for c in s.trim().chars() {
        if c.is_control() {
            out.push_str(&format!("\\x{:02x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn check(db: &UrlDb, exprs: &[Expr], level: &mut Level) {
    let mut found: Vec<Hit> = Vec::new();
    let mut allow_len = 0usize;
    for e in exprs {
        for (kind, feed) in db.find(canon::hash_expr(&e.text)) {
            let applies = match kind {
                Kind::Allow | Kind::AllowExact => {
                    if e.is_root() && (kind == Kind::Allow || e.host_exact) && e.host_len() > allow_len {
                        allow_len = e.host_len();
                        level.allow = Some(e.text[..e.host_len()].to_string());
                    }
                    false
                }
                Kind::Redirector => {
                    level.redirector.get_or_insert_with(|| e.text.clone());
                    false
                }
                Kind::Url => e.host_exact && matches!(e.path, PathKind::Full | PathKind::Exact),
                Kind::Host => e.is_root(),
                Kind::Ip => e.host_exact && e.is_root(),
            };
            if applies {
                let hit = Hit { feed: db.feed_name(feed).to_string(), kind, expression: e.text.clone() };
                if !found.contains(&hit) {
                    found.push(hit);
                }
            }
        }
    }
    for hit in found {
        if level.allow.is_some() && matches!(hit.kind, Kind::Host | Kind::Ip) {
            level.suppressed.push(hit);
        } else {
            level.hits.push(hit);
        }
    }
}

/// A URL waiting to be looked up: raw bytes, parent level, depth, decoder that produced it.
type Pending = (Vec<u8>, Option<usize>, usize, Option<String>);

/// Look up one URL and every destination embedded in it, with heuristics.
pub fn lookup(db: &UrlDb, input: &[u8]) -> Report {
    lookup_with(db, input, true)
}

/// Look up one URL and every destination embedded in it; `heuristics` adds the signals.
pub fn lookup_with(db: &UrlDb, input: &[u8], heuristics: bool) -> Report {
    let mut levels: Vec<Level> = Vec::new();
    let mut queue: VecDeque<Pending> = VecDeque::new();
    queue.push_back((input.to_vec(), None, 0, None));
    let mut seen: HashSet<String> = HashSet::new();
    let mut chain_bytes = 0usize;
    let mut capped = false;
    while let Some((raw, parent, depth, via)) = queue.pop_front() {
        if levels.len() >= MAX_LEVELS || chain_bytes >= MAX_CHAIN_BYTES {
            capped = true;
            break;
        }
        let mut level = Level { depth, parent, via, input: display(&raw), ..Level::default() };
        match canon::canonicalize(&raw) {
            Err(e) => level.error = Some(e.to_string()),
            Ok(c) => {
                let url = c.url();
                if !seen.insert(url.clone()) {
                    continue;
                }
                chain_bytes += url.len() + raw.len();
                let exprs = canon::expressions(&c);
                check(db, &exprs, &mut level);
                level.expressions = exprs;
                level.canonical = Some(url);
                let inner = unwrap::extract(&raw, &c.host);
                level.inner = inner.len();
                let embedded = if inner.iter().all(|i| unwrap::is_generic(&i.via)) { inner.first().map(|i| i.via.as_str()) } else { None };
                let opaque = level.redirector.as_deref().filter(|_| inner.is_empty());
                if heuristics {
                    level.heur = Some(heur::assess(&db.heur, &raw, &c, opaque, embedded));
                }
                if depth < MAX_DEPTH {
                    let idx = levels.len();
                    for i in inner {
                        queue.push_back((i.url, Some(idx), depth + 1, Some(i.via)));
                    }
                } else if level.inner > 0 {
                    capped = true;
                }
            }
        }
        levels.push(level);
    }
    capped |= !queue.is_empty();
    let status = if levels.first().is_none_or(|l| l.error.is_some()) {
        Status::Error
    } else if levels.iter().any(|l| !l.hits.is_empty()) {
        Status::Listed
    } else if levels.iter().any(Level::opaque) {
        Status::DestinationUnknown
    } else {
        Status::NotListed
    };
    Report { input: display(input), levels, status, capped }
}

impl Report {
    /// Decoder path from the input to a level, e.g. `safelinks:url > google:q`.
    pub fn path_to(&self, idx: usize) -> String {
        let mut steps = Vec::new();
        let mut i = Some(idx);
        while let Some(j) = i {
            let Some(l) = self.levels.get(j) else { break };
            if let Some(v) = &l.via {
                steps.push(v.as_str());
            }
            i = l.parent;
        }
        steps.reverse();
        steps.join(" > ")
    }

    /// Level with the highest heuristic score (the first of equal ones).
    pub fn top(&self) -> Option<(usize, &heur::Assessment)> {
        let mut best: Option<(usize, &heur::Assessment)> = None;
        for (i, l) in self.levels.iter().enumerate() {
            if let Some(a) = &l.heur
                && best.is_none_or(|(_, b)| a.score > b.score)
            {
                best = Some((i, a));
            }
        }
        best
    }

    pub fn score(&self) -> u32 {
        self.top().map_or(0, |(_, a)| a.score)
    }

    pub fn suspicious(&self) -> bool {
        self.top().is_some_and(|(_, a)| a.suspicious())
    }

    /// `; suspicious: REASONS (score N, threshold T)`, `; score N (threshold T): REASONS` or `; score 0`.
    fn heur_text(&self) -> String {
        let Some((i, a)) = self.top() else { return String::new() };
        let at = if i > 0 { format!(", level {i} via {}", self.path_to(i)) } else { String::new() };
        if a.suspicious() {
            format!("; suspicious: {} (score {}, threshold {}{at})", a.reasons(), a.score, heur::THRESHOLD)
        } else if a.score > 0 {
            format!("; score {} (threshold {}{at}): {}", a.score, heur::THRESHOLD, a.reasons())
        } else {
            "; score 0".to_string()
        }
    }

    /// One-line result.
    pub fn text_line(&self) -> String {
        let mut s = format!("{}: {}", self.input, self.status.text());
        match self.status {
            Status::Listed => {
                let mut parts = Vec::new();
                for (i, l) in self.levels.iter().enumerate() {
                    for h in &l.hits {
                        let mut p = format!("feed {}, kind {}, expression {}", h.feed, h.kind.name(), h.expression);
                        if i > 0 {
                            p.push_str(&format!(", level {i} via {}", self.path_to(i)));
                        }
                        parts.push(p);
                    }
                }
                s.push_str(&format!(" ({})", parts.join("; ")));
            }
            Status::DestinationUnknown => {
                if let Some(l) = self.levels.iter().find(|l| l.opaque()) {
                    s.push_str(&format!(": {}", l.canonical.as_deref().unwrap_or("")));
                }
            }
            Status::Error => {
                if let Some(e) = self.levels.first().and_then(|l| l.error.as_deref()) {
                    s.push_str(&format!(": {e}"));
                }
            }
            Status::NotListed => {}
        }
        s.push_str(&self.heur_text());
        if self.capped {
            s.push_str(" [unwrapping capped]");
        }
        s
    }

    /// Multi-line explanation: every level with its canonical form and expressions.
    pub fn explain(&self) -> String {
        let mut s = format!("{}\n", self.input);
        for (i, l) in self.levels.iter().enumerate() {
            match (&l.parent, &l.via) {
                (Some(p), Some(v)) => s.push_str(&format!("  [{i}] from [{p}] via {v}\n      input:     {}\n", l.input)),
                _ => s.push_str(&format!("  [{i}] input\n")),
            }
            if let Some(e) = &l.error {
                s.push_str(&format!("      error: {e}\n"));
                continue;
            }
            s.push_str(&format!("      canonical: {}\n", l.canonical.as_deref().unwrap_or("")));
            let regular = l.expressions.iter().filter(|e| !e.extra).count();
            s.push_str(&format!("      expressions ({regular}):\n"));
            for e in &l.expressions {
                s.push_str(&format!("        {}{}\n", e.text, if e.extra { "  (parent domain, host entries only)" } else { "" }));
            }
            if let Some(a) = &l.allow {
                s.push_str(&format!("      allow-listed: {a} (host and IP entries do not apply)\n"));
            }
            for h in &l.suppressed {
                s.push_str(&format!("      ignored: feed {}, kind {}, expression {} (allow-listed host)\n", h.feed, h.kind.name(), h.expression));
            }
            if let Some(r) = &l.redirector {
                s.push_str(&format!("      opaque redirector: {r}{}\n", if l.inner > 0 { " (destination embedded, unwrapped)" } else { "" }));
            }
            if l.hits.is_empty() {
                s.push_str(&format!("      result: {}\n", if l.opaque() { Status::DestinationUnknown.text() } else { "not listed" }));
            }
            for h in &l.hits {
                s.push_str(&format!("      result: listed (feed {}, kind {}, expression {})\n", h.feed, h.kind.name(), h.expression));
            }
            if let Some(a) = &l.heur {
                if let Some(r) = &a.registrable {
                    s.push_str(&format!("      registrable domain: {r}\n"));
                }
                s.push_str(&format!("      heuristics: score {}{} (threshold {})\n", a.score, if a.suspicious() { ", suspicious" } else { "" }, heur::THRESHOLD));
                for sig in &a.signals {
                    s.push_str(&format!("        +{} {}: {} ({})\n", sig.weight, sig.sig.id(), sig.detail, sig.sig.about()));
                }
            }
        }
        let listed_levels: Vec<String> = self.levels.iter().enumerate().filter(|(_, l)| !l.hits.is_empty()).map(|(i, _)| i.to_string()).collect();
        s.push_str(&format!("  verdict: {}", self.status.text()));
        if !listed_levels.is_empty() {
            s.push_str(&format!(" (level {})", listed_levels.join(", ")));
        }
        match self.top() {
            Some((i, a)) if a.suspicious() => s.push_str(&format!("; suspicious (level {i}, score {})", a.score)),
            Some((_, a)) => s.push_str(&format!("; not suspicious (highest score {})", a.score)),
            None => {}
        }
        if self.capped {
            s.push_str(" [unwrapping capped]");
        }
        s.push('\n');
        s
    }

    pub fn json(&self, explain: bool) -> String {
        let q = crate::http::json_escape;
        let opt = |v: &Option<String>| v.as_deref().map_or_else(|| "null".to_string(), q);
        let hit_json = |h: &Hit, level: Option<usize>| {
            let lv = level.map(|l| format!("\"level\":{l},")).unwrap_or_default();
            format!("{{{lv}\"feed\":{},\"kind\":\"{}\",\"expression\":{}}}", q(&h.feed), h.kind.name(), q(&h.expression))
        };
        let matches: Vec<String> = self.levels.iter().enumerate().flat_map(|(i, l)| l.hits.iter().map(move |h| (i, h))).map(|(i, h)| hit_json(h, Some(i))).collect();
        let signals_json = |a: &heur::Assessment| -> String {
            let v: Vec<String> = a.signals.iter().map(|s| format!("{{\"id\":\"{}\",\"weight\":{},\"detail\":{}}}", s.sig.id(), s.weight, q(&s.detail))).collect();
            format!("[{}]", v.join(","))
        };
        let chain: Vec<String> = self.levels.iter().enumerate().map(|(i, l)| {
            let mut o = format!(
                "{{\"level\":{i},\"parent\":{},\"via\":{},\"input\":{},\"canonical\":{},\"listed\":{},\"opaque_redirector\":{},\"allow_listed\":{},\"inner\":{}",
                l.parent.map_or_else(|| "null".to_string(), |p| p.to_string()),
                opt(&l.via),
                q(&l.input),
                opt(&l.canonical),
                !l.hits.is_empty(),
                l.opaque(),
                opt(&l.allow),
                l.inner,
            );
            if let Some(e) = &l.error {
                o.push_str(&format!(",\"error\":{}", q(e)));
            }
            if let Some(a) = &l.heur {
                o.push_str(&format!(",\"score\":{},\"signals\":{}", a.score, signals_json(a)));
                if explain {
                    o.push_str(&format!(",\"registrable\":{}", opt(&a.registrable)));
                }
            }
            if explain {
                let ex: Vec<String> = l.expressions.iter().map(|e| q(&e.text)).collect();
                let sup: Vec<String> = l.suppressed.iter().map(|h| hit_json(h, None)).collect();
                o.push_str(&format!(",\"expressions\":[{}],\"ignored\":[{}],\"redirector\":{}", ex.join(","), sup.join(","), opt(&l.redirector)));
            }
            o.push('}');
            o
        }).collect();
        let err = match (self.status, self.levels.first().and_then(|l| l.error.as_deref())) {
            (Status::Error, Some(e)) => format!(",\"error\":{}", q(e)),
            _ => String::new(),
        };
        let (top_level, top_signals) = match self.top() {
            Some((i, a)) => (i.to_string(), signals_json(a)),
            None => ("null".to_string(), "[]".to_string()),
        };
        format!(
            "{{\"url\":{},\"status\":\"{}\",\"listed\":{},\"verdict\":{},\"suspicious\":{},\"score\":{},\"score_level\":{top_level},\"signals\":{top_signals},\"matches\":[{}],\"chain\":[{}],\"capped\":{}{err}}}",
            q(&self.input),
            self.status.code(),
            self.status == Status::Listed,
            q(self.status.text()),
            self.suspicious(),
            self.score(),
            matches.join(","),
            chain.join(","),
            self.capped,
        )
    }
}

/// RFC 3339 UTC timestamp from Unix seconds.
pub fn rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil-from-days (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Whole days from `then` to `now` (0 if `then` is later).
pub fn age_days(then: i64, now: i64) -> i64 {
    now.saturating_sub(then).max(0) / 86_400
}

/// Days since a feed's entries last changed (`changed`, Unix seconds, 0 if unknown), if at
/// least `stale_days` (0: never stale).
pub fn stale(changed: i64, stale_days: u64, now: i64) -> Option<i64> {
    let days = age_days(changed, now);
    (changed > 0 && stale_days > 0 && days >= stale_days as i64).then_some(days)
}

/// `2026-06-30T04:53:05Z (156 days ago)`.
pub fn age_text(then: i64, now: i64) -> String {
    match age_days(then, now) {
        1 => format!("{} (1 day ago)", rfc3339(then)),
        d => format!("{} ({d} days ago)", rfc3339(then)),
    }
}

/// Minimal JSON value for request bodies.
#[derive(Debug)]
enum J {
    Null,
    Bool,
    Num,
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

struct JsonParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl JsonParser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        self.ws();
        if self.b.get(self.i) == Some(&c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Result<J, &'static str> {
        if depth > 16 {
            return Err("JSON nested too deeply");
        }
        self.ws();
        match self.b.get(self.i) {
            Some(b'{') => {
                self.i += 1;
                let mut v = Vec::new();
                if self.eat(b'}') {
                    return Ok(J::Obj(v));
                }
                loop {
                    self.ws();
                    let J::Str(k) = self.string()? else { return Err("bad JSON object key") };
                    if !self.eat(b':') {
                        return Err("expected ':' in JSON object");
                    }
                    v.push((k, self.value(depth + 1)?));
                    if self.eat(b'}') {
                        return Ok(J::Obj(v));
                    }
                    if !self.eat(b',') {
                        return Err("expected ',' or '}' in JSON object");
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut v = Vec::new();
                if self.eat(b']') {
                    return Ok(J::Arr(v));
                }
                loop {
                    v.push(self.value(depth + 1)?);
                    if self.eat(b']') {
                        return Ok(J::Arr(v));
                    }
                    if !self.eat(b',') {
                        return Err("expected ',' or ']' in JSON array");
                    }
                }
            }
            Some(b'"') => self.string(),
            Some(b't') if self.b[self.i..].starts_with(b"true") => {
                self.i += 4;
                Ok(J::Bool)
            }
            Some(b'f') if self.b[self.i..].starts_with(b"false") => {
                self.i += 5;
                Ok(J::Bool)
            }
            Some(b'n') if self.b[self.i..].starts_with(b"null") => {
                self.i += 4;
                Ok(J::Null)
            }
            Some(c) if c.is_ascii_digit() || *c == b'-' => {
                let s = self.i;
                while self.i < self.b.len() && matches!(self.b[self.i], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E') {
                    self.i += 1;
                }
                std::str::from_utf8(&self.b[s..self.i]).ok().and_then(|t| t.parse::<f64>().ok()).map(|_| J::Num).ok_or("bad JSON number")
            }
            _ => Err("invalid JSON value"),
        }
    }

    fn hex4(&mut self) -> Result<u32, &'static str> {
        let h = self.b.get(self.i..self.i + 4).ok_or("bad \\u escape")?;
        self.i += 4;
        u32::from_str_radix(std::str::from_utf8(h).map_err(|_| "bad \\u escape")?, 16).map_err(|_| "bad \\u escape")
    }

    fn string(&mut self) -> Result<J, &'static str> {
        if self.b.get(self.i) != Some(&b'"') {
            return Err("expected JSON string");
        }
        self.i += 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let c = *self.b.get(self.i).ok_or("unterminated JSON string")?;
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).map(J::Str).map_err(|_| "JSON string is not UTF-8"),
                b'\\' => {
                    let e = *self.b.get(self.i).ok_or("unterminated JSON string")?;
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let mut cp = self.hex4()?;
                            if (0xd800..0xdc00).contains(&cp) && self.b[self.i..].starts_with(b"\\u") {
                                self.i += 2;
                                let lo = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return Err("bad surrogate pair");
                                }
                                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
                            }
                            char::from_u32(cp).ok_or("bad \\u escape")?
                        }
                        _ => return Err("bad JSON escape"),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                c if c < 0x20 => return Err("control character in JSON string"),
                c => out.push(c),
            }
        }
    }
}

/// Parse a `POST /url` body: `{"urls":[...]}`, `{"url":"..."}` or a bare array of strings.
pub fn parse_request(body: &[u8]) -> Result<Vec<String>, (u16, String)> {
    let bad = |m: &str| (400u16, m.to_string());
    let mut p = JsonParser { b: body, i: 0 };
    let v = p.value(0).map_err(bad)?;
    p.ws();
    if p.i != body.len() {
        return Err(bad("trailing data after JSON value"));
    }
    let list = match v {
        J::Arr(a) => a,
        J::Obj(fields) => {
            let mut list = None;
            for (k, v) in fields {
                match (k.as_str(), v) {
                    ("urls", J::Arr(a)) => list = Some(a),
                    ("url", J::Str(s)) => list = Some(vec![J::Str(s)]),
                    ("urls" | "url", _) => return Err(bad("\"urls\" must be an array of strings, \"url\" a string")),
                    _ => {}
                }
            }
            list.ok_or_else(|| bad("missing \"urls\" or \"url\""))?
        }
        _ => return Err(bad("expected a JSON object or array")),
    };
    if list.is_empty() {
        return Err(bad("no URLs given"));
    }
    if list.len() > MAX_REQUEST_URLS {
        return Err((413, format!("at most {MAX_REQUEST_URLS} URLs per request")));
    }
    let mut urls = Vec::with_capacity(list.len());
    for (i, v) in list.into_iter().enumerate() {
        let J::Str(s) = v else { return Err(bad("URLs must be strings")) };
        if s.len() > canon::MAX_URL_LEN {
            return Err((413, format!("url {i} exceeds {} bytes", canon::MAX_URL_LEN)));
        }
        urls.push(s);
    }
    Ok(urls)
}

/// The URL database used by `scour serve`, reloadable independently of the signature database.
pub struct UrlDbSlot {
    pub path: Option<PathBuf>,
    cur: RwLock<Option<Arc<UrlDb>>>,
    /// File that last failed to load, so a broken file is reported once, not every check.
    failed: Mutex<Option<(u64, u64, i128, u64)>>,
}

impl UrlDbSlot {
    pub fn open(path: Option<PathBuf>) -> Result<UrlDbSlot> {
        let cur = match &path {
            Some(p) => Some(Arc::new(UrlDb::open(p)?)),
            None => None,
        };
        Ok(UrlDbSlot { path, cur: RwLock::new(cur), failed: Mutex::new(None) })
    }

    pub fn current(&self) -> Option<Arc<UrlDb>> {
        self.cur.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reload when the file changed (or always with `force`). `Ok(false)` if unchanged or unconfigured.
    pub fn reload(&self, force: bool) -> Result<bool> {
        let Some(p) = &self.path else { return Ok(false) };
        let md = std::fs::metadata(p).with_context(|| format!("URL database {}", p.display()))?;
        let id = db::file_id(&md);
        let mut failed = self.failed.lock().unwrap_or_else(|e| e.into_inner());
        if !force && (self.current().is_some_and(|d| d.file_id == id) || *failed == Some(id)) {
            return Ok(false);
        }
        match UrlDb::open(p) {
            Ok(new) => {
                *failed = None;
                *self.cur.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(new));
                Ok(true)
            }
            Err(e) => {
                *failed = Some(id);
                Err(e)
            }
        }
    }

    pub fn summary(&self) -> String {
        match self.current() {
            Some(d) => format!("{} entries from {} feed(s), built {}", d.feed_entries(), d.info.feeds.len(), rfc3339(d.info.built)),
            None => "none".to_string(),
        }
    }

    /// `/health` fragment: `null` or counts, build time and per-feed counts, content age and
    /// popular-domain guard drops.
    pub fn health_json(&self) -> String {
        let Some(d) = self.current() else { return "null".to_string() };
        let q = crate::http::json_escape;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |t| t.as_secs() as i64);
        let feeds: Vec<String> = d.info.feeds.iter().map(|f| {
            format!(
                "{{\"name\":{},\"format\":{},\"entries\":{},\"unknown_tld\":{},\"popular_dropped\":{},\"file_mtime\":{},\"content_changed\":{},\"stale\":{}}}",
                q(&f.name),
                q(&f.format),
                f.entries,
                f.unknown_tld,
                f.popular_dropped(),
                q(&rfc3339(f.mtime)),
                if f.changed > 0 { q(&rfc3339(f.changed)) } else { "null".to_string() },
                f.stale(d.info.stale_days, now).is_some()
            )
        }).collect();
        format!(
            "{{\"entries\":{},\"feed_entries\":{},\"allow_list\":{},\"redirectors\":{},\"popular_guard\":{},\"suspicious_threshold\":{},\"stale_days\":{},\"built\":{},\"db_bytes\":{},\"feeds\":[{}]}}",
            d.entries(),
            d.feed_entries(),
            d.info.allow,
            d.info.redirectors,
            d.info.popular,
            heur::THRESHOLD,
            d.info.stale_days,
            q(&rfc3339(d.info.built)),
            d.file_bytes(),
            feeds.join(",")
        )
    }
}

/// Handle a `POST /url` body. Returns (status, reason, JSON body).
pub fn http_lookup(slot: &UrlDbSlot, body: &[u8]) -> (u16, &'static str, String) {
    let q = crate::http::json_escape;
    let Some(db) = slot.current() else {
        return (503, "Service Unavailable", "{\"error\":\"no URL database configured (scour serve --url-db FILE)\"}".to_string());
    };
    let urls = match parse_request(body) {
        Ok(u) => u,
        Err((413, m)) => return (413, "Payload Too Large", format!("{{\"error\":{}}}", q(&m))),
        Err((_, m)) => return (400, "Bad Request", format!("{{\"error\":{}}}", q(&m))),
    };
    let results: Vec<String> = urls.iter().map(|u| lookup(&db, u.as_bytes()).json(false)).collect();
    let body = format!(
        "{{\"url_db\":{{\"built\":{},\"entries\":{},\"popular\":{},\"suspicious_threshold\":{}{}}},\"results\":[{}]}}",
        q(&rfc3339(db.info.built)),
        db.feed_entries(),
        db.info.popular,
        heur::THRESHOLD,
        if db.heur.has_popular() { String::new() } else { format!(",\"note\":{}", q(NO_POPULAR)) },
        results.join(",")
    );
    (200, "OK", body)
}

/// Said when a URL database has no popular domains.
pub const NO_POPULAR: &str = "the URL database has no popular domains (built without --popular): the confusable, lookalike, popular-prefix and brand-subdomain signals are disabled";

/// `scour url`: look up URLs from arguments or stdin. Returns the exit code
/// (0 none listed, 1 at least one listed; suspicious URLs do not change it).
pub fn run_cli(db_path: &Path, json: bool, explain: bool, urls: &[String]) -> Result<i32> {
    let db = UrlDb::open(db_path)?;
    if !db.heur.has_popular() {
        eprintln!("scour url: note: {NO_POPULAR}");
    }
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let mut any_listed = false;
    let mut emit = |input: &[u8], out: &mut dyn Write| -> Result<()> {
        let r = lookup(&db, input);
        any_listed |= r.status == Status::Listed;
        if json {
            writeln!(out, "{}", r.json(explain))?;
        } else if explain {
            writeln!(out, "{}", r.explain())?;
        } else {
            writeln!(out, "{}", r.text_line())?;
        }
        Ok(())
    };
    if urls.is_empty() {
        let stdin = std::io::stdin();
        let mut r = std::io::BufReader::new(stdin.lock());
        let mut line = Vec::new();
        loop {
            line.clear();
            let n = std::io::Read::take(&mut r, canon::MAX_URL_LEN as u64 + 2).read_until(b'\n', &mut line)?;
            if n == 0 {
                break;
            }
            if line.last() != Some(&b'\n') && n as u64 > canon::MAX_URL_LEN as u64 {
                // Over-long line: report it and skip to the next newline.
                emit(&line, &mut out)?;
                let mut sink = Vec::new();
                loop {
                    sink.clear();
                    let m = std::io::Read::take(&mut r, 1 << 16).read_until(b'\n', &mut sink)?;
                    if m == 0 || sink.last() == Some(&b'\n') {
                        break;
                    }
                }
                continue;
            }
            let l = line.strip_suffix(b"\n").unwrap_or(&line);
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            if l.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            emit(l, &mut out)?;
        }
    } else {
        for u in urls {
            emit(u.as_bytes(), &mut out)?;
        }
    }
    out.flush()?;
    Ok(if any_listed { 1 } else { 0 })
}

/// Fuzz entrypoint: database validation, canonicalisation, unwrapping, heuristics, request
/// parsing, feed formats, the Public Suffix List and popularity list parsers.
pub fn fuzz_url(data: &[u8]) {
    static PSL: std::sync::OnceLock<build::Psl> = std::sync::OnceLock::new();
    static HEUR: std::sync::OnceLock<heur::Index> = std::sync::OnceLock::new();
    let psl = PSL.get_or_init(build::Psl::embedded);
    let index = HEUR.get_or_init(|| heur::Index::new(build::Psl::embedded(), &["google.com", "paypal.com", "apple.com", "microsoft.com", "blogspot.com", "amazon.co.uk", "allegro.pl"]));
    for format in build::FeedFormat::ALL {
        let _ = build::check_feed(format, data, psl);
    }
    let _ = build::Psl::parse(&String::from_utf8_lossy(data));
    let _ = build::Popular::read(&mut &data[..], 1000);
    let _ = db::validate(data);
    if let Ok(c) = canon::canonicalize(data) {
        let _ = canon::expressions(&c);
        let _ = unwrap::extract(data, &c.host);
        let _ = heur::assess(index, data, &c, Some("r"), Some("param:u"));
    }
    let _ = canon::authority(data);
    let _ = parse_request(data);
    let _ = unwrap::base64_decode(data);
}
