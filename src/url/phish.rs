//! Phishing link check for mail, compatible with ClamAV's `.pdb` / `.wdb` databases.
//!
//! An HTML link in a mail body whose text shows one address while it points to another is
//! reported when the shown address belongs to a protected domain (`.pdb`) and the pair is not
//! allowed (`.wdb`): `Heuristics.Phishing.Email.SpoofedDomain`, `...SSL-Spoof` (shown `https://`,
//! real link not) and `...Cloaked.Null` (real link with a `%00` in the host). Optional settings
//! report SSL mismatches and cloaked links for every link, protected or not.
//!
//! The rules follow ClamAV 1.5.4 as observed from outside (its documentation on
//! docs.clamav.net and its verdicts and debug output on test mails); they deliberately repeat its
//! quirks, so a mail is flagged exactly when ClamAV flags it:
//! - checked are the text parts (any `text/*` subtype, or no type) of a mail that are not
//!   attachments, at most 100 KiB each after transfer decoding; a part in a multipart is an
//!   attachment when its disposition is not `inline`, or when it has no disposition and a `name`
//!   parameter; the single body of a non-multipart mail only when it has no `name` parameter.
//!   An attached mail is checked when it is transfer-encoded or a file attachment, not when it is
//!   an unencoded `message/rfc822` part. HTML files are not checked;
//! - links are `<a href>` with the tag-stripped text as shown address, plus every `<img src>`
//!   inside the link as a further shown address; text after a comment inside the link is lost;
//!   only `&lt;` and `&gt;` are decoded in the text, every entity in `href`;
//! - the real address must start with `http://`, `https://` or `ftp://`; it loses whitespace and
//!   `;`, is lowercased after the scheme, cut at the first `/ ? : \` after the host's first byte,
//!   then percent-decoded (an escape in the last three bytes stays);
//! - the shown address loses whitespace, `;` and `"`, is cut at `/ ? \` (and the port after a
//!   scheme), trimmed of surrounding punctuation and lowercased after the scheme; without a scheme
//!   it counts only when its last label is a top-level domain of ClamAV's (2008-era) list and it
//!   has no `@`, `=` or empty label;
//! - `R`/`X`/`Y` regexes are searched (unanchored, `/` appended to pattern and text) in
//!   `REAL:SHOWN/` (`Y`: `REAL/`); `H` hosts match the shown host or a suffix after a dot or a
//!   removed character; `M` pairs match `REALHOST:SHOWNHOST` exactly or after a dot in the real
//!   host. Hosts are compared by their last two labels, three when the second-to-last label is
//!   itself a top-level domain.

use crate::filetype::Kind;
use regex::bytes::{RegexBuilder, RegexSet, RegexSetBuilder};

/// Functionality level of the ClamAV release these rules follow (1.5.4); database lines whose
/// level range excludes it are inactive there and are not loaded.
pub const REFERENCE_FLEVEL: u32 = 234;
/// Largest text part (after transfer decoding) whose links are checked.
pub const MAX_TEXT_PART: usize = 100 << 10;
/// Most links checked per text part.
const MAX_LINKS: usize = 10_000;
/// Longest real or shown address examined.
const MAX_ADDR: usize = 8192;
/// Compiled size limit of one database regex (bounded matching cost and memory).
const REGEX_SIZE: usize = 1 << 20;
/// Most nested mails followed.
const MAX_DEPTH: u32 = 8;

pub const SPOOFED: &str = "Heuristics.Phishing.Email.SpoofedDomain";
pub const SSL_SPOOF: &str = "Heuristics.Phishing.Email.SSL-Spoof";
pub const CLOAKED_NULL: &str = "Heuristics.Phishing.Email.Cloaked.Null";

/// Top-level domains the shown address may end in, and that make a second-level label part of
/// the compared domain (observed: ClamAV's fixed list, without the TLDs added since 2008).
static TLDS: [&str; 269] = [
    "ac", "ad", "ae", "aero", "af", "ag", "ai", "al", "am", "an", "ao", "aq", "ar", "arpa", "as", "asia",
    "at", "au", "aw", "ax", "az", "ba", "bb", "bd", "be", "bf", "bg", "bh", "bi", "biz", "bj", "bm",
    "bn", "bo", "br", "bs", "bt", "bv", "bw", "by", "bz", "ca", "cat", "cc", "cd", "cf", "cg", "ch",
    "ci", "ck", "cl", "cm", "cn", "co", "com", "coop", "cr", "cu", "cv", "cx", "cy", "cz", "de", "dj",
    "dk", "dm", "do", "dz", "ec", "edu", "ee", "eg", "er", "es", "et", "eu", "fi", "fj", "fk", "fm",
    "fo", "fr", "ga", "gb", "gd", "ge", "gf", "gg", "gh", "gi", "gl", "gm", "gn", "gov", "gp", "gq",
    "gr", "gs", "gt", "gu", "gw", "gy", "hk", "hm", "hn", "hr", "ht", "hu", "id", "ie", "il", "im",
    "in", "info", "int", "io", "iq", "ir", "is", "it", "je", "jm", "jo", "jobs", "jp", "ke", "kg", "kh",
    "ki", "km", "kn", "kp", "kr", "kw", "ky", "kz", "la", "lb", "lc", "li", "lk", "lr", "ls", "lt",
    "lu", "lv", "ly", "ma", "mc", "md", "me", "mg", "mh", "mil", "mk", "ml", "mm", "mn", "mo", "mobi",
    "mp", "mq", "mr", "ms", "mt", "mu", "museum", "mv", "mw", "mx", "my", "mz", "na", "name", "nc", "ne",
    "net", "nf", "ng", "ni", "nl", "no", "np", "nr", "nu", "nz", "om", "org", "pa", "pe", "pf", "pg",
    "ph", "pk", "pl", "pm", "pn", "pr", "pro", "ps", "pt", "pw", "py", "qa", "re", "ro", "rs", "ru",
    "rw", "sa", "sb", "sc", "sd", "se", "sg", "sh", "si", "sj", "sk", "sl", "sm", "sn", "so", "sr",
    "st", "su", "sv", "sy", "sz", "tc", "td", "tel", "tf", "tg", "th", "tj", "tk", "tl", "tm", "tn",
    "to", "tp", "tr", "travel", "tt", "tv", "tw", "tz", "ua", "ug", "uk", "us", "uy", "uz", "va", "vc",
    "ve", "vg", "vi", "vn", "vu", "wf", "ws", "ye", "yt", "yu", "za", "zm", "zw",
];

fn is_tld(label: &[u8]) -> bool {
    TLDS.binary_search_by(|t| t.as_bytes().cmp(label)).is_ok()
}

// ---------------------------------------------------------------------------------------------
// Database lines

/// Entry kinds as stored in the database section (`K` byte, pattern, newline).
const K_HOST: u8 = b'H';
const K_REGEX: u8 = b'R';
const K_PAIR: u8 = b'M';
const K_ALLOW: u8 = b'X';
const K_ALLOW_REAL: u8 = b'Y';

/// One `.pdb` / `.wdb` line, parsed at `scour compile`.
pub enum DbLine {
    /// Nothing to load (empty line).
    Empty,
    /// Encoded entry for the database section.
    Entry(Vec<u8>),
    /// Valid, but its functionality level range excludes [`REFERENCE_FLEVEL`].
    Inactive,
    /// Not representable (malformed for ClamAV, or a regex scour cannot compile).
    Bad(&'static str),
}

fn regex_builder(pattern: &str) -> RegexBuilder {
    let mut b = RegexBuilder::new(pattern);
    b.unicode(false).dot_matches_new_line(true).size_limit(REGEX_SIZE).dfa_size_limit(REGEX_SIZE);
    b
}

/// Parse a `.pdb` (`ext == "pdb"`: `H`, `R`) or `.wdb` (`X`, `M`, `Y`) line. A kind letter may
/// be followed by flag characters before the first `:` (ClamAV 1.5.4 ignores them); a last
/// field `MIN-MAX` (either side may be empty) is the functionality level range.
pub fn parse_line(ext: &str, line: &str) -> DbLine {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() {
        return DbLine::Empty;
    }
    let kind = line.as_bytes()[0];
    let allowed: &[u8] = if ext == "pdb" { &[K_HOST, K_REGEX] } else { &[K_ALLOW, K_PAIR, K_ALLOW_REAL] };
    if !allowed.contains(&kind) {
        return DbLine::Bad("unknown line type");
    }
    let Some(colon) = line.find(':') else { return DbLine::Bad("missing ':'") };
    let mut pattern = &line[colon + 1..];
    if let Some(p) = pattern.rfind(':') {
        let spec = &pattern[p + 1..];
        if let Some((lo, hi)) = spec.split_once('-')
            && lo.bytes().chain(hi.bytes()).all(|b| b.is_ascii_digit())
        {
            let num = |s: &str| if s.is_empty() { None } else { Some(s.parse::<u64>().unwrap_or(u64::MAX)) };
            let level = REFERENCE_FLEVEL as u64;
            if num(lo).unwrap_or(0) > level || num(hi).is_some_and(|h| h < level) {
                return DbLine::Inactive;
            }
            pattern = &pattern[..p];
        }
    }
    if pattern.is_empty() {
        return DbLine::Bad("empty pattern");
    }
    if pattern.len() > MAX_ADDR {
        return DbLine::Bad("pattern too long");
    }
    if matches!(kind, K_REGEX | K_ALLOW | K_ALLOW_REAL) && regex_builder(&format!("{pattern}/")).build().is_err() {
        return DbLine::Bad("regex not supported");
    }
    let mut out = Vec::with_capacity(pattern.len() + 2);
    out.push(kind);
    out.extend_from_slice(pattern.as_bytes());
    out.push(b'\n');
    DbLine::Entry(out)
}

// ---------------------------------------------------------------------------------------------
// Loaded database

/// The protected domains and allowed pairs of a signature database.
pub struct PhishDb {
    hosts: Vec<Vec<u8>>,
    pairs: Vec<Vec<u8>>,
    listed: Option<RegexSet>,
    allowed: Option<RegexSet>,
    allowed_real: Option<RegexSet>,
}

fn regex_set(patterns: &[String]) -> Option<RegexSet> {
    if patterns.is_empty() {
        return None;
    }
    let build = |ps: &[String]| {
        RegexSetBuilder::new(ps)
            .unicode(false)
            .dot_matches_new_line(true)
            .size_limit(REGEX_SIZE.saturating_mul(ps.len().max(1)))
            .dfa_size_limit(REGEX_SIZE * 8)
            .build()
    };
    // Entries were checked one by one at compile time; a damaged section only loses the
    // patterns that no longer compile.
    build(patterns).ok().or_else(|| {
        let good: Vec<String> = patterns.iter().filter(|p| regex_builder(p).build().is_ok()).cloned().collect();
        build(&good).ok()
    })
}

impl PhishDb {
    /// Read the database section (`None` when it holds no entry).
    pub fn from_section(sec: &[u8]) -> Option<PhishDb> {
        let (mut hosts, mut pairs, mut listed, mut allowed, mut allowed_real) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for line in sec.split(|&b| b == b'\n') {
            let Some((&kind, pat)) = line.split_first() else { continue };
            if pat.is_empty() || pat.len() > MAX_ADDR {
                continue;
            }
            match kind {
                K_HOST => hosts.push(pat.to_vec()),
                K_PAIR => pairs.push(pat.to_vec()),
                K_REGEX | K_ALLOW | K_ALLOW_REAL => {
                    let Ok(p) = std::str::from_utf8(pat) else { continue };
                    let p = format!("{p}/");
                    match kind {
                        K_REGEX => listed.push(p),
                        K_ALLOW => allowed.push(p),
                        _ => allowed_real.push(p),
                    }
                }
                _ => {}
            }
        }
        if hosts.is_empty() && listed.is_empty() {
            return None;
        }
        Some(PhishDb { hosts, pairs, listed: regex_set(&listed), allowed: regex_set(&allowed), allowed_real: regex_set(&allowed_real) })
    }

    pub fn counts(&self) -> (usize, usize) {
        let n = |s: &Option<RegexSet>| s.as_ref().map_or(0, RegexSet::len);
        (self.hosts.len() + n(&self.listed), self.pairs.len() + n(&self.allowed) + n(&self.allowed_real))
    }
}

// ---------------------------------------------------------------------------------------------
// Settings and findings

/// The optional checks; both off by default, as in ClamAV.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Report a shown `https://` address with a real address that is not, for every link.
    pub ssl: bool,
    /// Report a real address with `%00` in its host, for every link.
    pub cloak: bool,
}

/// One reported link.
#[derive(Clone, Debug)]
pub struct Finding {
    pub name: &'static str,
    /// The real address after clean-up.
    pub real: String,
    /// The shown address after clean-up.
    pub display: String,
}

/// Findings described in a result (all of them count).
pub const MAX_FINDINGS: usize = 32;
/// Findings kept per scanned file.
const MAX_KEPT: usize = 256;

// ---------------------------------------------------------------------------------------------
// Mail structure

/// Whether the scanner's object is a mail to check: detected as one, or starting with a mail
/// header while holding NUL bytes (raw UTF-16 text) that keep the file type check from saying so.
pub fn is_mail(kind: Kind, data: &[u8]) -> bool {
    if kind == Kind::Mail {
        return true;
    }
    const HEADERS: [&[u8]; 10] = [
        b"received:", b"return-path:", b"from:", b"from ", b"delivered-to:", b"mime-version:", b"message-id:",
        b"content-type:", b"subject:", b"x-mailer:",
    ];
    HEADERS.iter().any(|h| data.len() >= h.len() && data[..h.len()].eq_ignore_ascii_case(h)) && memchr::memchr(0, &data[..data.len().min(4096)]).is_some()
}

fn header<'h>(headers: &'h [(String, String)], name: &str) -> &'h str {
    headers.iter().find(|(k, _)| k == name).map_or("", |(_, v)| v.as_str())
}

fn decode(body: &[u8], cte: &str, max: usize) -> Vec<u8> {
    if cte.contains("base64") {
        crate::mime::decode_base64(body, max)
    } else if cte.contains("quoted-printable") {
        crate::mime::decode_quoted_printable(body, max)
    } else {
        body[..body.len().min(max)].to_vec()
    }
}

/// The parts of a multipart body, split at the first boundary parameter that yields any.
fn multipart_parts<'b>(content_type: &str, body: &'b [u8]) -> Option<Vec<&'b [u8]>> {
    for boundary in crate::mime::extract_boundaries(content_type) {
        let delim = format!("--{boundary}");
        let delim = delim.as_bytes();
        let mut parts = Vec::new();
        let mut pos = 0usize;
        let mut first = true;
        while let Some(rel) = memchr::memmem::find(&body[pos..], delim) {
            let hit = pos + rel;
            if !first {
                let mut part = &body[pos..hit];
                part = part.strip_suffix(b"\r\n").or_else(|| part.strip_suffix(b"\n")).unwrap_or(part);
                if !part.is_empty() {
                    parts.push(part);
                }
            }
            first = false;
            let after = hit + delim.len();
            if body.get(after..after + 2) == Some(b"--") {
                break;
            }
            match memchr::memchr(b'\n', &body[after..]) {
                Some(nl) => pos = after + nl + 1,
                None => break,
            }
        }
        if !parts.is_empty() {
            return Some(parts);
        }
    }
    None
}

impl PhishDb {
    /// Check the links in a mail (one the scanner found as a file of its own, not a mail part).
    pub fn check_mail(&self, data: &[u8], opts: Options, out: &mut Vec<Finding>) {
        self.walk(data, true, 0, opts, out);
    }

    fn walk(&self, data: &[u8], top: bool, depth: u32, opts: Options, out: &mut Vec<Finding>) {
        if depth > MAX_DEPTH {
            return;
        }
        let Some((hdr_end, body_start)) = crate::mime::find_header_end(data) else { return };
        let headers = crate::mime::parse_headers(&data[..hdr_end]);
        let content_type = header(&headers, "content-type");
        let cte = header(&headers, "content-transfer-encoding").to_ascii_lowercase();
        let ct = content_type.to_ascii_lowercase();
        let body = &data[body_start..];
        if ct.starts_with("multipart/")
            && let Some(parts) = multipart_parts(content_type, body)
        {
            for part in parts {
                self.walk(part, false, depth + 1, opts, out);
            }
            return;
        }
        // A plain `name` parameter (not `name*`) marks an attachment unless the part is inline.
        let named = content_type.split(';').skip(1).any(|p| {
            p.split_once('=').is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("name") && !v.trim().trim_matches('"').is_empty())
        });
        if ct.is_empty() || ct.starts_with("text/") {
            let disposition = header(&headers, "content-disposition");
            let disposition = disposition.split(';').next().unwrap_or("").trim();
            let inline = disposition.eq_ignore_ascii_case("inline");
            let body_text = if top { !named || inline } else if disposition.is_empty() { !named } else { inline };
            if body_text {
                let text = decode(body, &cte, MAX_TEXT_PART + 1);
                if text.len() <= MAX_TEXT_PART {
                    self.check_html(&text, opts, out);
                }
                return;
            }
        } else if ct.starts_with("message/rfc822") {
            if top || cte.contains("base64") || cte.contains("quoted-printable") {
                let inner = decode(body, &cte, usize::MAX);
                self.walk(&inner, true, depth + 1, opts, out);
            }
            return;
        }
        // An attachment that is itself a mail is checked as one.
        if crate::filetype::detect(&decode(body, &cte, 8192)) == Kind::Mail {
            let inner = decode(body, &cte, usize::MAX);
            self.walk(&inner, true, depth + 1, opts, out);
        }
    }

    fn check_html(&self, text: &[u8], opts: Options, out: &mut Vec<Finding>) {
        let wide = from_utf16(text);
        for p in links(wide.as_deref().unwrap_or(text)) {
            if let Some(f) = self.check_link(&p.real, &p.shown, p.image, opts) {
                // Past the cap, keep one finding per name with the latest last: what the verdict
                // needs (every distinct name, and the last finding in first-match mode).
                if out.len() >= MAX_KEPT
                    && let Some(i) = out.iter().position(|g| g.name == f.name)
                {
                    out.remove(i);
                }
                out.push(f);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Links in HTML

#[derive(Default)]
struct Open {
    real: Vec<u8>,
    /// `title` attribute: checked as a shown address of its own, before the text.
    title: Option<Vec<u8>>,
    text: Vec<u8>,
    images: Vec<Vec<u8>>,
    /// Text after a comment inside the link is not part of the shown address.
    closed: bool,
}

/// One link to check: real address, shown address, and whether the shown address comes from an
/// attribute (`title`, image or frame source: no SSL check for those).
struct Pair {
    real: Vec<u8>,
    shown: Vec<u8>,
    image: bool,
}

/// Longest link text kept (longer text is cut, as ClamAV's buffer does).
const MAX_TEXT: usize = 1023;

/// A tag at `t[i] == b'<'` (every `<` opens one): (lowercase name, closing, attribute bytes,
/// index after `>`).
fn tag(t: &[u8], i: usize) -> Option<(Vec<u8>, bool, &[u8], usize)> {
    let mut j = i + 1;
    let closing = t.get(j) == Some(&b'/');
    if closing {
        j += 1;
    }
    let start = j;
    while j < t.len() && !t[j].is_ascii_whitespace() && t[j] != b'>' && t[j] != b'/' {
        j += 1;
    }
    let name = t[start..j].to_ascii_lowercase();
    let attrs_start = j;
    let mut quote = 0u8;
    while j < t.len() {
        let b = t[j];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some((name, closing, &t[attrs_start..j], j + 1));
        }
        j += 1;
    }
    // An unterminated quote runs to the end: the rest is inside the tag.
    Some((name, closing, &t[attrs_start..], t.len()))
}

/// The value of attribute `name` (lowercase) in a tag's attribute bytes.
fn attr(a: &[u8], name: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0;
    while i < a.len() {
        while i < a.len() && (a[i].is_ascii_whitespace() || a[i] == b'/') {
            i += 1;
        }
        let ns = i;
        while i < a.len() && !a[i].is_ascii_whitespace() && a[i] != b'=' && a[i] != b'>' {
            i += 1;
        }
        let key = &a[ns..i];
        while i < a.len() && a[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value: &[u8] = b"";
        if a.get(i) == Some(&b'=') {
            i += 1;
            while i < a.len() && a[i].is_ascii_whitespace() {
                i += 1;
            }
            if let Some(&q) = a.get(i).filter(|&&q| q == b'"' || q == b'\'') {
                let vs = i + 1;
                let ve = memchr::memchr(q, &a[vs..]).map_or(a.len(), |p| vs + p);
                value = &a[vs..ve];
                i = ve + 1;
            } else {
                let vs = i;
                while i < a.len() && !a[i].is_ascii_whitespace() {
                    i += 1;
                }
                value = &a[vs..i];
            }
        }
        if key.eq_ignore_ascii_case(name) {
            let mut out = Vec::with_capacity(value.len());
            super::extract::decode_entities(&value[..value.len().min(MAX_ADDR)], &mut out);
            return Some(out);
        }
        if i == ns {
            i += 1;
        }
    }
    None
}

fn push_pair(out: &mut Vec<Pair>, real: &[u8], shown: Vec<u8>, image: bool) {
    if !real.is_empty() && out.len() < MAX_LINKS {
        out.push(Pair { real: real.to_vec(), shown, image });
    }
}

fn finish(link: Open, out: &mut Vec<Pair>) {
    if let Some(title) = link.title {
        push_pair(out, &link.real, title, true);
    }
    push_pair(out, &link.real, link.text, false);
    for src in link.images {
        push_pair(out, &link.real, src, true);
    }
}

/// UTF-16 text (by byte order mark, or by NUL bytes in every other position) as UTF-8.
fn from_utf16(t: &[u8]) -> Option<Vec<u8>> {
    let (le, skip) = match t {
        [0xff, 0xfe, ..] => (true, 2),
        [0xfe, 0xff, ..] => (false, 2),
        _ => {
            let head = &t[..t.len().min(512) & !1];
            let pairs = head.len() / 2;
            if pairs < 4 {
                return None;
            }
            let odd = head.chunks_exact(2).filter(|c| c[1] == 0 && c[0] != 0).count();
            let even = head.chunks_exact(2).filter(|c| c[0] == 0 && c[1] != 0).count();
            if odd * 4 >= pairs * 3 {
                (true, 0)
            } else if even * 4 >= pairs * 3 {
                (false, 0)
            } else {
                return None;
            }
        }
    };
    let units = t[skip..].chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) });
    Some(char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect::<String>().into_bytes())
}

/// The links of an HTML (or plain) text part: `<a href>` with its `title`, text and image / frame
/// sources, and those sources inside a `<form action>`. Script content is skipped.
fn links(t: &[u8]) -> Vec<Pair> {
    let mut out = Vec::new();
    let mut open: Option<Open> = None;
    let mut form: Option<Vec<u8>> = None;
    let mut i = 0;
    while i < t.len() && out.len() < MAX_LINKS {
        let b = t[i];
        if b == b'<' {
            if t[i..].starts_with(b"<!--") {
                i = memchr::memmem::find(&t[i + 4..], b"-->").map_or(t.len(), |p| i + 4 + p + 3);
                if let Some(o) = open.as_mut() {
                    o.closed = true;
                }
                continue;
            }
            if let Some((name, closing, attrs, end)) = tag(t, i) {
                i = end;
                match (name.as_slice(), closing) {
                    (b"a", false) => {
                        if let Some(o) = open.take() {
                            finish(o, &mut out);
                        }
                        open = Some(Open { real: attr(attrs, b"href").unwrap_or_default(), title: attr(attrs, b"title"), ..Open::default() });
                    }
                    (b"a", true) => {
                        if let Some(o) = open.take() {
                            finish(o, &mut out);
                        }
                    }
                    (b"img" | b"iframe", false) => {
                        if let Some(src) = attr(attrs, b"src") {
                            if let Some(o) = open.as_mut() {
                                o.images.push(src);
                            } else if let Some(action) = &form {
                                push_pair(&mut out, action, src, true);
                            }
                        }
                    }
                    (b"form", false) => form = attr(attrs, b"action"),
                    (b"form", true) => form = None,
                    (b"script", false) => {
                        i = find_ci(t, i, b"</script").unwrap_or(t.len());
                    }
                    _ => {}
                }
                continue;
            }
        }
        if let Some(o) = open.as_mut().filter(|o| !o.closed && o.text.len() < MAX_TEXT) {
            if b == b'&' && t[i..].len() >= 4 && (t[i + 1..i + 4].eq_ignore_ascii_case(b"lt;") || t[i + 1..i + 4].eq_ignore_ascii_case(b"gt;")) {
                o.text.push(if t[i + 1].eq_ignore_ascii_case(&b'l') { b'<' } else { b'>' });
                i += 4;
                continue;
            }
            o.text.push(b);
        }
        i += 1;
    }
    if let Some(o) = open.take() {
        finish(o, &mut out);
    }
    out
}

/// Position of `needle` (lowercase ASCII) in `t[from..]`, any case.
fn find_ci(t: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    t.get(from..)?.windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle)).map(|p| from + p)
}

// ---------------------------------------------------------------------------------------------
// Address clean-up

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn hexval(b: u8) -> Option<u8> {
    (b as char).to_digit(16).map(|d| d as u8)
}

/// Percent-decode `s[from..]`; an escape needs at least one byte after it. Decoded NUL bytes
/// and whitespace are dropped (`nul` tells whether a NUL was there). `gaps` follows `s`.
fn percent_decode(s: &mut Vec<u8>, gaps: &mut Vec<bool>, from: usize) -> bool {
    let mut nul = false;
    let (mut out, mut og) = (s[..from].to_vec(), gaps[..from].to_vec());
    let mut i = from;
    while i < s.len() {
        let mut b = s[i];
        let g = gaps[i];
        if b == b'%'
            && i + 3 < s.len()
            && let (Some(h), Some(l)) = (hexval(s[i + 1]), hexval(s[i + 2]))
        {
            b = h << 4 | l;
            i += 3;
        } else {
            i += 1;
        }
        if b == 0 {
            nul = true;
        } else if !is_space(b) {
            out.push(b);
            og.push(g);
        }
    }
    *s = out;
    *gaps = og;
    nul
}

struct Real {
    url: Vec<u8>,
    host: Vec<u8>,
    nul: bool,
}

/// End of the host part of `s[from..]`: the first of `stops`, or the end.
fn host_end(s: &[u8], from: usize, stops: &[u8]) -> usize {
    s[from..].iter().position(|b| stops.contains(b)).map_or(s.len(), |p| from + p)
}

fn after_at(host: &[u8]) -> &[u8] {
    memchr::memrchr(b'@', host).map_or(host, |p| &host[p + 1..])
}

fn clean_real(href: &[u8]) -> Option<Real> {
    let mut s: Vec<u8> = href.iter().copied().filter(|&b| !is_space(b) && b != b';').take(MAX_ADDR).collect();
    let Some(plen) = [&b"http://"[..], b"https://", b"ftp://"].iter().find(|p| s.starts_with(p)).map(|p| p.len()) else {
        return clean_real_bare(s);
    };
    s[plen..].make_ascii_lowercase();
    if plen < s.len() {
        let cut = host_end(&s, plen + 1, b"/?:\\");
        s.truncate(cut);
    }
    let mut gaps = vec![false; s.len()];
    let nul = percent_decode(&mut s, &mut gaps, plen);
    let host = after_at(&s[plen..host_end(&s, plen, b"/?:")]).to_vec();
    Some(Real { url: s, host, nul })
}

/// A real address without `http://`, `https://` or `ftp://` (`ssl-example.com/x`): checked only
/// when it looks like a host name. It is cut at the first `/ ? :` past a leading `word:` (so
/// `https:evil.com` stays whole, with host `https`), must not contain `@`, `=` or `..`, and its
/// last label must be a top-level domain as written (`EVIL.COM` and `evil.com.` are not checked).
fn clean_real_bare(mut s: Vec<u8>) -> Option<Real> {
    if s.contains(&b'@') || s.contains(&b'=') || memchr::memmem::find(&s, b"..").is_some() {
        return None;
    }
    let from = memchr::memchr(b':', &s).map_or(1, |c| c + 2).min(s.len());
    let cut = host_end(&s, from, b"/?:");
    s.truncate(cut);
    let dot = memchr::memrchr(b'.', &s)?;
    if !is_tld(&s[dot + 1..]) {
        return None;
    }
    s.make_ascii_lowercase();
    let mut gaps = vec![false; s.len()];
    let nul = percent_decode(&mut s, &mut gaps, 0);
    let host = s[..host_end(&s, 0, b":")].to_vec();
    Some(Real { url: s, host, nul })
}

struct Shown {
    url: Vec<u8>,
    host: Vec<u8>,
    /// `gaps[i]`: a removed character stood right before `host[i]` (a host boundary).
    gaps: Vec<bool>,
}

/// Length of a scheme prefix (`http:`, `https:`, `ftp:`, `mailto:`, any case) of a shown address.
fn shown_scheme(s: &[u8]) -> Option<usize> {
    [&b"https:"[..], b"http:", b"ftp:", b"mailto:"].iter().find(|p| s.len() >= p.len() && s[..p.len()].eq_ignore_ascii_case(p)).map(|p| p.len())
}

fn clean_shown(text: &[u8]) -> Option<Shown> {
    let mut s = Vec::with_capacity(text.len().min(MAX_ADDR));
    let mut gaps = Vec::with_capacity(s.capacity());
    let mut gap = false;
    for &b in text.iter().take(MAX_ADDR) {
        if is_space(b) || b == b';' || b == b'"' {
            gap = true;
        } else {
            s.push(b);
            gaps.push(gap);
            gap = false;
        }
    }
    let scheme = shown_scheme(&s);
    let start = match scheme {
        Some(p) => {
            let mut h = p;
            while s.get(h) == Some(&b'/') {
                h += 1;
            }
            h
        }
        None => 0,
    };
    let cut = if scheme.is_some() { host_end(&s, (start + 1).min(s.len()), b"/?\\:") } else { host_end(&s, 0, b"/?\\") };
    s.truncate(cut);
    gaps.truncate(cut);
    if let Some(p) = scheme {
        percent_decode(&mut s, &mut gaps, p);
    }
    let alnum_end = s.iter().rposition(|b| b.is_ascii_alphanumeric()).map_or(0, |p| p + 1);
    s.truncate(alnum_end.max(scheme.unwrap_or(0)));
    gaps.truncate(s.len());
    if scheme.is_none() {
        let lead = s.iter().position(|b| b.is_ascii_alphanumeric()).unwrap_or(s.len());
        s.drain(..lead);
        gaps.drain(..lead);
    }
    let from = scheme.unwrap_or(0);
    s[from..].make_ascii_lowercase();
    let (hs, he) = match scheme {
        Some(_) => {
            let he = host_end(&s, start.min(s.len()), b"/?:");
            let hs = memchr::memrchr(b'@', &s[start.min(he)..he]).map_or(start.min(he), |p| start + p + 1);
            (hs, he)
        }
        None => {
            if s.is_empty() || s.contains(&b'@') || s.contains(&b'=') || memchr::memmem::find(&s, b"..").is_some() {
                return None;
            }
            // Cut after the last label that is a top-level domain (`paypal.com.evil.example` ->
            // `paypal.com`); without one it is not an address.
            let mut end = None;
            let mut label_end = s.len();
            for (k, &b) in s.iter().enumerate().rev() {
                if b == b'.' {
                    if is_tld(&s[k + 1..label_end]) {
                        end = Some(label_end);
                        break;
                    }
                    label_end = k;
                }
            }
            let end = end?;
            s.truncate(end);
            gaps.truncate(end);
            (0, host_end(&s, 0, b":"))
        }
    };
    if s.len() <= from {
        return None;
    }
    Some(Shown { host: s[hs..he].to_vec(), gaps: gaps[hs..he].to_vec(), url: s })
}

// ---------------------------------------------------------------------------------------------
// Matching

/// The compared part of a host: its last two labels, three when the last label has two letters
/// (a country) and the second-to-last is a top-level domain itself (`paypal.co.uk`, not `bar.com.com`).
fn domain(host: &[u8]) -> &[u8] {
    let dots: Vec<usize> = host.iter().enumerate().filter(|(_, b)| **b == b'.').map(|(i, _)| i).collect();
    let n = dots.len();
    if n < 2 {
        return host;
    }
    let sld = &host[dots[n - 2] + 1..dots[n - 1]];
    let country = host.len() - dots[n - 1] - 1 == 2;
    let keep = if country && is_tld(sld) {
        if n >= 3 { dots[n - 3] } else { return host }
    } else {
        dots[n - 2]
    };
    &host[keep + 1..]
}

impl PhishDb {
    fn host_listed(&self, shown: &Shown) -> bool {
        let h = &shown.host;
        self.hosts.iter().any(|e| {
            h.ends_with(e) && {
                let at = h.len() - e.len();
                at == 0 || h[at - 1] == b'.' || shown.gaps[at]
            }
        })
    }

    fn pair_allowed(&self, real_host: &[u8], shown_host: &[u8]) -> bool {
        let mut t = Vec::with_capacity(real_host.len() + shown_host.len() + 1);
        t.extend_from_slice(real_host);
        t.push(b':');
        t.extend_from_slice(shown_host);
        self.pairs.iter().any(|e| t.ends_with(e) && (t.len() == e.len() || t[t.len() - e.len() - 1] == b'.'))
    }

    fn check_link(&self, real: &[u8], shown: &[u8], image: bool, opts: Options) -> Option<Finding> {
        if real.is_empty() || shown.is_empty() {
            return None;
        }
        let real = clean_real(real)?;
        let shown = clean_shown(shown)?;
        let mut pair = Vec::with_capacity(real.url.len() + shown.url.len() + 2);
        pair.extend_from_slice(&real.url);
        pair.push(b':');
        pair.extend_from_slice(&shown.url);
        pair.push(b'/');
        let mut real_slash = real.url.clone();
        real_slash.push(b'/');
        let hit = |set: &Option<RegexSet>, s: &[u8]| set.as_ref().is_some_and(|r| r.is_match(s));
        if hit(&self.allowed, &pair) || hit(&self.allowed_real, &real_slash) || self.pair_allowed(&real.host, &shown.host) {
            return None;
        }
        let listed = hit(&self.listed, &pair) || self.host_listed(&shown);
        // SSL: links only, not image sources; the optional check takes any `https:` prefix.
        let ssl_any = !image && opts.ssl && shown.url.starts_with(b"https:") && !real.url.starts_with(b"https:");
        let ssl = !image && shown.url.starts_with(b"https://") && !real.url.starts_with(b"https:");
        let name = if real.nul && (listed || opts.cloak) {
            CLOAKED_NULL
        } else if ssl_any || (ssl && listed) {
            SSL_SPOOF
        } else if listed && domain(&real.host) != domain(&shown.host) {
            SPOOFED
        } else {
            return None;
        };
        Some(Finding { name, real: String::from_utf8_lossy(&real.url).into_owned(), display: String::from_utf8_lossy(&shown.url).into_owned() })
    }
}

/// Fuzz entry: database lines and a mail checked against them.
pub fn fuzz_phish(data: &[u8]) {
    let split = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    let mut sec = Vec::new();
    for line in String::from_utf8_lossy(&data[..split]).lines().take(64) {
        for ext in ["pdb", "wdb"] {
            if let DbLine::Entry(e) = parse_line(ext, line) {
                sec.extend_from_slice(&e);
            }
        }
    }
    sec.extend_from_slice(b"Hexample.com\n");
    if let Some(db) = PhishDb::from_section(&sec) {
        let mut out = Vec::new();
        db.check_mail(data.get(split + 1..).unwrap_or(&[]), Options { ssl: true, cloak: true }, &mut out);
    }
}
