//! Offline extraction of destination URLs embedded in link wrappers (no network access).
//!
//! Two layers:
//! - [`DECODERS`]: wrappers with a known parameter or their own encoding (Safe Links,
//!   Proofpoint URL Defense v1/v2/v3, Google, Barracuda, Amazon SES, Facebook, LinkedIn,
//!   YouTube, Slack). Add a row to support another wrapper.
//! - A generic rule for every URL: a query parameter or path segment whose decoded value
//!   is an absolute http(s) URL, a parameter value that base64/base64url-decodes to one,
//!   and a raw `/http(s)://...` embedded in the path.
//!
//! Every decoded value is untrusted and capped at [`MAX_URL_LEN`] bytes.

use super::canon::{unescape_once, MAX_URL_LEN};

/// Most embedded URLs taken from one URL.
pub const MAX_INNER_PER_URL: usize = 8;
const MAX_PARAMS: usize = 256;

/// An embedded destination and the decoder that produced it.
#[derive(Debug, Clone)]
pub struct Inner {
    pub url: Vec<u8>,
    pub via: String,
}

#[derive(Clone, Copy)]
enum Method {
    /// Percent-encoded URL in one of these query parameters.
    Param(&'static [&'static str]),
    /// Proofpoint v1: percent-encoded `u`, then HTML entities.
    ProofpointV1,
    /// Proofpoint v2: `u` with `-` for `%` and `_` for `/`, then percent-decoding and HTML entities.
    ProofpointV2,
    /// Proofpoint v3: `/v3/__URL__;BASE64!!...`, `*` and `**X` replaced from the base64 token.
    ProofpointV3,
    /// Percent-encoded URL in the path segment after this prefix (Amazon SES `/L0/`).
    PathSegmentAfter(&'static str),
}

struct Decoder {
    name: &'static str,
    /// Host patterns: `example.com` exact, `*.example.com` any subdomain,
    /// `example.*` / `www.example.*` with a one- or two-label public suffix.
    hosts: &'static [&'static str],
    /// Raw path: exact, or a prefix when it ends with `*`.
    paths: &'static [&'static str],
    method: Method,
}

const PROOFPOINT_HOSTS: &[&str] = &["urldefense.proofpoint.com", "urldefense.com"];

static DECODERS: &[Decoder] = &[
    Decoder { name: "safelinks", hosts: &["*.safelinks.protection.outlook.com", "*.safelinks.protection.office365.us"], paths: &["*"], method: Method::Param(&["url"]) },
    Decoder { name: "proofpoint-v1", hosts: PROOFPOINT_HOSTS, paths: &["/v1/url"], method: Method::ProofpointV1 },
    Decoder { name: "proofpoint-v2", hosts: PROOFPOINT_HOSTS, paths: &["/v2/url"], method: Method::ProofpointV2 },
    Decoder { name: "proofpoint-v3", hosts: PROOFPOINT_HOSTS, paths: &["/v3/__*"], method: Method::ProofpointV3 },
    Decoder { name: "google", hosts: &["google.*", "www.google.*"], paths: &["/url"], method: Method::Param(&["q", "url"]) },
    Decoder { name: "barracuda", hosts: &["linkprotect.cudasvc.com"], paths: &["/url"], method: Method::Param(&["a"]) },
    Decoder { name: "aws-ses", hosts: &["*.awstrack.me"], paths: &["/L0/*"], method: Method::PathSegmentAfter("/L0/") },
    Decoder { name: "facebook", hosts: &["l.facebook.com", "lm.facebook.com"], paths: &["/l.php"], method: Method::Param(&["u"]) },
    Decoder { name: "linkedin", hosts: &["linkedin.com", "*.linkedin.com"], paths: &["/redir/redirect", "/safety/go"], method: Method::Param(&["url"]) },
    Decoder { name: "youtube", hosts: &["youtube.com", "*.youtube.com"], paths: &["/redirect"], method: Method::Param(&["q"]) },
    Decoder { name: "slack", hosts: &["slack-redir.net"], paths: &["/link"], method: Method::Param(&["url"]) },
];

/// The generic rule (not a known wrapper decoder) produced this embedded destination.
pub fn is_generic(via: &str) -> bool {
    via == "path" || via.starts_with("param:") || via.starts_with("base64:")
}

/// Names of the built-in wrapper decoders.
pub fn decoder_names() -> impl Iterator<Item = &'static str> {
    DECODERS.iter().map(|d| d.name)
}

fn host_matches(pat: &str, host: &str) -> bool {
    if let Some(suffix) = pat.strip_prefix('*') {
        return host.len() > suffix.len() && host.ends_with(suffix);
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        let Some(rest) = host.strip_prefix(prefix) else { return false };
        let labels: Vec<&str> = rest.split('.').collect();
        return (1..=2).contains(&labels.len()) && labels.iter().all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_lowercase()));
    }
    pat == host
}

fn path_matches(pat: &str, path: &[u8]) -> bool {
    match pat.strip_suffix('*') {
        Some(prefix) => path.starts_with(prefix.as_bytes()),
        None => path == pat.as_bytes(),
    }
}

/// Raw (not yet unescaped) components of a URL, enough to find embedded destinations.
struct RawUrl {
    /// Path and query exactly as given (after the authority).
    tail: Vec<u8>,
    path_len: usize,
}

impl RawUrl {
    fn parse(input: &[u8]) -> Option<RawUrl> {
        let start = input.iter().position(|&b| b > 0x20)?;
        let end = input.iter().rposition(|&b| b > 0x20)? + 1;
        let mut s: Vec<u8> = input[start..end].iter().copied().filter(|&b| !matches!(b, b'\t' | b'\r' | b'\n')).collect();
        if let Some(p) = s.iter().position(|&b| b == b'#') {
            s.truncate(p);
        }
        let after_scheme = match find(&s, b"://") {
            Some(p) if s[..p].iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) => p + 3,
            _ => 0,
        };
        let rest = &s[after_scheme..];
        let auth_end = rest.iter().position(|&b| matches!(b, b'/' | b'\\' | b'?')).unwrap_or(rest.len());
        let tail = rest[auth_end..].to_vec();
        let path_len = tail.iter().position(|&b| b == b'?').unwrap_or(tail.len());
        Some(RawUrl { tail, path_len })
    }

    fn path(&self) -> &[u8] {
        &self.tail[..self.path_len]
    }

    fn query(&self) -> &[u8] {
        self.tail.get(self.path_len + 1..).unwrap_or(&[])
    }

    /// Query parameters as raw (key, value) pairs; `&amp;` separators from HTML are tolerated.
    fn params(&self) -> Vec<(Vec<u8>, &[u8])> {
        let mut out = Vec::new();
        for kv in self.query().split(|&b| b == b'&').take(MAX_PARAMS) {
            let kv = kv.strip_prefix(b"amp;").unwrap_or(kv);
            let (k, v) = match kv.iter().position(|&b| b == b'=') {
                Some(p) => (&kv[..p], &kv[p + 1..]),
                None => (kv, &kv[kv.len()..]),
            };
            out.push((unescape_once(k), v));
        }
        out
    }

    fn param(&self, name: &str) -> Option<&[u8]> {
        self.params().into_iter().find(|(k, _)| k.as_slice() == name.as_bytes()).map(|(_, v)| v)
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(hay, needle)
}

fn is_absolute_http(v: &[u8]) -> bool {
    let lower = |n: usize| v.get(..n).map(|p| p.to_ascii_lowercase());
    lower(7).is_some_and(|p| p == b"http://") || lower(8).is_some_and(|p| p == b"https://")
}

/// Percent-decode up to three times until the value is an absolute http(s) URL.
fn decode_url_value(raw: &[u8]) -> Option<Vec<u8>> {
    let mut v = raw.to_vec();
    for _ in 0..3 {
        if is_absolute_http(&v) {
            return Some(v);
        }
        if !v.contains(&b'%') {
            break;
        }
        v = unescape_once(&v);
    }
    is_absolute_http(&v).then_some(v)
}

/// Replace the HTML entities Proofpoint's reference decoder undoes.
fn html_unescape(v: &[u8]) -> Vec<u8> {
    const ENTITIES: &[(&[u8], u8)] = &[(b"&amp;", b'&'), (b"&lt;", b'<'), (b"&gt;", b'>'), (b"&quot;", b'"'), (b"&#39;", b'\''), (b"&#x27;", b'\'')];
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    'outer: while i < v.len() {
        if v[i] == b'&' {
            for (ent, ch) in ENTITIES {
                if v[i..].starts_with(ent) {
                    out.push(*ch);
                    i += ent.len();
                    continue 'outer;
                }
            }
        }
        out.push(v[i]);
        i += 1;
    }
    out
}

/// Decode standard or URL-safe base64 (padding optional). `None` on any invalid input.
pub fn base64_decode(s: &[u8]) -> Option<Vec<u8>> {
    let s = s.strip_suffix(b"==").or_else(|| s.strip_suffix(b"=")).unwrap_or(s);
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// One base64 attempt on a parameter value that looks like base64 (16+ alphabet characters).
fn decode_base64_url(raw: &[u8]) -> Option<Vec<u8>> {
    let v = unescape_once(raw);
    if v.len() < 16 || v.len() > MAX_URL_LEN * 4 / 3 + 4 {
        return None;
    }
    let body = v.strip_suffix(b"==").or_else(|| v.strip_suffix(b"=")).unwrap_or(&v);
    if !body.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')) {
        return None;
    }
    let d = base64_decode(&v)?;
    (is_absolute_http(&d) && d.iter().all(|&b| b > 0x20 && b != 0x7f)).then_some(d)
}

/// Proofpoint v2: `-` stands for `%` and `_` for `/`.
fn proofpoint_v2(raw: &[u8]) -> Option<Vec<u8>> {
    let t: Vec<u8> = raw.iter().map(|&b| match b {
        b'-' => b'%',
        b'_' => b'/',
        b => b,
    }).collect();
    Some(html_unescape(&unescape_once(&t)))
}

/// Proofpoint v3: `/v3/__<url>__;<base64url of replaced characters>!!<signature>`.
/// `*` takes the next replaced character, `**X` a run of 2.. characters (`A`=2 ... `_`=65).
fn proofpoint_v3(tail: &[u8]) -> Option<Vec<u8>> {
    const RUN_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let body = tail.strip_prefix(b"/v3/__")?;
    let end = find(body, b"__;")?;
    let url = unescape_once(&body[..end]);
    let after = &body[end + 3..];
    let token = &after[..after.iter().position(|&b| b == b'!').unwrap_or(after.len())];
    let replaced: Vec<char> = if token.is_empty() {
        Vec::new()
    } else {
        String::from_utf8(base64_decode(token)?).ok()?.chars().collect()
    };
    let mut out = Vec::with_capacity(url.len() + replaced.len());
    let mut next = 0usize;
    let mut i = 0usize;
    while i < url.len() {
        if url[i] != b'*' {
            out.push(url[i]);
            i += 1;
            continue;
        }
        let run = if url.get(i + 1) == Some(&b'*') {
            let x = *url.get(i + 2)?;
            i += 3;
            RUN_ALPHABET.iter().position(|&c| c == x)? + 2
        } else {
            i += 1;
            1
        };
        let chunk = replaced.get(next..next + run)?;
        next += run;
        let mut buf = [0u8; 4];
        for c in chunk {
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
        }
        if out.len() > MAX_URL_LEN {
            return None;
        }
    }
    Some(out)
}

/// Embedded destinations of one URL. `host` is its canonical host.
pub fn extract(input: &[u8], host: &str) -> Vec<Inner> {
    let Some(raw) = RawUrl::parse(input) else { return Vec::new() };
    let mut out: Vec<Inner> = Vec::new();
    fn push(url: Option<Vec<u8>>, via: String, out: &mut Vec<Inner>) {
        let Some(url) = url else { return };
        if url.len() > MAX_URL_LEN || !is_absolute_http(&url) || out.len() >= MAX_INNER_PER_URL || out.iter().any(|i| i.url == url) {
            return;
        }
        out.push(Inner { url, via });
    }

    for d in DECODERS {
        if !d.hosts.iter().any(|p| host_matches(p, host)) || !d.paths.iter().any(|p| path_matches(p, raw.path())) {
            continue;
        }
        match d.method {
            Method::Param(names) => {
                for n in names {
                    if let Some(v) = raw.param(n) {
                        push(decode_url_value(v), format!("{}:{n}", d.name), &mut out);
                    }
                }
            }
            Method::ProofpointV1 => {
                push(raw.param("u").map(|v| html_unescape(&unescape_once(v))), d.name.to_string(), &mut out);
            }
            Method::ProofpointV2 => push(raw.param("u").and_then(proofpoint_v2), d.name.to_string(), &mut out),
            Method::ProofpointV3 => push(proofpoint_v3(&raw.tail), d.name.to_string(), &mut out),
            Method::PathSegmentAfter(prefix) => {
                let p = raw.path();
                if let Some(seg) = p.strip_prefix(prefix.as_bytes()) {
                    let seg = &seg[..seg.iter().position(|&b| b == b'/').unwrap_or(seg.len())];
                    push(decode_url_value(seg), d.name.to_string(), &mut out);
                }
            }
        }
    }

    // Generic rule: parameters, base64 parameters, encoded path segments, raw embedded URLs.
    for (k, v) in raw.params() {
        let key = String::from_utf8_lossy(&k).chars().take(64).collect::<String>();
        if let Some(u) = decode_url_value(v) {
            push(Some(u), format!("param:{key}"), &mut out);
        } else if let Some(u) = decode_base64_url(v) {
            push(Some(u), format!("base64:{key}"), &mut out);
        }
    }
    for seg in raw.path().split(|&b| b == b'/') {
        if seg.contains(&b'%') {
            push(decode_url_value(seg), "path".to_string(), &mut out);
        }
    }
    let lower = raw.tail.to_ascii_lowercase();
    for pat in [&b"/http://"[..], b"/https://"] {
        if let Some(p) = find(&lower[..raw.path_len], pat) {
            push(Some(raw.tail[p + 1..].to_vec()), "path".to_string(), &mut out);
        }
    }
    out
}
