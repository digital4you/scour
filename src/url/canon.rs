//! URL canonicalisation and lookup expressions following the Google Safe Browsing rules
//! (<https://developers.google.com/safe-browsing/v4/urls-hashing>).
//!
//! Works on raw bytes: the input is untrusted, may be any length up to [`MAX_URL_LEN`],
//! and may contain invalid UTF-8. Every step is linear in the input length.

use sha2::{Digest, Sha256};

/// Longest URL accepted for canonicalisation (input and decoded inner URLs alike).
pub const MAX_URL_LEN: usize = 8192;
const MAX_HOST_LEN: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonError {
    Empty,
    TooLong,
    NotHierarchical,
    NoHost,
    HostTooLong,
}

impl std::fmt::Display for CanonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CanonError::Empty => "empty URL",
            CanonError::TooLong => "URL exceeds 8192 bytes",
            CanonError::NotHierarchical => "not a hierarchical (http-style) URL",
            CanonError::NoHost => "URL has no host",
            CanonError::HostTooLong => "host exceeds 1024 bytes",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    Name,
    Ipv4,
    Ipv6,
}

/// A canonical URL. All string fields are percent-escaped ASCII.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Canonical {
    pub scheme: String,
    pub host: String,
    pub host_kind: HostKind,
    pub path: String,
    pub query: Option<String>,
}

impl Canonical {
    pub fn url(&self) -> String {
        let mut s = format!("{}://{}{}", self.scheme, self.host, self.path);
        if let Some(q) = &self.query {
            s.push('?');
            s.push_str(q);
        }
        s
    }

    pub fn is_ip(&self) -> bool {
        self.host_kind != HostKind::Name
    }
}

/// Which part of the path an expression carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// Exact path including the query string.
    Full,
    /// Exact path without the query string.
    Exact,
    /// A directory prefix of the path (`/`, `/a/`, ...).
    Prefix,
}

/// One host-suffix/path-prefix lookup expression.
#[derive(Debug, Clone)]
pub struct Expr {
    pub text: String,
    /// Host part is the URL's own host (not a parent domain).
    pub host_exact: bool,
    pub path: PathKind,
    /// Parent-domain check beyond the Safe Browsing five-label window (host entries only).
    pub extra: bool,
}

impl Expr {
    pub fn host_len(&self) -> usize {
        self.text.find('/').unwrap_or(self.text.len())
    }

    pub fn is_root(&self) -> bool {
        self.text.len() == self.host_len() + 1
    }
}

/// First 8 bytes of SHA-256 of an expression, as a big-endian integer.
pub fn hash_expr(text: &str) -> u64 {
    let d = Sha256::digest(text.as_bytes());
    u64::from_be_bytes(d[..8].try_into().expect("sha256 is 32 bytes"))
}

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode until no escapes remain, in one linear pass: whenever the output
/// ends in `%XX`, it is replaced by the decoded byte, which may complete another escape.
pub fn unescape_all(input: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    for &b in input {
        out.push(b);
        while out.len() >= 3 {
            let n = out.len();
            if out[n - 3] != b'%' {
                break;
            }
            let (Some(h), Some(l)) = (hexval(out[n - 2]), hexval(out[n - 1])) else { break };
            out.truncate(n - 3);
            out.push(h << 4 | l);
        }
    }
    out
}

/// Percent-decode once (`%XX` only; invalid escapes are kept literally).
pub fn unescape_once(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%'
            && i + 2 < input.len()
            && let (Some(h), Some(l)) = (hexval(input[i + 1]), hexval(input[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

/// Escape bytes <= 0x20, >= 0x7f, `#` and `%` with uppercase hex.
fn escape_into(out: &mut String, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in bytes {
        if b <= 0x20 || b >= 0x7f || b == b'#' || b == b'%' {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 15) as usize] as char);
        } else {
            out.push(b as char);
        }
    }
}

fn escape(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    escape_into(&mut s, bytes);
    s
}

fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

/// Input trimmed, without tabs and newlines, cut at `#`.
fn prepare(input: &[u8]) -> Result<Vec<u8>, CanonError> {
    if input.len() > MAX_URL_LEN {
        return Err(CanonError::TooLong);
    }
    let start = input.iter().position(|&b| b > 0x20).unwrap_or(input.len());
    let end = input.iter().rposition(|&b| b > 0x20).map_or(start, |p| p + 1);
    let mut raw: Vec<u8> = input[start..end].iter().copied().filter(|&b| !matches!(b, b'\t' | b'\r' | b'\n')).collect();
    if let Some(p) = raw.iter().position(|&b| b == b'#') {
        raw.truncate(p);
    }
    if raw.is_empty() {
        return Err(CanonError::Empty);
    }
    Ok(raw)
}

/// Split into scheme, authority and the rest (path and query).
fn split(s: &[u8]) -> Result<(String, &[u8], &[u8]), CanonError> {
    // Scheme: `name://` (or `name:` followed by slashes/backslashes for http/https).
    let mut scheme = "http".to_string();
    let mut rest: &[u8] = s;
    if s.first().is_some_and(|b| b.is_ascii_alphabetic())
        && let Some(colon) = s.iter().position(|&b| !is_scheme_char(b)).filter(|&p| s[p] == b':')
    {
        let name = String::from_utf8_lossy(&s[..colon]).to_ascii_lowercase();
        let after = &s[colon + 1..];
        let slashes = after.iter().take_while(|&&b| b == b'/' || b == b'\\').count();
        let special = matches!(name.as_str(), "http" | "https");
        if slashes >= 2 || (special && slashes >= 1) || (special && !after.is_empty()) {
            scheme = name;
            rest = &after[slashes..];
        } else if !after.first().is_some_and(|b| b.is_ascii_digit()) {
            // `mailto:x`, `javascript:...`; `host:port/...` falls through as schemeless.
            return Err(CanonError::NotHierarchical);
        }
    }

    let auth_end = rest.iter().position(|&b| matches!(b, b'/' | b'\\' | b'?')).unwrap_or(rest.len());
    Ok((scheme, &rest[..auth_end], &rest[auth_end..]))
}

/// Split an authority into user information, host and the rest (`:port`).
fn split_authority(authority: &[u8]) -> (Option<&[u8]>, &[u8], &[u8]) {
    let (userinfo, hostport) = match authority.iter().rposition(|&b| b == b'@') {
        Some(at) => (Some(&authority[..at]), &authority[at + 1..]),
        None => (None, authority),
    };
    let host_end = if hostport.first() == Some(&b'[') {
        hostport.iter().position(|&b| b == b']').map_or(hostport.len(), |p| p + 1)
    } else {
        hostport.iter().position(|&b| b == b':').unwrap_or(hostport.len())
    };
    (userinfo, &hostport[..host_end], &hostport[host_end..])
}

/// The authority of a URL as written, split like [`canonicalize`] does, for the heuristics.
#[derive(Debug, Clone, Default)]
pub struct Authority {
    /// User information (before the last `@`), percent-decoded.
    pub userinfo: Option<Vec<u8>>,
    /// Host as written, percent-decoded.
    pub host: Vec<u8>,
    /// Port digits after `:`, if any.
    pub port: Option<Vec<u8>>,
    /// Host part of the authority before percent-decoding.
    pub host_raw: Vec<u8>,
    /// The host part contained percent-escapes before decoding.
    pub escaped: bool,
}

pub fn authority(input: &[u8]) -> Option<Authority> {
    let raw = prepare(input).ok()?;
    let s = unescape_all(&raw);
    let (_, auth, _) = split(&s).ok()?;
    let (userinfo, host, rest) = split_authority(auth);
    let host_raw = split(&raw).ok().map(|(_, a, _)| a.iter().rposition(|&b| b == b'@').map_or(a, |p| &a[p + 1..]).to_vec()).unwrap_or_default();
    Some(Authority {
        userinfo: userinfo.map(<[u8]>::to_vec),
        host: host.to_vec(),
        port: rest.strip_prefix(b":").map(<[u8]>::to_vec),
        escaped: host_raw.windows(3).any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit()),
        host_raw,
    })
}

/// Canonicalise a URL. Inputs without a scheme are treated as `http`.
pub fn canonicalize(input: &[u8]) -> Result<Canonical, CanonError> {
    let raw = prepare(input)?;
    let s = unescape_all(&raw);
    let (scheme, authority, after_auth) = split(&s)?;
    let (path_raw, query_raw) = match after_auth.iter().position(|&b| b == b'?') {
        Some(q) => (&after_auth[..q], Some(&after_auth[q + 1..])),
        None => (after_auth, None),
    };
    let (_, host_raw, _) = split_authority(authority);
    let (host, host_kind) = canonical_host(host_raw)?;
    let path = canonical_path(path_raw);
    let query = query_raw.map(escape);
    Ok(Canonical { scheme, host, host_kind, path, query })
}

/// Canonicalise a host given as raw (already unescaped) bytes.
pub fn canonical_host(raw: &[u8]) -> Result<(String, HostKind), CanonError> {
    if raw.len() > MAX_HOST_LEN {
        return Err(CanonError::HostTooLong);
    }
    if raw.first() == Some(&b'[') {
        let inner = raw.strip_prefix(b"[").and_then(|r| r.strip_suffix(b"]"));
        if let Some(addr) = inner.and_then(|i| std::str::from_utf8(i).ok()).and_then(|s| s.parse::<std::net::Ipv6Addr>().ok()) {
            if let Some(v4) = addr.to_ipv4_mapped() {
                return Ok((v4.to_string(), HostKind::Ipv4));
            }
            return Ok((format!("[{addr}]"), HostKind::Ipv6));
        }
    }
    let mut host: Vec<u8> = Vec::with_capacity(raw.len());
    // Map the IDNA full-stop variants to '.' so they separate labels.
    let mapped;
    let src: &[u8] = match std::str::from_utf8(raw) {
        Ok(text) if !text.is_ascii() => {
            mapped = text.replace(['\u{3002}', '\u{ff0e}', '\u{ff61}'], ".");
            mapped.as_bytes()
        }
        _ => raw,
    };
    for &b in src {
        if b == b'.' && (host.is_empty() || host.last() == Some(&b'.')) {
            continue;
        }
        host.push(b.to_ascii_lowercase());
    }
    while host.last() == Some(&b'.') {
        host.pop();
    }
    if host.is_empty() {
        return Err(CanonError::NoHost);
    }
    if let Some(ip) = parse_ipv4(&host) {
        return Ok((format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]), HostKind::Ipv4));
    }
    if !host.is_ascii() {
        // UTS #46 mapping (case folding, NFC) and Punycode; undecodable hosts stay escaped.
        if let Some(ascii) = std::str::from_utf8(&host).ok().and_then(|h| idna::domain_to_ascii(h).ok()) {
            let ascii = ascii.trim_matches('.');
            if !ascii.is_empty() && ascii.len() <= MAX_HOST_LEN && !ascii.contains("..") {
                return Ok((escape(ascii.as_bytes()), HostKind::Name));
            }
        }
    }
    Ok((escape(&host), HostKind::Name))
}

fn parse_ipv4_part(p: &[u8]) -> Option<u64> {
    if p.is_empty() || p.len() > 34 {
        return None;
    }
    let (digits, radix) = if p.len() >= 2 && p[0] == b'0' && (p[1] | 0x20) == b'x' {
        (&p[2..], 16)
    } else if p.len() > 1 && p[0] == b'0' {
        (&p[1..], 8)
    } else {
        (p, 10)
    };
    let mut v: u64 = 0;
    for &b in digits {
        let d = (b as char).to_digit(radix)? as u64;
        v = v.checked_mul(radix as u64)?.checked_add(d)?;
        if v > u32::MAX as u64 {
            return None;
        }
    }
    Some(v)
}

/// Parse any legal IPv4 form (1-4 parts, decimal, octal `0..`, hex `0x..`).
pub fn parse_ipv4(host: &[u8]) -> Option<[u8; 4]> {
    let parts: Vec<&[u8]> = host.split(|&b| b == b'.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut nums = [0u64; 4];
    for (i, p) in parts.iter().enumerate() {
        nums[i] = parse_ipv4_part(p)?;
    }
    let n = parts.len();
    if nums[..n - 1].iter().any(|&v| v > 255) || nums[n - 1] >= 1u64 << (8 * (5 - n)) {
        return None;
    }
    let mut v = nums[n - 1];
    for (i, &part) in nums[..n - 1].iter().enumerate() {
        v |= part << (8 * (3 - i));
    }
    Some((v as u32).to_be_bytes())
}

/// Resolve `.`/`..`, collapse slashes, treat `\` as `/`, keep a trailing slash.
fn canonical_path(raw: &[u8]) -> String {
    let mut segs: Vec<&[u8]> = Vec::new();
    let mut dir = true;
    for seg in raw.split(|&b| b == b'/' || b == b'\\') {
        match seg {
            b"" => dir = true,
            b"." => dir = true,
            b".." => {
                segs.pop();
                dir = true;
            }
            s => {
                segs.push(s);
                dir = false;
            }
        }
    }
    let mut out = String::with_capacity(raw.len() + 1);
    for s in &segs {
        out.push('/');
        escape_into(&mut out, s);
    }
    if dir || segs.is_empty() {
        out.push('/');
    }
    out
}

/// Host strings to try: the exact host plus up to four suffixes from the last five labels
/// (none for IP hosts).
pub fn host_variants(c: &Canonical) -> Vec<String> {
    let mut v = vec![c.host.clone()];
    if c.is_ip() {
        return v;
    }
    let labels: Vec<&str> = c.host.split('.').collect();
    let n = labels.len();
    for k in (2..=n.min(5)).rev() {
        let s = labels[n - k..].join(".");
        if s != c.host {
            v.push(s);
        }
    }
    v
}

/// Path strings to try: full path with query, path without query, up to four prefixes.
pub fn path_variants(c: &Canonical) -> Vec<(String, PathKind)> {
    let mut v: Vec<(String, PathKind)> = Vec::with_capacity(6);
    if let Some(q) = &c.query {
        v.push((format!("{}?{q}", c.path), PathKind::Full));
    }
    v.push((c.path.clone(), PathKind::Exact));
    let mut prefix = String::from("/");
    let comps: Vec<&str> = c.path.split('/').filter(|s| !s.is_empty()).collect();
    let dirs = if c.path.ends_with('/') { comps.len() } else { comps.len().saturating_sub(1) };
    for i in 0..=dirs.min(3) {
        if i > 0 {
            prefix.push_str(comps[i - 1]);
            prefix.push('/');
        }
        if !v.iter().any(|(p, _)| *p == prefix) {
            v.push((prefix.clone(), PathKind::Prefix));
        }
    }
    v
}

/// All lookup expressions (at most 30), plus root expressions for parent domains
/// beyond the five-label window so host entries match every subdomain depth.
pub fn expressions(c: &Canonical) -> Vec<Expr> {
    let hosts = host_variants(c);
    let paths = path_variants(c);
    let mut out = Vec::with_capacity(hosts.len() * paths.len() + 4);
    for (hi, h) in hosts.iter().enumerate() {
        for (p, kind) in &paths {
            out.push(Expr { text: format!("{h}{p}"), host_exact: hi == 0, path: *kind, extra: false });
        }
    }
    if !c.is_ip() {
        let labels: Vec<&str> = c.host.split('.').collect();
        let n = labels.len();
        for k in (6..n).rev() {
            out.push(Expr { text: format!("{}/", labels[n - k..].join(".")), host_exact: false, path: PathKind::Prefix, extra: true });
        }
    }
    out
}
