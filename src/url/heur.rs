//! Offline URL heuristics: signals computed from a URL itself and from data in the URL
//! database (the Public Suffix List used at compile time and the popular domains), combined
//! into a score. A URL whose score reaches [`THRESHOLD`] is reported as *suspicious*.
//!
//! Every signal has a stable id, a weight and a one-line detail. The score of one URL (one
//! unwrapping level) is the sum of the weights of its distinct signals. Weights, the threshold
//! and the signal set were chosen by measuring each signal on legitimate hosts (Majestic Million
//! ranks beyond the popular-list cut-off, URLs in clean document corpora) and phishing hosts
//! (CERT Polska); see the README. Signals that fired as often on legitimate tail domains as on
//! phishing (one-edit typos of popular names, a popular brand as the whole name under another
//! suffix or as one word of it) were dropped. Signals that need the popular domains are
//! disabled when the database has none.

use super::build::{FnvMap, Psl};
use super::canon::{self, Canonical, HostKind};

/// Score at which a URL is reported as suspicious.
pub const THRESHOLD: u32 = 4;
/// Popular domains beyond this rank only exempt their own names; they are not compared with.
const TARGET_MAX_RANK: u32 = 10_000;
/// Shortest popular name a look-alike (digits, letter pairs) or confusable name is compared with.
const LOOKALIKE_MIN_LEN: usize = 5;
const CONFUSABLE_MIN_LEN: usize = 4;
/// Shortest popular name used as a brand in subdomain labels.
const BRAND_MIN_LEN: usize = 5;
/// Subdomain labels examined (the ones next to the registrable domain).
const MAX_SUB_LABELS: usize = 10;
/// Most signals of one kind reported for one URL.
const MAX_SAME: usize = 3;

/// One heuristic signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sig {
    IpPublic,
    IpPrivate,
    IpObfuscated,
    Userinfo,
    UserinfoHost,
    EncodedHost,
    Punycode,
    MixedScript,
    Confusable,
    Lookalike,
    PopularPrefix,
    BrandSubdomain,
    PrivateSuffix,
    Digits,
    LongHost,
    Hyphens,
    DeepSubdomains,
    Port,
    ExePath,
    Redirector,
    OpenRedirect,
}

impl Sig {
    pub const ALL: [Sig; 21] = [
        Sig::IpPublic, Sig::IpPrivate, Sig::IpObfuscated, Sig::Userinfo, Sig::UserinfoHost, Sig::EncodedHost, Sig::Punycode, Sig::MixedScript,
        Sig::Confusable, Sig::Lookalike, Sig::PopularPrefix, Sig::BrandSubdomain, Sig::PrivateSuffix, Sig::Digits, Sig::LongHost, Sig::Hyphens,
        Sig::DeepSubdomains, Sig::Port, Sig::ExePath, Sig::Redirector, Sig::OpenRedirect,
    ];

    /// Stable id, also the last part of the finding name `Url.Suspicious.ID`.
    pub fn id(self) -> &'static str {
        match self {
            Sig::IpPublic => "ip-public",
            Sig::IpPrivate => "ip-private",
            Sig::IpObfuscated => "ip-obfuscated",
            Sig::Userinfo => "userinfo",
            Sig::UserinfoHost => "userinfo-host",
            Sig::EncodedHost => "encoded-host",
            Sig::Punycode => "punycode",
            Sig::MixedScript => "mixed-script",
            Sig::Confusable => "confusable",
            Sig::Lookalike => "lookalike",
            Sig::PopularPrefix => "popular-prefix",
            Sig::BrandSubdomain => "brand-subdomain",
            Sig::PrivateSuffix => "private-suffix",
            Sig::Digits => "digits",
            Sig::LongHost => "long-host",
            Sig::Hyphens => "hyphens",
            Sig::DeepSubdomains => "deep-subdomains",
            Sig::Port => "port",
            Sig::ExePath => "exe-path",
            Sig::Redirector => "redirector",
            Sig::OpenRedirect => "open-redirect",
        }
    }

    /// Weight added to the score (`digits` and `long-host` add more in their upper tier).
    pub fn weight(self) -> u32 {
        match self {
            Sig::IpObfuscated | Sig::UserinfoHost | Sig::EncodedHost | Sig::Confusable | Sig::Lookalike | Sig::PopularPrefix => 4,
            Sig::MixedScript => 3,
            Sig::IpPublic | Sig::Userinfo | Sig::BrandSubdomain | Sig::PrivateSuffix | Sig::Digits | Sig::DeepSubdomains => 2,
            Sig::IpPrivate | Sig::Punycode | Sig::LongHost | Sig::Hyphens | Sig::Port | Sig::ExePath | Sig::Redirector | Sig::OpenRedirect => 1,
        }
    }

    /// One-line description.
    pub fn about(self) -> &'static str {
        match self {
            Sig::IpPublic => "the host is a public IP address instead of a name",
            Sig::IpPrivate => "the host is a private, loopback, link-local, documentation or other reserved IP address",
            Sig::IpObfuscated => "the IPv4 address is written in an unusual form (one decimal number, hex, octal, fewer than four parts, IPv4-mapped IPv6)",
            Sig::Userinfo => "the URL has a user name or password before the host (user@host)",
            Sig::UserinfoHost => "the user name looks like a host name, so the real host is easy to miss (bank.example@evil.test)",
            Sig::EncodedHost => "the host was written with percent-escapes, which the canonicaliser decoded",
            Sig::Punycode => "the host has internationalised (punycode) labels",
            Sig::MixedScript => "one label mixes letters of different scripts (Latin with Cyrillic, Greek or Armenian)",
            Sig::Confusable => "an internationalised label reads as a popular domain's name once look-alike letters are replaced",
            Sig::Lookalike => "the registrable domain is not popular but reads as a popular name once look-alike characters are replaced (0/o, 1/l, rn/m, vv/w)",
            Sig::PopularPrefix => "a popular domain is used as leading labels under a different registrable domain",
            Sig::BrandSubdomain => "a subdomain label (or a hyphen-separated part of one) is a popular name that does not own the registrable domain",
            Sig::PrivateSuffix => "the host is under a shared-hosting, dynamic DNS or site-builder suffix (Public Suffix List private section)",
            Sig::Digits => "the registrable name has 4 or more digits (weight 3 from 8 digits)",
            Sig::LongHost => "the host name has 40 or more characters (weight 2 from 50)",
            Sig::Hyphens => "the host has 4 or more hyphens",
            Sig::DeepSubdomains => "the host has 4 or more subdomain levels (not counting www)",
            Sig::Port => "the URL uses a non-standard port",
            Sig::ExePath => "the path ends in an executable or script file name",
            Sig::Redirector => "the URL is an opaque redirector or shortener; its destination is unknown offline",
            Sig::OpenRedirect => "a destination URL is embedded in a host that is not a known link wrapper (open-redirect style)",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Signal {
    pub sig: Sig,
    pub weight: u32,
    pub detail: String,
}

/// Heuristic result of one URL.
#[derive(Clone, Debug, Default)]
pub struct Assessment {
    pub signals: Vec<Signal>,
    pub score: u32,
    /// Registrable domain (public suffix plus one label), if the host is a name.
    pub registrable: Option<String>,
}

impl Assessment {
    pub fn suspicious(&self) -> bool {
        self.score >= THRESHOLD
    }

    /// Signal with the highest weight (the first of equal ones).
    pub fn main(&self) -> Option<&Signal> {
        let mut best: Option<&Signal> = None;
        for s in &self.signals {
            if best.is_none_or(|b| s.weight > b.weight) {
                best = Some(s);
            }
        }
        best
    }

    /// Signals, highest weight first.
    pub fn sorted(&self) -> Vec<&Signal> {
        let mut v: Vec<&Signal> = self.signals.iter().collect();
        v.sort_by_key(|s| std::cmp::Reverse(s.weight));
        v
    }

    /// `id (detail)` per signal, highest weight first.
    pub fn reasons(&self) -> String {
        self.sorted().iter().map(|s| format!("{} ({})", s.sig.id(), s.detail)).collect::<Vec<_>>().join("; ")
    }

    fn add(&mut self, sig: Sig, detail: String) {
        self.add_weighted(sig, sig.weight(), detail);
    }

    fn add_weighted(&mut self, sig: Sig, weight: u32, detail: String) {
        if self.signals.iter().filter(|s| s.sig == sig).count() < MAX_SAME {
            self.signals.push(Signal { sig, weight, detail });
        }
    }

    /// Score: per signal kind the highest weight, summed.
    fn finish(mut self) -> Assessment {
        let mut best = [0u32; Sig::ALL.len()];
        for s in &self.signals {
            let w = &mut best[s.sig as usize];
            *w = (*w).max(s.weight);
        }
        self.score = best.iter().sum();
        self
    }
}

/// A popular name (registrable domain without its public suffix).
struct Label {
    text: String,
    rank: u32,
    domain: String,
}

/// Public Suffix List and popular-domain index of a URL database.
pub struct Index {
    psl: Psl,
    /// Registrable domains (or listed public suffixes) of the popular domains -> best rank.
    popular: FnvMap<String, u32>,
    /// Names of the popular domains up to [`TARGET_MAX_RANK`], best rank first.
    labels: Vec<Label>,
    /// Name -> index into `labels`.
    by_label: FnvMap<String, u32>,
}

/// Look-alike skeleton of an ASCII name: digits and letter pairs read as the letters they
/// imitate (`paypa1` -> `paypal`, `rnicrosoft` -> `microsoft`).
fn skeleton(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let (c, n) = match (b[i], b.get(i + 1)) {
            (b'r', Some(b'n')) => ('m', 2),
            (b'v', Some(b'v')) => ('w', 2),
            (b'0', _) => ('o', 1),
            (b'1', _) => ('l', 1),
            (c, _) => (c as char, 1),
        };
        out.push(c);
        i += n;
    }
    out
}

impl Index {
    /// Build from the database's suffix rules and popular domains (rank order).
    pub fn new(psl: Psl, popular: &[&str]) -> Index {
        let mut idx = Index { psl, popular: FnvMap::default(), labels: Vec::new(), by_label: FnvMap::default() };
        idx.popular.reserve(popular.len());
        for (i, d) in popular.iter().enumerate() {
            let rank = i as u32 + 1;
            let full = idx.registrable(d).map(|(rd, _, private)| (rd, private));
            idx.popular.entry(full.map_or(*d, |f| f.0).to_string()).or_insert(rank);
            // Names come from domains under ICANN suffixes and from listed platform suffixes
            // (blogspot.com), not from tenants of platforms (someone.github.io).
            if rank > TARGET_MAX_RANK || full.is_some_and(|f| f.1) {
                continue;
            }
            let (sfx, _) = match full {
                Some((rd, false)) => (rd.len() - rd.find('.').map_or(rd.len(), |p| p + 1), false),
                _ => idx.psl.suffix(d, true),
            };
            if sfx == 0 || sfx >= d.len() {
                continue;
            }
            let head = &d[..d.len() - sfx - 1];
            let label = head.rsplit('.').next().unwrap_or(head);
            if label.starts_with("xn--") || label.len() < CONFUSABLE_MIN_LEN.min(LOOKALIKE_MIN_LEN).min(BRAND_MIN_LEN) || idx.by_label.contains_key(label) {
                continue;
            }
            let li = idx.labels.len() as u32;
            idx.by_label.insert(label.to_string(), li);
            idx.labels.push(Label { text: label.to_string(), rank, domain: format!("{label}.{}", &d[d.len() - sfx..]) });
        }
        idx
    }

    /// The database has popular domains (the signals that need them are enabled).
    pub fn has_popular(&self) -> bool {
        !self.popular.is_empty()
    }

    /// (registrable domain, its name, under a private suffix) of a canonical host name.
    pub fn registrable<'h>(&self, host: &'h str) -> Option<(&'h str, &'h str, bool)> {
        let (sfx, private) = self.psl.suffix(host, false);
        if sfx == 0 || sfx >= host.len() {
            return None;
        }
        let head = host.get(..host.len().checked_sub(sfx + 1)?)?;
        let start = head.rfind('.').map_or(0, |p| p + 1);
        Some((host.get(start..)?, head.get(start..)?, private))
    }

    /// The popular name `name` imitates: the name its look-alike skeleton spells (other than
    /// `name` itself unless `same` is set), at least `min_len` long.
    fn lookalike(&self, name: &str, min_len: usize, same: bool) -> Option<&Label> {
        let sk = skeleton(name);
        let l = &self.labels[*self.by_label.get(&sk)? as usize];
        ((same || sk != name) && l.text.len() >= min_len).then_some(l)
    }

    fn brand(&self, name: &str) -> Option<&Label> {
        let l = &self.labels[*self.by_label.get(name)? as usize];
        (l.text.len() >= BRAND_MIN_LEN).then_some(l)
    }
}

/// IPv4 address class for the IP signals: `None` for public addresses.
fn ipv4_class(o: [u8; 4]) -> Option<&'static str> {
    Some(match o {
        [10, ..] | [192, 168, ..] => "private",
        [172, b, ..] if (16..32).contains(&b) => "private",
        [100, b, ..] if (64..128).contains(&b) => "shared (carrier-grade NAT)",
        [127, ..] => "loopback",
        [169, 254, ..] => "link-local",
        [0, ..] => "unspecified",
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => "documentation",
        [198, b, ..] if b == 18 || b == 19 => "benchmarking",
        [a, ..] if (224..240).contains(&a) => "multicast",
        [a, ..] if a >= 240 => "reserved",
        _ => return None,
    })
}

fn ipv6_class(ip: std::net::Ipv6Addr) -> Option<&'static str> {
    let s = ip.segments();
    Some(match s[0] {
        _ if ip.is_loopback() => "loopback",
        _ if ip.is_unspecified() => "unspecified",
        x if x & 0xfe00 == 0xfc00 => "private (unique local)",
        x if x & 0xffc0 == 0xfe80 => "link-local",
        x if x & 0xff00 == 0xff00 => "multicast",
        0x2001 if s[1] == 0x0db8 => "documentation",
        _ => return None,
    })
}

/// How a raw IPv4 host deviates from dotted decimal, if it does.
fn ipv4_form(raw: &str) -> Option<&'static str> {
    let parts: Vec<&str> = raw.split('.').collect();
    if parts.iter().any(|p| p.len() > 1 && (p.starts_with("0x") || p.starts_with("0X"))) {
        return Some("hexadecimal");
    }
    if parts.iter().any(|p| p.len() > 1 && p.starts_with('0')) {
        return Some("octal");
    }
    match parts.len() {
        1 => Some("one decimal number"),
        2 | 3 => Some("fewer than four parts"),
        _ => None,
    }
}

const EXE_EXT: &[&str] = &[
    "exe", "scr", "msi", "msix", "appx", "bat", "cmd", "com", "pif", "cpl", "hta", "vbs", "vbe", "jse", "wsf", "wsh", "ps1", "psm1", "jar", "apk", "lnk", "iso", "img", "vhd", "vhdx", "dll", "reg",
];

/// Script of a letter for the mixed-script check.
fn script(c: char) -> Option<u8> {
    match c as u32 {
        0x61..=0x7a | 0x41..=0x5a | 0xc0..=0x24f | 0x1e00..=0x1eff => Some(0),
        0x370..=0x3ff | 0x1f00..=0x1fff => Some(1),
        0x400..=0x52f => Some(2),
        0x531..=0x58f => Some(3),
        _ => None,
    }
}

const SCRIPT_NAMES: [&str; 4] = ["Latin", "Greek", "Cyrillic", "Armenian"];

/// ASCII letter a character is easily mistaken for: Latin letters with diacritics and
/// look-alike Cyrillic, Greek and Armenian letters. Own table (lower case only: hosts are
/// case-folded before this runs).
fn confusable(c: char) -> Option<char> {
    if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
        return Some(c);
    }
    Some(match c {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' | 'ǎ' | 'ạ' | 'ả' | 'ɑ' | 'а' | 'α' => 'a',
        'ь' | 'Ь' => 'b',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' | 'с' | 'ϲ' => 'c',
        'ď' | 'đ' | 'ԁ' => 'd',
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' | 'ẹ' | 'ẻ' | 'ẽ' | 'е' | 'ё' | 'ε' => 'e',
        'ĝ' | 'ğ' | 'ġ' | 'ģ' | 'ɡ' => 'g',
        'ĥ' | 'ħ' | 'һ' | 'հ' => 'h',
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' | 'ǐ' | 'ị' | 'ỉ' | 'ɩ' | 'і' | 'ї' | 'ι' => 'i',
        'ĵ' | 'ј' => 'j',
        'ķ' | 'κ' | 'к' => 'k',
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' | 'ӏ' => 'l',
        'ñ' | 'ń' | 'ņ' | 'ň' | 'ո' | 'η' => 'n',
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' | 'ǒ' | 'ọ' | 'ỏ' | 'о' | 'ο' | 'օ' => 'o',
        'р' | 'ρ' => 'p',
        'ԛ' => 'q',
        'ŕ' | 'ŗ' | 'ř' => 'r',
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' | 'ѕ' => 's',
        'ţ' | 'ť' | 'ŧ' | 'ț' | 'τ' => 't',
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' | 'ǔ' | 'ụ' | 'ủ' | 'υ' | 'ս' => 'u',
        'ν' => 'v',
        'ŵ' | 'ԝ' | 'ω' => 'w',
        'х' | 'χ' => 'x',
        'ý' | 'ÿ' | 'ŷ' | 'ỳ' | 'ỹ' | 'у' | 'ү' => 'y',
        'ź' | 'ż' | 'ž' => 'z',
        _ => return None,
    })
}

/// Signals of one URL. `raw` is the URL as found, `c` its canonical form, `redirector` the
/// opaque redirector expression it falls under (with no embedded destination), `embedded`
/// the decoder that found a destination in it when no known wrapper decoder applied.
pub fn assess(idx: &Index, raw: &[u8], c: &Canonical, redirector: Option<&str>, embedded: Option<&str>) -> Assessment {
    let mut a = Assessment::default();
    let auth = canon::authority(raw);
    let host = c.host.as_str();

    // IP literals.
    match c.host_kind {
        HostKind::Ipv4 => {
            let o: Option<[u8; 4]> = host.parse::<std::net::Ipv4Addr>().ok().map(|ip| ip.octets());
            match o.and_then(ipv4_class) {
                Some(class) => a.add(Sig::IpPrivate, format!("{host} is {class}")),
                None => a.add(Sig::IpPublic, host.to_string()),
            }
            if let Some(au) = &auth {
                let written = String::from_utf8_lossy(&au.host).to_ascii_lowercase();
                if written.starts_with('[') {
                    a.add(Sig::IpObfuscated, format!("{} is IPv4-mapped IPv6 for {host}", super::display(&au.host)));
                } else if let Some(form) = ipv4_form(&written) {
                    a.add(Sig::IpObfuscated, format!("{} is {host} written as {form}", super::display(&au.host)));
                }
            }
        }
        HostKind::Ipv6 => match host.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>().ok().and_then(ipv6_class) {
            Some(class) => a.add(Sig::IpPrivate, format!("{host} is {class}")),
            None => a.add(Sig::IpPublic, host.to_string()),
        },
        HostKind::Name => {}
    }

    // Authority as written.
    if let Some(au) = &auth {
        if let Some(ui) = &au.userinfo {
            let user = ui.split(|&b| b == b':').next().unwrap_or(ui);
            let looks_like_host = canon::canonical_host(user)
                .ok()
                .is_some_and(|(h, k)| k != HostKind::Name || (h.contains('.') && h.rsplit('.').next().is_some_and(|t| idx.psl.is_known_tld(t))));
            if looks_like_host {
                a.add(Sig::UserinfoHost, format!("user name {} looks like a host; the host is {host}", super::display(user)));
            } else {
                a.add(Sig::Userinfo, format!("user name {}", super::display(user)));
            }
        }
        if let Some(p) = &au.port {
            let default: &[u8] = if c.scheme == "https" { b"443" } else { b"80" };
            let digits = p.iter().position(|&b| b != b'0').map_or(&p[p.len().saturating_sub(1)..], |i| &p[i..]);
            if !p.is_empty() && digits != default {
                a.add(Sig::Port, format!("port {}", super::display(p)));
            }
        }
        if au.escaped && c.host_kind == HostKind::Name {
            a.add(Sig::EncodedHost, format!("host written as {}", super::display(&au.host_raw)));
        }
    }

    if c.host_kind == HostKind::Name {
        host_signals(idx, host, &mut a);
    }

    // Path.
    let last = c.path.rsplit('/').next().unwrap_or("");
    if let Some((stem, ext)) = last.rsplit_once('.')
        && !stem.is_empty()
        && EXE_EXT.contains(&ext.to_ascii_lowercase().as_str())
    {
        a.add(Sig::ExePath, format!("file name {}", super::display(last.as_bytes())));
    }
    if let Some(r) = redirector {
        a.add(Sig::Redirector, format!("{r} (destination unknown)"));
    }
    if let Some(via) = embedded {
        a.add(Sig::OpenRedirect, format!("destination embedded via {via}"));
    }
    a.finish()
}

fn host_signals(idx: &Index, host: &str, a: &mut Assessment) {
    let labels: Vec<&str> = host.split('.').collect();

    // Internationalised labels.
    let mut idn: Vec<(&str, String)> = Vec::new();
    for l in &labels {
        let Some(enc) = l.strip_prefix("xn--") else { continue };
        let Some(u) = idna::punycode::decode_to_string(enc) else { continue };
        let mut seen = [false; 4];
        for ch in u.chars() {
            if let Some(s) = script(ch) {
                seen[s as usize] = true;
            }
        }
        let scripts: Vec<&str> = (0..4).filter(|&i| seen[i]).map(|i| SCRIPT_NAMES[i]).collect();
        if scripts.len() > 1 {
            a.add(Sig::MixedScript, format!("{u} ({l}) mixes {}", scripts.join(" and ")));
        }
        idn.push((l, u));
    }
    let puny = labels.iter().filter(|l| l.starts_with("xn--")).count();
    if puny > 0 {
        a.add(Sig::Punycode, format!("{puny} label(s)"));
    }

    let reg = idx.registrable(host);
    if let Some((rd, label, true)) = reg {
        a.add(Sig::PrivateSuffix, rd[label.len() + 1..].to_string());
    }
    a.registrable = reg.map(|r| r.0.to_string());
    // Signals about the form of the name do not apply to popular registrable domains.
    if reg.is_some_and(|(rd, _, _)| idx.popular.contains_key(rd)) {
        return;
    }
    if host.len() >= 40 {
        a.add_weighted(Sig::LongHost, if host.len() >= 50 { 2 } else { 1 }, format!("{} characters", host.len()));
    }
    let hyphens: usize = labels.iter().map(|l| l.strip_prefix("xn--").unwrap_or(l).bytes().filter(|&b| b == b'-').count()).sum();
    if hyphens >= 4 {
        a.add(Sig::Hyphens, format!("{hyphens} hyphens"));
    }
    let Some((rd, label, _)) = reg else { return };
    let digits = if label.starts_with("xn--") { 0 } else { label.bytes().filter(u8::is_ascii_digit).count() };
    if digits >= 4 {
        a.add_weighted(Sig::Digits, if digits >= 8 { 3 } else { 2 }, format!("{digits} digits in {label}"));
    }
    let sub: Vec<&str> = labels[..labels.len() - rd.split('.').count()].to_vec();
    let sub_depth = sub.iter().filter(|l| **l != "www").count();
    if sub_depth >= 4 {
        a.add(Sig::DeepSubdomains, format!("{sub_depth} subdomain levels"));
    }
    if !idx.has_popular() {
        return;
    }

    // Internationalised labels that read as a popular name.
    for (l, u) in &idn {
        let Some(m) = u.chars().map(confusable).collect::<Option<String>>() else { continue };
        if let Some(t) = idx.lookalike(&m, CONFUSABLE_MIN_LEN, true) {
            a.add(Sig::Confusable, format!("{u} ({l}) reads as {}, like {} (rank {})", t.text, t.domain, t.rank));
        }
    }
    // Look-alike characters in the registrable name.
    if !label.starts_with("xn--")
        && let Some(t) = idx.lookalike(label, LOOKALIKE_MIN_LEN, false)
    {
        a.add(Sig::Lookalike, format!("{rd} reads as {} (rank {})", t.domain, t.rank));
    }

    // Popular domains and names in the subdomain labels.
    let sub = &sub[sub.len().saturating_sub(MAX_SUB_LABELS)..];
    for i in 0..sub.len() {
        for j in i + 2..=sub.len() {
            let cand = sub[i..j].join(".");
            if let Some(rank) = idx.popular.get(&cand)
                && idx.registrable(&cand).is_some_and(|(r, _, _)| r == cand)
            {
                a.add(Sig::PopularPrefix, format!("{cand} (rank {rank}) in front of {rd}"));
            }
        }
    }
    // A name is not foreign to its own ICANN registrable domain (debian in pages.debian.net).
    let (isfx, _) = idx.psl.suffix(host, true);
    let owner = host.get(..host.len().saturating_sub(isfx + 1)).and_then(|h| h.rsplit('.').next()).unwrap_or("");
    for l in sub {
        for t in l.split('-') {
            if t == label || t == owner {
                continue;
            }
            if let Some(b) = idx.brand(t) {
                a.add(Sig::BrandSubdomain, format!("{t} is the name of {} (rank {}), the domain is {rd}", b.domain, b.rank));
            }
        }
    }
}
