//! HTML and script signals: shell objects and downloads in scripts and HTAs, eval over decoded
//! text, HTML smuggling (a large encoded literal turned into a Blob and saved from script), and
//! DDE formulas in CSV or text cells. One case-insensitive multi-pattern pass finds the markers;
//! the literal measurements run only when the markers make a signal possible.

use super::{first_word, Collector, Sig, COMMANDS};
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use std::sync::OnceLock;

/// Bytes of one object searched.
const MAX_SCAN: usize = 16 << 20;
/// Encoded characters (base64 run, or %XX / %uXXXX / \\xXX / \\uXXXX escapes) an eval chain needs.
const EVAL_RUN: usize = 2000;
const EVAL_ESCAPES: usize = 200;
const SMUGGLE_RUN: usize = 8192;
const MAX_DDE_CHECKS: usize = 64;

// marker groups
const SHELL_OBJ: u32 = 1;
const RUN: u32 = 1 << 1;
const SHELLEXECUTE: u32 = 1 << 2;
const IEX: u32 = 1 << 3;
const DOWNLOAD: u32 = 1 << 4;
const HTA: u32 = 1 << 5;
const EVAL: u32 = 1 << 6;
const DECODE: u32 = 1 << 7;
const BLOB: u32 = 1 << 8;
const SAVE: u32 = 1 << 9;
const SAVE_AS: u32 = 1 << 10;
const BYTES: u32 = 1 << 11;
const DDE: u32 = 1 << 12;
const GROUPS: usize = 13;

/// Marker, groups, and whether it must start a word (no identifier character before it).
/// WSH object names are matched in full (`MSXML2.XMLHTTP`, not `XMLHttpRequest`); a bare
/// `ActiveXObject` is not a shell (legacy pages create XMLHTTP objects with it).
const MARKERS: &[(&str, u32, bool)] = &[
    ("wscript.shell", SHELL_OBJ, false), ("shell.application", SHELL_OBJ, false),
    (".run", RUN, false), (".exec", RUN, false), ("shellexecute", SHELLEXECUTE, true),
    ("invoke-expression", IEX, true), ("iex(", IEX, true), ("iex (", IEX, true), ("| iex", IEX, false),
    ("msxml2.xmlhttp", DOWNLOAD, false), ("microsoft.xmlhttp", DOWNLOAD, false), ("msxml2.serverxmlhttp", DOWNLOAD, false),
    ("winhttp.winhttprequest", DOWNLOAD, false), ("adodb.stream", DOWNLOAD, false), ("net.webclient", DOWNLOAD, false),
    ("downloadstring(", DOWNLOAD, false), ("invoke-webrequest", DOWNLOAD, true), ("downloadfile(", DOWNLOAD, false),
    ("invoke-restmethod", DOWNLOAD, true), ("downloaddata(", DOWNLOAD, false),
    ("<hta:application", HTA, false),
    ("eval(", EVAL, true), ("eval (", EVAL, true), ("new function(", EVAL, false),
    ("unescape(", DECODE, true), ("atob(", DECODE | BYTES, true), ("fromcharcode", DECODE | BYTES, false), ("decodeuricomponent(", DECODE, true),
    ("new blob", BLOB, false), ("createobjecturl", SAVE, false), ("mssaveoropenblob", SAVE | SAVE_AS, false), ("mssaveblob", SAVE | SAVE_AS, false),
    (".download", SAVE_AS, false), ("uint8array", BYTES, false), ("charcodeat", BYTES, false),
    ("|'", DDE, false), ("|\"", DDE, false),
];

/// Groups whose markers a signal needs: every signal below needs a marker of one of them
/// ([`can_signal`] gives the exact rule), so an object without one is not searched further.
const NEEDED: u32 = SHELL_OBJ | IEX | DOWNLOAD | HTA | BLOB | DDE | EVAL | DECODE;

/// Whether markers of `groups` can give a signal: the script-exec, download, hta, Blob and DDE
/// rules each need a marker of their own group, the eval chain needs eval and a decoder.
fn can_signal(groups: u32) -> bool {
    groups & (SHELL_OBJ | IEX | DOWNLOAD | HTA | BLOB | DDE) != 0 || (groups & EVAL != 0 && groups & DECODE != 0)
}

/// Anchors of the markers in [`NEEDED`] groups (three bytes, two for the DDE markers; lower case,
/// letters compared case-folded) with their bucket in the candidate search. Every such marker
/// contains one (checked when the table is built). Anchors and buckets were chosen together to
/// give the fewest candidates on source code, documents and random data (about one position in
/// 2,000 of text, one in 20,000 of random bytes).
const ANCHORS: &[(&[u8], u8)] = &[
    (b"|'", 0), (b"|\"", 0),
    (b"ebc", 1), (b"omc", 1),
    (b"pon", 2), (b"vok", 2),
    (b"db.", 3), (b"pt.", 3), (b"tp.", 3),
    (b"eva", 4), (b"ew ", 4),
    (b"ppl", 5), (b"wnl", 5),
    (b"iex", 6), (b"mlh", 6),
    (b"ob(", 7), (b"pe(", 7),
];

/// The candidate search for [`ANCHORS`]: per anchor byte, the buckets whose anchors allow its low
/// and its high nibble there (both cases of a letter; any byte after a two-byte anchor), so a
/// position can start an anchor only where the three lookups share a bucket. This is the
/// "Teddy" packed search of Hyperscan, as described in the documentation of the `aho-corasick`
/// crate; 16 or 32 positions are tested at a time with SSSE3 or AVX2 byte shuffles.
struct Anchors {
    lo: [[u8; 16]; 3],
    hi: [[u8; 16]; 3],
    /// per anchor: the needed markers it was picked for, with its offset in each
    markers: Vec<Vec<(usize, usize)>>,
    /// per bucket: its anchors
    buckets: [Vec<usize>; 8],
}

impl Anchors {
    fn get() -> &'static Anchors {
        static A: OnceLock<Anchors> = OnceLock::new();
        A.get_or_init(|| {
            let mut a = Anchors { lo: [[0; 16]; 3], hi: [[0; 16]; 3], markers: vec![Vec::new(); ANCHORS.len()], buckets: Default::default() };
            for (k, &(anchor, bucket)) in ANCHORS.iter().enumerate() {
                a.buckets[bucket as usize].push(k);
                let bit = 1u8 << bucket;
                for j in 0..3 {
                    match anchor.get(j) {
                        Some(&c) => {
                            for v in [c, c.to_ascii_uppercase()] {
                                a.lo[j][(v & 15) as usize] |= bit;
                                a.hi[j][(v >> 4) as usize] |= bit;
                            }
                        }
                        None => {
                            for n in 0..16 {
                                a.lo[j][n] |= bit;
                                a.hi[j][n] |= bit;
                            }
                        }
                    }
                }
            }
            for (m, &(pat, groups, _)) in MARKERS.iter().enumerate() {
                if groups & NEEDED != 0 {
                    let (k, off) = ANCHORS
                        .iter()
                        .enumerate()
                        .find_map(|(k, &(anchor, _))| memchr::memmem::find(pat.as_bytes(), anchor).map(|o| (k, o)))
                        .expect("every needed marker contains an anchor");
                    a.markers[k].push((m, off));
                }
            }
            a
        })
    }

    /// The buckets whose anchors can start at `pos`, by the nibble tables (bytes past the end
    /// rule nothing out).
    fn buckets(&self, data: &[u8], pos: usize) -> u8 {
        (0..3).fold(0xFF, |m, j| match data.get(pos + j) {
            Some(&b) => m & self.lo[j][(b & 15) as usize] & self.hi[j][(b >> 4) as usize],
            None => m,
        })
    }

    /// Groups of the needed markers whose anchor starts at `pos`.
    fn verify(&self, data: &[u8], pos: usize) -> u32 {
        let mut groups = 0;
        let mut bits = self.buckets(data, pos);
        while bits != 0 {
            let bucket = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            for &k in &self.buckets[bucket] {
                let anchor = ANCHORS[k].0;
                if data.len() - pos < anchor.len() || !data[pos..pos + anchor.len()].eq_ignore_ascii_case(anchor) {
                    continue;
                }
                for &(m, off) in &self.markers[k] {
                    let (pat, g, _) = MARKERS[m];
                    if pos < off || data.len() - (pos - off) < pat.len() || !data[pos - off..pos - off + pat.len()].eq_ignore_ascii_case(pat.as_bytes()) {
                        continue;
                    }
                    // the two DDE bytes are common in binary data: they count where the formula rule holds
                    if g == DDE && dde_formula(data, pos - off).is_none() {
                        continue;
                    }
                    groups |= g;
                }
            }
        }
        groups
    }
}

/// Whether `data` holds the markers a signal needs ([`can_signal`]). Every occurrence of a
/// needed marker is found (overlapping ones too, without the word rules), so this holds whenever
/// the full search could give a signal; the common object without such a marker costs one pass
/// of nibble lookups instead of the full search.
fn may_signal(data: &[u8]) -> bool {
    let a = Anchors::get();
    let mut groups = 0u32;
    let mut check = |pos: usize| {
        groups |= a.verify(data, pos);
        can_signal(groups)
    };
    #[cfg(target_arch = "x86_64")]
    let start = {
        let (found, next) = if is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 is available on this CPU.
            unsafe { teddy_avx2(a, data, &mut check) }
        } else if is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 is available on this CPU.
            unsafe { teddy_ssse3(a, data, &mut check) }
        } else {
            (false, 0)
        };
        if found {
            return true;
        }
        next
    };
    #[cfg(not(target_arch = "x86_64"))]
    let start = 0;
    // the rest one position at a time (the same candidates)
    for i in start..data.len() {
        if a.buckets(data, i) != 0 && check(i) {
            return true;
        }
    }
    false
}

/// Candidates 16 positions at a time; returns whether `check` said so, and where the scalar search
/// goes on.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "ssse3")]
fn teddy_ssse3(a: &Anchors, data: &[u8], check: &mut dyn FnMut(usize) -> bool) -> (bool, usize) {
    use std::arch::x86_64::*;
    // SAFETY: each table is 16 bytes.
    let t = |x: &[u8; 16]| unsafe { _mm_loadu_si128(x.as_ptr().cast()) };
    let (lo, hi) = ([t(&a.lo[0]), t(&a.lo[1]), t(&a.lo[2])], [t(&a.hi[0]), t(&a.hi[1]), t(&a.hi[2])]);
    let nib = _mm_set1_epi8(0x0F);
    let mut i = 0;
    while i + 18 <= data.len() {
        let mut c = _mm_set1_epi8(-1);
        for j in 0..3 {
            // SAFETY: `i + j + 16 <= i + 18 <= data.len()`.
            let x = unsafe { _mm_loadu_si128(data.as_ptr().add(i + j).cast()) };
            let m = _mm_and_si128(_mm_shuffle_epi8(lo[j], _mm_and_si128(x, nib)), _mm_shuffle_epi8(hi[j], _mm_and_si128(_mm_srli_epi16(x, 4), nib)));
            c = _mm_and_si128(c, m);
        }
        let mut bits = !(_mm_movemask_epi8(_mm_cmpeq_epi8(c, _mm_setzero_si128())) as u32) & 0xFFFF;
        while bits != 0 {
            if check(i + bits.trailing_zeros() as usize) {
                return (true, i);
            }
            bits &= bits - 1;
        }
        i += 16;
    }
    (false, i)
}

/// [`teddy_ssse3`] 32 positions at a time.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn teddy_avx2(a: &Anchors, data: &[u8], check: &mut dyn FnMut(usize) -> bool) -> (bool, usize) {
    use std::arch::x86_64::*;
    // SAFETY: each table is 16 bytes.
    let t = |x: &[u8; 16]| _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(x.as_ptr().cast()) });
    let (lo, hi) = ([t(&a.lo[0]), t(&a.lo[1]), t(&a.lo[2])], [t(&a.hi[0]), t(&a.hi[1]), t(&a.hi[2])]);
    let nib = _mm256_set1_epi8(0x0F);
    let mut i = 0;
    while i + 34 <= data.len() {
        let mut c = _mm256_set1_epi8(-1);
        for j in 0..3 {
            // SAFETY: `i + j + 32 <= i + 34 <= data.len()`.
            let x = unsafe { _mm256_loadu_si256(data.as_ptr().add(i + j).cast()) };
            let m = _mm256_and_si256(_mm256_shuffle_epi8(lo[j], _mm256_and_si256(x, nib)), _mm256_shuffle_epi8(hi[j], _mm256_and_si256(_mm256_srli_epi16(x, 4), nib)));
            c = _mm256_and_si256(c, m);
        }
        let mut bits = !(_mm256_movemask_epi8(_mm256_cmpeq_epi8(c, _mm256_setzero_si256())) as u32);
        while bits != 0 {
            if check(i + bits.trailing_zeros() as usize) {
                return (true, i);
            }
            bits &= bits - 1;
        }
        i += 32;
    }
    (false, i)
}

fn markers() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| AhoCorasickBuilder::new().ascii_case_insensitive(true).build(MARKERS.iter().map(|m| m.0)).expect("static patterns"))
}

pub(super) fn inspect(c: &mut Collector, data: &[u8], d: usize) {
    let data = &data[..data.len().min(MAX_SCAN)];
    inspect_svg(c, data, d);
    inspect_obf_scripts(c, data, d);
    if !may_signal(data) {
        return;
    }
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut seen = 0u32;
    let mut first: [Option<&'static str>; GROUPS] = [None; GROUPS];
    let mut dde_at = Vec::new();
    for m in markers().find_iter(data) {
        let (pat, groups, word) = MARKERS[m.pattern().as_usize()];
        if word && m.start() > 0 && ident(data[m.start() - 1]) {
            continue;
        }
        if groups == RUN && data.get(m.end()).is_some_and(|&b| ident(b)) {
            continue;
        }
        if groups == DDE && dde_at.len() < MAX_DDE_CHECKS {
            dde_at.push(m.start());
        }
        seen |= groups;
        for (g, slot) in first.iter_mut().enumerate() {
            if groups & (1 << g) != 0 {
                slot.get_or_insert(pat);
            }
        }
    }
    if seen == 0 {
        return;
    }
    let get = |g: u32| first[g.trailing_zeros() as usize];
    let exec = match (get(SHELL_OBJ), get(RUN).or(get(SHELLEXECUTE))) {
        (Some(o), Some(r)) => Some(format!("{o} + {r}")),
        _ => get(IEX).map(str::to_string),
    };
    let download = get(DOWNLOAD);
    if let Some(e) = &exec {
        c.add_at(Sig::ScriptExec, e, d);
    }
    if let Some(w) = download {
        c.add_at(Sig::ScriptDownload, w, d);
    }
    if let (Some(e), Some(w)) = (&exec, download) {
        c.add_at(Sig::ScriptDownloadExec, &format!("{w} + {e}"), d);
    }
    if let Some(h) = get(HTA) {
        c.add_at(Sig::ScriptHta, h, d);
    }
    if let (Some(e), Some(dec)) = (get(EVAL), get(DECODE)) {
        let (run, escapes) = (longest_encoded_run(data), longest_escape_run(data));
        if run >= EVAL_RUN || escapes >= EVAL_ESCAPES {
            let what = if escapes >= EVAL_ESCAPES { format!("{escapes} escapes in a row") } else { format!("{run} encoded characters in a row") };
            c.add_at(Sig::ScriptEvalDecode, &format!("{e} + {dec}, {what}"), d);
            if let Some(x) = &exec {
                c.add_at(Sig::ScriptEvalExec, &format!("{e} + {x}"), d);
            }
        }
    }
    if let (Some(_), Some(s), Some(a)) = (get(BLOB), get(SAVE), get(SAVE_AS)) {
        c.add_at(Sig::HtmlBlobDownload, &format!("new Blob + {s} + {a}"), d);
        // smuggled payloads are most of the page
        let run = longest_encoded_run(data);
        if run >= SMUGGLE_RUN.max(data.len() / 3) {
            c.add_at(Sig::HtmlLargeLiteral, &format!("{run} of {} bytes encoded in a row", data.len()), d);
            if let Some(b) = get(BYTES) {
                c.add_at(Sig::HtmlSmuggling, &format!("{run}-character literal + {b} + Blob download"), d);
            }
        }
    }
    // HTML smuggling where the download attribute is obfuscated or padded with decoy HTML,
    // confirmed by an embedded base64 PE/ZIP/OLE2/ISO header alongside Blob + createObjectURL + byte decoder.
    if let (Some(_), Some(_), Some(b)) = (get(BLOB), get(SAVE), get(BYTES)) {
        if has_embedded_payload_b64(data) {
            c.add_at(Sig::HtmlSmuggling, &format!("embedded base64 executable/archive magic + {b} + Blob URL"), d);
        }
    }
    for at in dde_at {
        if let Some((cell, cmd)) = dde_formula(data, at) {
            c.add_at(Sig::DdeFormula, &cell, d);
            if let Some(w) = cmd {
                c.add_at(Sig::DdeCommand, &format!("{w} in DDE formula"), d);
            }
            break;
        }
    }
}

/// Longest run of consecutive %XX, %uXXXX, \\xXX or \\uXXXX escapes.
fn longest_escape_run(data: &[u8]) -> usize {
    let hex = |s: &[u8]| s.iter().all(u8::is_ascii_hexdigit);
    let (mut best, mut run, mut i) = (0usize, 0usize, 0usize);
    while i < data.len() {
        let step = match (data[i], data.get(i + 1).copied()) {
            (b'%', Some(b'u' | b'U')) if data.len() >= i + 6 && hex(&data[i + 2..i + 6]) => 6,
            (b'%', _) if data.len() >= i + 3 && hex(&data[i + 1..i + 3]) => 3,
            (b'\\', Some(b'x')) if data.len() >= i + 4 && hex(&data[i + 2..i + 4]) => 4,
            (b'\\', Some(b'u')) if data.len() >= i + 6 && hex(&data[i + 2..i + 6]) => 6,
            _ => 0,
        };
        if step > 0 {
            run += 1;
            best = best.max(run);
            i += step;
        } else {
            run = 0;
            i += 1;
        }
    }
    best
}

/// Longest run of base64 characters, or of byte-array numbers (digits, commas, blanks).
fn longest_encoded_run(data: &[u8]) -> usize {
    let (mut best, mut b64, mut arr, mut commas) = (0usize, 0usize, 0usize, 0usize);
    for &b in data {
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
            b64 += 1;
        } else {
            best = best.max(b64);
            b64 = 0;
        }
        if b.is_ascii_digit() || matches!(b, b',' | b' ' | b'\n' | b'\r' | b'\t') {
            arr += 1;
            commas += (b == b',') as usize;
        } else {
            if commas * 8 >= arr {
                best = best.max(arr);
            }
            arr = 0;
            commas = 0;
        }
    }
    if commas * 8 >= arr {
        best = best.max(arr);
    }
    best.max(b64)
}

/// A DDE cell around the `|'` or `|"` at `at`: `=PROGRAM|'ARGS'!CELL` starting a cell
/// (`=`, `+`, `-` or `@` after a line start, separator or quote). Returns the cell and the
/// command it names.
fn dde_formula(data: &[u8], at: usize) -> Option<(String, Option<&'static str>)> {
    let lo = at.saturating_sub(64);
    let mut s = at;
    while s > lo && (data[s - 1].is_ascii_alphanumeric() || b"._\\: -".contains(&data[s - 1])) {
        s -= 1;
    }
    if s == 0 || !matches!(data[s - 1], b'=' | b'+' | b'-' | b'@') || s == at {
        return None;
    }
    let op = s - 1;
    if op > 0 && !matches!(data[op - 1], b'\n' | b'\r' | b',' | b';' | b'\t' | b'"') {
        return None;
    }
    let quote = data[at + 1];
    let tail = &data[at + 2..data.len().min(at + 2 + 512)];
    let close = memchr::memchr(quote, tail)?;
    if tail.get(close + 1) != Some(&b'!') {
        return None;
    }
    let cell = &data[op..(at + 2 + close + 2).min(data.len())];
    let low = cell.to_ascii_lowercase();
    let cmd = first_word(&low, COMMANDS, false);
    Some((super::clip(&String::from_utf8_lossy(cell), 100), cmd))
}

/// True if `data` contains a base64-encoded executable, archive, or Office container magic.
fn has_embedded_payload_b64(data: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[b"TVqQAAMAAAAE", b"TVqQAAM", b"UEsDBBQ", b"UEsDBAo", b"0M8R4KGxGuEA", b"AAAABQ0QwMDE"];
    MAGICS.iter().any(|m| memchr::memmem::find(data, m).is_some())
}

/// Detect malicious SVG smuggling/script loaders (`<svg>` with `<script>`/`onload=` combined with
/// Blob URLs, base64 `data:application/` payloads, `<foreignObject>` script redirects, or large
/// decoded literals). Fast-exits in ~50 ns on non-SVG files.
fn inspect_svg(c: &mut Collector, data: &[u8], d: usize) {
    let head = &data[..data.len().min(4096)];
    let is_svg = head
        .windows(4)
        .any(|w| w.eq_ignore_ascii_case(b"<svg"));
    if !is_svg {
        return;
    }
    let low = data.to_ascii_lowercase();
    let has_script = memchr::memmem::find(&low, b"<script").is_some()
        || memchr::memmem::find(&low, b"onload=").is_some()
        || memchr::memmem::find(&low, b"onerror=").is_some();
    if !has_script {
        return;
    }
    let has_blob_url = memchr::memmem::find(&low, b"new blob").is_some()
        && memchr::memmem::find(&low, b"createobjecturl").is_some();
    let has_app_data_uri = memchr::memmem::find(&low, b"data:application/").is_some()
        && memchr::memmem::find(&low, b";base64,").is_some();
    let has_decode = memchr::memmem::find(&low, b"atob(").is_some()
        || memchr::memmem::find(&low, b"fromcharcode").is_some()
        || memchr::memmem::find(&low, b"eval(").is_some();
    let has_foreign_redir = memchr::memmem::find(&low, b"<foreignobject").is_some()
        && (memchr::memmem::find(&low, b"window.location").is_some()
            || memchr::memmem::find(&low, b"location.href").is_some()
            || has_decode);
    if has_blob_url {
        c.add_at(Sig::SvgScriptSmuggling, "SVG with script + Blob + createObjectURL", d);
    } else if has_app_data_uri {
        c.add_at(Sig::SvgScriptSmuggling, "SVG with script + base64 data:application/ payload", d);
    } else if has_decode {
        let run = longest_encoded_run(data);
        if run >= 1000 || has_embedded_payload_b64(data) {
            c.add_at(Sig::SvgScriptSmuggling, &format!("SVG with script + decoder + {run}-char encoded literal"), d);
        }
    } else if has_foreign_redir {
        c.add_at(Sig::SvgScriptSmuggling, "SVG with <foreignObject> + script redirect", d);
    } else if memchr::memmem::find(&low, b"<script").is_some() && memchr::memmem::find(&low, b";base64,").is_some() {
        let run = longest_encoded_run(data);
        if run >= 4096 {
            c.add_at(Sig::SvgScriptSmuggling, &format!("SVG with <script> + {run}-char base64 data URI"), d);
        }
    }
}

/// Maximum bytes inspected by obfuscated PowerShell / WSH (JScript/VBScript) heuristics.
const OBF_MAX_SCAN: usize = 2 << 20;

const OBF_WSCRIPT: u64 = 1 << 0;
const OBF_CREATEOBJ: u64 = 1 << 1;
const OBF_ACTIVEX: u64 = 1 << 2;
const OBF_WSH_AUX: u64 = 1 << 3;
const OBF_EXEC_GLOBAL: u64 = 1 << 4;
const OBF_VBS_EXEC: u64 = 1 << 5;
const OBF_VBS_CTX: u64 = 1 << 6;
const OBF_EVAL: u64 = 1 << 7;
const OBF_NEW_FUNC: u64 = 1 << 8;
const OBF_SPLIT: u64 = 1 << 9;
const OBF_REPLACE: u64 = 1 << 10;
const OBF_JOIN: u64 = 1 << 11;
const OBF_FROM_CC: u64 = 1 << 12;
const OBF_CHAR_CODE_AT: u64 = 1 << 13;
const OBF_STR_REV: u64 = 1 << 14;
const OBF_JS_REV: u64 = 1 << 15;
const OBF_CHR: u64 = 1 << 16;
const OBF_SHELL_CMD: u64 = 1 << 17;
const OBF_WSH_STEALTH: u64 = 1 << 18;
const OBF_PS_REFLECT: u64 = 1 << 19;
const OBF_PS_ADDTYPE: u64 = 1 << 20;
const OBF_PS_VALLOC: u64 = 1 << 21;
const OBF_PS_INJECT: u64 = 1 << 22;
const OBF_PS_AMSI_UTIL: u64 = 1 << 23;
const OBF_PS_AMSI_BUF: u64 = 1 << 24;
const OBF_PS_AMSI_PATCH: u64 = 1 << 25;
const OBF_PS_MPPREF: u64 = 1 << 26;
const OBF_PS_MPEXCL: u64 = 1 << 27;
const OBF_PS_B64_SYNTAX: u64 = 1 << 28;
const OBF_B64_CALL: u64 = 1 << 29;
const OBF_COMPRESS: u64 = 1 << 30;
const OBF_MEMSTREAM: u64 = 1 << 31;
const OBF_PS_EXEC: u64 = 1 << 32;
const OBF_PS_DL: u64 = 1 << 33;
const OBF_PS_BXOR: u64 = 1 << 34;
const OBF_PS_JOIN: u64 = 1 << 35;
const OBF_PS_CHAR: u64 = 1 << 36;
const OBF_PS_HIDDEN: u64 = 1 << 37;
const OBF_PS_BYPASS: u64 = 1 << 38;
const OBF_PS_NEWOBJ: u64 = 1 << 39;
const OBF_DOM_BUNDLE: u64 = 1 << 40;
const OBF_HTML_DOC: u64 = 1 << 41;
const OBF_HTA_APP: u64 = 1 << 42;
const OBF_PY_DEF: u64 = 1 << 43;
const OBF_PY_IMPORT: u64 = 1 << 44;
const OBF_PS_AES: u64 = 1 << 45;
const OBF_PS_STARTPROC: u64 = 1 << 46;

// Boundary flags for `OBF_PATTERNS`:
// 0 = substring, 1 = word_start, 2 = word_both, 3 = word_start + not preceded by `.`
const OBF_PATTERNS: &[(&str, u64, u8)] = &[
    // WSH / JS / VBS core
    ("wscript", OBF_WSCRIPT, 2),
    ("createobject", OBF_CREATEOBJ, 2),
    ("activexobject", OBF_ACTIVEX, 2),
    ("wscript.sleep", OBF_WSH_AUX | OBF_WSH_STEALTH, 1),
    ("wscript.arguments", OBF_WSH_AUX, 1),
    ("wscript.scriptfullname", OBF_WSH_AUX, 1),
    ("wscript.quit", OBF_WSH_AUX, 1),
    ("wscript.echo", OBF_WSH_AUX, 1),
    ("wscript.fullname", OBF_WSH_AUX, 1),
    ("wscript[", OBF_WSH_AUX, 1),
    ("executeglobal", OBF_EXEC_GLOBAL, 2),
    ("execute(", OBF_VBS_EXEC, 3),
    ("on error resume next", OBF_VBS_CTX, 1),
    ("end function", OBF_VBS_CTX, 1),
    ("end sub", OBF_VBS_CTX, 1),
    ("dim ", OBF_VBS_CTX, 1),
    ("eval(", OBF_EVAL, 3),
    ("eval (", OBF_EVAL, 3),
    ("new function(", OBF_NEW_FUNC, 1),
    ("split(", OBF_SPLIT, 1),
    ("replace(", OBF_REPLACE, 1),
    (".join(", OBF_JOIN, 0),
    ("join(", OBF_JOIN, 1),
    ("fromcharcode", OBF_FROM_CC, 0),
    ("charcodeat", OBF_CHAR_CODE_AT, 0),
    ("strreverse", OBF_STR_REV, 1),
    (".reverse()", OBF_JS_REV, 0),
    ("chr(", OBF_CHR, 3),
    ("chrw(", OBF_CHR, 3),
    ("powershell", OBF_SHELL_CMD, 1),
    ("cmd.exe", OBF_SHELL_CMD, 1),
    ("mshta", OBF_SHELL_CMD, 1),
    ("regwrite", OBF_SHELL_CMD, 1),
    ("adodb.stream", OBF_SHELL_CMD, 0),
    ("xmlhttp", OBF_SHELL_CMD, 0),
    ("winhttprequest", OBF_SHELL_CMD, 0),
    ("expandenvironmentstrings", OBF_WSH_STEALTH, 1),
    ("http://", OBF_WSH_STEALTH, 0),
    ("https://", OBF_WSH_STEALTH, 0),
    // PowerShell reflective / AMSI / Defender / compressed / obfuscated
    ("reflection.assembly]::load", OBF_PS_REFLECT, 0),
    ("add-type", OBF_PS_ADDTYPE, 1),
    ("virtualalloc", OBF_PS_VALLOC, 1),
    ("createthread", OBF_PS_INJECT, 1),
    ("marshal::copy", OBF_PS_INJECT | OBF_PS_AMSI_PATCH, 0),
    ("rtlmovememory", OBF_PS_INJECT, 1),
    ("getdelegateforfunctionpointer", OBF_PS_INJECT, 1),
    ("dllimport", OBF_PS_INJECT, 1),
    ("amsiinitfailed", OBF_PS_AMSI_UTIL | OBF_PS_AMSI_PATCH, 0),
    ("amsiutils", OBF_PS_AMSI_UTIL, 0),
    ("amsiscanbuffer", OBF_PS_AMSI_BUF, 0),
    ("getfield", OBF_PS_AMSI_PATCH, 1),
    ("nonpublic", OBF_PS_AMSI_PATCH, 1),
    ("virtualprotect", OBF_PS_AMSI_PATCH, 1),
    ("getprocaddress", OBF_PS_AMSI_PATCH, 1),
    ("add-mppreference", OBF_PS_MPPREF, 1),
    ("set-mppreference", OBF_PS_MPPREF, 1),
    ("-exclusionpath", OBF_PS_MPEXCL, 0),
    ("-exclusionextension", OBF_PS_MPEXCL, 0),
    ("-exclusionprocess", OBF_PS_MPEXCL, 0),
    ("-disablerealtimemonitoring", OBF_PS_MPEXCL, 0),
    ("-disableioavprotection", OBF_PS_MPEXCL, 0),
    ("-disablebehaviormonitoring", OBF_PS_MPEXCL, 0),
    ("::frombase64string", OBF_PS_B64_SYNTAX | OBF_B64_CALL, 0),
    ("frombase64string", OBF_B64_CALL, 0),
    ("gzipstream", OBF_COMPRESS, 0),
    ("deflatestream", OBF_COMPRESS, 0),
    ("io.compression", OBF_COMPRESS, 0),
    ("memorystream", OBF_MEMSTREAM, 0),
    ("streamreader", OBF_MEMSTREAM, 0),
    ("invoke-expression", OBF_PS_EXEC, 1),
    ("iex(", OBF_PS_EXEC, 3),
    ("iex ", OBF_PS_EXEC, 3),
    ("| iex", OBF_PS_EXEC, 0),
    ("|iex", OBF_PS_EXEC, 0),
    ("downloadstring", OBF_PS_DL, 0),
    ("downloaddata", OBF_PS_DL, 0),
    ("downloadfile", OBF_PS_DL, 0),
    ("invoke-webrequest", OBF_PS_DL, 1),
    ("invoke-restmethod", OBF_PS_DL, 1),
    ("net.webclient", OBF_PS_DL, 0),
    ("start-bitstransfer", OBF_PS_DL, 1),
    ("-bxor", OBF_PS_BXOR, 0),
    ("-join", OBF_PS_JOIN, 0),
    ("[char]", OBF_PS_CHAR, 0),
    ("[byte]", OBF_PS_CHAR, 0),
    ("-split", OBF_PS_CHAR, 0),
    ("windowstyle hidden", OBF_PS_HIDDEN | OBF_WSH_STEALTH, 0),
    ("-w hidden", OBF_PS_HIDDEN | OBF_WSH_STEALTH, 0),
    ("executionpolicy bypass", OBF_PS_BYPASS | OBF_WSH_STEALTH, 0),
    ("-ep bypass", OBF_PS_BYPASS | OBF_WSH_STEALTH, 0),
    ("new-object", OBF_PS_NEWOBJ, 1),
    ("aesmanaged", OBF_PS_AES, 0),
    ("rijndaelmanaged", OBF_PS_AES, 0),
    ("createdecryptor", OBF_PS_AES, 0),
    ("security.cryptography.aes", OBF_PS_AES, 0),
    ("start-process", OBF_PS_STARTPROC, 1),
    ("createnowindow", OBF_PS_HIDDEN, 0),
    // Large benign browser JS bundle markers (guards against IE XHR polyfills in web libraries)
    ("addeventlistener", OBF_DOM_BUNDLE, 1),
    ("queryselectorall", OBF_DOM_BUNDLE, 1),
    ("getelementsbytagname", OBF_DOM_BUNDLE, 1),
    // HTML document / HTA / Python context guards
    ("<!doctype", OBF_HTML_DOC, 0),
    ("<html", OBF_HTML_DOC, 0),
    ("<hta:application", OBF_HTA_APP, 0),
    ("\ndef ", OBF_PY_DEF, 0),
    ("\nimport ", OBF_PY_IMPORT, 0),
    ("\nfrom ", OBF_PY_IMPORT, 0),
];

fn obf_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(OBF_PATTERNS.iter().map(|p| p.0))
            .expect("static obf patterns")
    })
}

/// Fast text-likeness filter: rejects binary firmware, kernel modules, compressed blobs, and
/// font streams that ClamAV's 1 KiB `TextClass::Utf16` typing routes to `Kind::Text`.
/// Accepts ASCII, UTF-8, and UTF-16LE/BE scripts (including scripts with large base64/hex literals).
pub(super) fn looks_like_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let mut total = 0usize;
    let mut nuls = 0usize;
    let mut ctrl = 0usize;
    let mut ascii_print = 0usize;
    let mut nul_even = 0usize;
    let mut nul_odd = 0usize;
    let mut ascii_even = 0usize;
    let mut ascii_odd = 0usize;

    let mut sample = |chunk: &[u8]| {
        for (i, &b) in chunk.iter().enumerate() {
            total += 1;
            let is_print = (0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r');
            if b == 0 {
                nuls += 1;
                if i & 1 == 0 { nul_even += 1; } else { nul_odd += 1; }
            } else if b < 0x09 || (0x0e..=0x1f).contains(&b) {
                ctrl += 1;
            }
            if is_print {
                ascii_print += 1;
                if i & 1 == 0 { ascii_even += 1; } else { ascii_odd += 1; }
            }
        }
    };

    if data.len() <= 2048 {
        sample(data);
    } else {
        for pct in [0usize, 25, 50, 75] {
            let off = (data.len() - 512) * pct / 100;
            sample(&data[off..off + 512]);
        }
    }
    if total == 0 {
        return false;
    }
    // Genuine UTF-16LE or UTF-16BE text (at least 1/3 of bytes are NULs on one parity and
    // at least 1/3 are ASCII printable on the opposite parity).
    if (nul_odd * 3 >= total && ascii_even * 3 >= total)
        || (nul_even * 3 >= total && ascii_odd * 3 >= total)
    {
        return true;
    }
    // Genuine ASCII/UTF-8 text (including non-ASCII UTF-8 / Unicode-padded scripts):
    // < 2% NULs and < 2% non-whitespace control bytes (compressed/binary streams average ~11%).
    nuls * 50 <= total && ctrl * 50 <= total
}

/// Detect obfuscated PowerShell loaders/bypasses and WSH (JScript/VBScript) droppers.
/// For padded scripts larger than `OBF_MAX_SCAN` (2 MiB), inspects BOTH head (1 MiB) and
/// tail (1 MiB) so junk/comment-padding cannot push payloads past the scan cap.
fn inspect_obf_scripts(c: &mut Collector, full: &[u8], d: usize) {
    if full.len() < 32 {
        return;
    }
    let mut slices: [&[u8]; 2] = [&[], &[]];
    let mut n_slices = 0usize;
    if full.len() <= OBF_MAX_SCAN {
        if looks_like_text(full) {
            slices[0] = full;
            n_slices = 1;
        }
    } else {
        let half = OBF_MAX_SCAN / 2;
        if looks_like_text(&full[..half]) {
            slices[n_slices] = &full[..half];
            n_slices += 1;
        }
        if looks_like_text(&full[full.len() - half..]) {
            slices[n_slices] = &full[full.len() - half..];
            n_slices += 1;
        }
    }
    if n_slices == 0 {
        return;
    }
    let windows = &slices[..n_slices];
    let ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut seen = 0u64;
    for &win in windows {
        for m in obf_ac().find_iter(win) {
            let (_, bits, mode) = OBF_PATTERNS[m.pattern().as_usize()];
            if mode >= 1 && m.start() > 0 && ident(win[m.start() - 1]) {
                continue;
            }
            if mode == 2 && win.get(m.end()).is_some_and(|&b| ident(b)) {
                continue;
            }
            if mode == 3 && m.start() > 0 && win[m.start() - 1] == b'.' {
                continue;
            }
            seen |= bits;
        }
    }
    if seen == 0 {
        return;
    }
    let has = |bits: u64| seen & bits != 0;

    // 1. PowerShell reflective .NET assembly load or WinAPI shellcode injection
    if has(OBF_PS_REFLECT) {
        c.add_at(Sig::PsReflectiveLoad, "[Reflection.Assembly]::Load in-memory loader", d);
    } else if has(OBF_PS_ADDTYPE) && has(OBF_PS_VALLOC) && has(OBF_PS_INJECT) {
        c.add_at(Sig::PsReflectiveLoad, "Add-Type + VirtualAlloc + shellcode execution API", d);
    }

    // 2. PowerShell AMSI bypass or Windows Defender exclusion/disable tampering
    if has(OBF_PS_AMSI_UTIL) && has(OBF_PS_AMSI_PATCH) {
        c.add_at(Sig::PsAmsiBypass, "AMSI reflection/memory bypass (AmsiUtils/amsiInitFailed)", d);
    } else if has(OBF_PS_AMSI_BUF) && (has(OBF_PS_AMSI_PATCH) || has(OBF_PS_ADDTYPE)) {
        c.add_at(Sig::PsAmsiBypass, "AmsiScanBuffer memory patching", d);
    } else if has(OBF_PS_MPPREF) && has(OBF_PS_MPEXCL) {
        c.add_at(Sig::PsAmsiBypass, "Add/Set-MpPreference Defender exclusion or disable", d);
    }

    // Lazily computed secondary obfuscation counters across head/tail windows
    let mut b64_cache: Option<bool> = None;
    let mut has_b64 = || -> bool {
        *b64_cache.get_or_insert_with(|| windows.iter().any(|w| has_b64_run(w, 400)))
    };
    let any_bt = |lim: usize| windows.iter().any(|w| count_ps_backticks(w, lim) >= lim);
    let any_cat = |lim: usize| windows.iter().any(|w| count_concat_joins(w, lim) >= lim);
    let any_chr = |lim: usize| windows.iter().any(|w| count_chr_calls(w, lim) >= lim);
    let any_hex = |lim: usize| windows.iter().any(|w| count_hex_escapes(w, lim) >= lim);

    // 3. PowerShell base64 + GzipStream/DeflateStream or AES/Rijndael encrypted payload loader
    if has(OBF_B64_CALL) && has(OBF_COMPRESS) {
        let ps_ctx = has(OBF_PS_B64_SYNTAX) || has(OBF_PS_NEWOBJ) || has(OBF_PS_EXEC) || has(OBF_PS_BXOR);
        let load_ctx = has(OBF_MEMSTREAM) || has(OBF_PS_EXEC) || has(OBF_PS_BXOR) || has(OBF_PS_REFLECT) || has_b64();
        if ps_ctx && load_ctx {
            c.add_at(Sig::PsCompressedLoader, "FromBase64String + GzipStream/DeflateStream payload loader", d);
        }
    } else if has(OBF_PS_AES) && has(OBF_B64_CALL) {
        let ps_ctx = has(OBF_PS_B64_SYNTAX) || has(OBF_PS_NEWOBJ) || has(OBF_PS_EXEC) || has(OBF_PS_STARTPROC) || has(OBF_PS_REFLECT);
        let load_ctx = has(OBF_PS_EXEC) || has(OBF_PS_REFLECT) || has(OBF_COMPRESS) || has(OBF_MEMSTREAM) || has(OBF_PS_STARTPROC) || has_b64();
        if ps_ctx && load_ctx {
            c.add_at(Sig::PsCompressedLoader, "PowerShell AES/Rijndael + FromBase64String encrypted payload loader", d);
        }
    }

    // 4. PowerShell obfuscated download/exec cradle
    let ps_action = has(OBF_PS_EXEC)
        || has(OBF_PS_DL)
        || (has(OBF_PS_ADDTYPE) && has(OBF_PS_INJECT))
        || (has(OBF_PS_HIDDEN) && has(OBF_PS_BYPASS))
        || (has(OBF_PS_STARTPROC) && has(OBF_PS_HIDDEN));
    if ps_action {
        if has(OBF_PS_BXOR) {
            c.add_at(Sig::PsObfuscatedCradle, "PowerShell execution/download with -bxor obfuscation", d);
        } else if any_bt(6) {
            c.add_at(Sig::PsObfuscatedCradle, "PowerShell execution/download with backtick obfuscation", d);
        } else if has(OBF_PS_B64_SYNTAX) && has_b64() {
            c.add_at(Sig::PsObfuscatedCradle, "PowerShell execution/download with embedded base64 payload", d);
        } else if has(OBF_PS_JOIN) && has(OBF_PS_CHAR) && (has(OBF_PS_EXEC) || has(OBF_PS_DL)) {
            c.add_at(Sig::PsObfuscatedCradle, "PowerShell execution/download with -join/[char] reconstruction", d);
        } else if has(OBF_PS_STARTPROC) && has(OBF_PS_HIDDEN) && has(OBF_PS_DL | OBF_WSH_STEALTH) {
            c.add_at(Sig::PsObfuscatedCradle, "PowerShell hidden Start-Process download/staging cradle", d);
        }
    }

    let is_html_doc = has(OBF_HTML_DOC) && !has(OBF_HTA_APP);
    let is_python = has(OBF_PY_DEF) && has(OBF_PY_IMPORT);

    // 5. WSH (JScript / VBScript) obfuscated execution or dropper
    if !is_html_doc && has(OBF_WSCRIPT) {
        let has_wsh_api = has(OBF_CREATEOBJ | OBF_ACTIVEX | OBF_WSH_AUX);
        let dyn_exec = has(OBF_EXEC_GLOBAL | OBF_VBS_EXEC | OBF_EVAL | OBF_NEW_FUNC);
        let split_obf = has(OBF_SPLIT) && has(OBF_REPLACE | OBF_JOIN | OBF_CHR | OBF_FROM_CC);
        let char_obf = has(OBF_FROM_CC | OBF_STR_REV)
            || (has(OBF_CHAR_CODE_AT) && has(OBF_SPLIT | OBF_JOIN | OBF_FROM_CC))
            || (has(OBF_JS_REV) && has(OBF_JOIN));
        let shell_stealth = has(OBF_SHELL_CMD)
            && (has(OBF_WSH_STEALTH | OBF_B64_CALL | OBF_SPLIT | OBF_REPLACE | OBF_CHR) || any_cat(8));
        if has_wsh_api && dyn_exec {
            c.add_at(Sig::WshObfuscatedExec, "WScript + COM object + dynamic Execute/eval/Function", d);
        } else if has_wsh_api && split_obf {
            c.add_at(Sig::WshObfuscatedExec, "WScript + COM object + Split/Replace/Join obfuscation", d);
        } else if has_wsh_api && char_obf {
            c.add_at(Sig::WshObfuscatedExec, "WScript + COM object + char-code/reverse string decoding", d);
        } else if has_wsh_api && has(OBF_CHR) && any_chr(10) {
            c.add_at(Sig::WshObfuscatedExec, "WScript + COM object + Chr()/ChrW() string construction", d);
        } else if has_wsh_api && any_cat(10) {
            c.add_at(Sig::WshObfuscatedExec, "WScript + COM object + heavy string concatenation", d);
        } else if has_wsh_api && any_hex(16) {
            c.add_at(Sig::WshObfuscatedExec, "WScript + COM object + hex/unicode escape obfuscation", d);
        } else if has_wsh_api && has_b64() {
            c.add_at(Sig::WshObfuscatedExec, "WScript + COM object + embedded base64 payload", d);
        } else if has_wsh_api && shell_stealth {
            c.add_at(Sig::WshObfuscatedExec, "WScript + COM object + shell/HTTP dropper staging", d);
        } else if !is_python
            && ((has(OBF_CHAR_CODE_AT) && has(OBF_SPLIT) && has(OBF_JOIN))
                || (has(OBF_FROM_CC) && dyn_exec)
                || (any_hex(24) && (has(OBF_SPLIT | OBF_JOIN | OBF_CHAR_CODE_AT | OBF_FROM_CC) || dyn_exec)))
        {
            c.add_at(Sig::WshObfuscatedExec, "WScript script with heavy JS char-code/escape obfuscation", d);
        }
    }

    // 6. VBScript obfuscated Execute / ExecuteGlobal (catches samples that even hide `WScript`)
    if !is_html_doc && !is_python {
        if has(OBF_EXEC_GLOBAL) {
            let obf = has(OBF_CREATEOBJ | OBF_STR_REV)
                || (has(OBF_SPLIT) && has(OBF_REPLACE))
                || (has(OBF_CHR) && any_chr(8))
                || any_cat(8)
                || has_b64();
            if obf {
                c.add_at(Sig::VbsExecuteObf, "VBScript ExecuteGlobal over obfuscated/reconstructed payload", d);
            }
        } else if has(OBF_VBS_CTX | OBF_CREATEOBJ)
            && (has(OBF_VBS_EXEC) || windows.iter().any(|w| has_vbs_execute_stmt(w)))
        {
            let obf = has(OBF_STR_REV)
                || (has(OBF_SPLIT) && has(OBF_REPLACE))
                || (has(OBF_CHR) && any_chr(10))
                || any_cat(10)
                || has_b64();
            if obf {
                c.add_at(Sig::VbsExecuteObf, "VBScript Execute over obfuscated/reconstructed payload", d);
            }
        }
    }

    // 7. JScript ActiveXObject combined with heavy obfuscation (excluding clean browser DOM/HTML docs)
    if has(OBF_ACTIVEX) && !has(OBF_DOM_BUNDLE) && !is_html_doc {
        let js_obf = (has(OBF_FROM_CC) && (has(OBF_EVAL | OBF_NEW_FUNC | OBF_SPLIT | OBF_CHAR_CODE_AT) || has_b64()))
            || (has(OBF_CHAR_CODE_AT) && has(OBF_SPLIT | OBF_JOIN) && (has(OBF_EVAL | OBF_NEW_FUNC | OBF_FROM_CC | OBF_JS_REV) || any_hex(16) || any_cat(12) || has_b64()))
            || (has(OBF_NEW_FUNC) && (has(OBF_SPLIT | OBF_FROM_CC | OBF_CHAR_CODE_AT) || any_hex(16) || any_cat(12)))
            || (any_hex(16) && has(OBF_EVAL | OBF_NEW_FUNC | OBF_SPLIT | OBF_FROM_CC | OBF_CHAR_CODE_AT | OBF_SHELL_CMD))
            || (any_cat(14) && has(OBF_EVAL | OBF_NEW_FUNC | OBF_SHELL_CMD));
        if js_obf {
            c.add_at(Sig::JsObfuscatedActiveX, "JScript ActiveXObject combined with heavy string/char obfuscation", d);
        }
    }
}

/// True if `data` has a VBScript `Execute <expr>` statement at a statement boundary (start of
/// line or after `:` / `Then`), rejecting English prose like `"execute the command"`.
fn has_vbs_execute_stmt(data: &[u8]) -> bool {
    const PROSE: &[&[u8]] = &[
        b"the ", b"a ", b"an ", b"in ", b"to ", b"it ", b"this ", b"that ", b"when ",
        b"if ", b"with ", b"on ", b"at ", b"for ", b"by ", b"as ", b"from ", b"or ",
        b"and ", b"not ", b"all ", b"any ", b"some ", b"code", b"command", b"statement",
        b"query", b"action",
    ];
    let mut i = 0usize;
    while i + 9 <= data.len() {
        if data[i..i + 7].eq_ignore_ascii_case(b"execute") && matches!(data[i + 7], b' ' | b'\t') {
            // Must sit at start of file, start of line (ignoring indent), after `:`, or after `then `
            let mut b = i;
            while b > 0 && matches!(data[b - 1], b' ' | b'\t') {
                b -= 1;
            }
            let stmt_start = b == 0
                || matches!(data[b - 1], b'\n' | b'\r' | b':')
                || (b >= 4 && data[b - 4..b].eq_ignore_ascii_case(b"then"));
            if stmt_start {
                let mut a = i + 8;
                while a < data.len() && matches!(data[a], b' ' | b'\t') {
                    a += 1;
                }
                if a < data.len() && (data[a].is_ascii_alphabetic() || matches!(data[a], b'(' | b'"' | b'_')) {
                    let rest = &data[a..data.len().min(a + 16)];
                    let is_prose = PROSE.iter().any(|p| rest.len() >= p.len() && rest[..p.len()].eq_ignore_ascii_case(p));
                    if !is_prose {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Count PowerShell identifier backticks (`alnum` + `` ` `` + `alpha`), stopping at `limit`.
fn count_ps_backticks(data: &[u8], limit: usize) -> usize {
    if memchr::memchr(b'`', data).is_none() {
        return 0;
    }
    let mut n = 0usize;
    for w in data.windows(3) {
        if w[1] == b'`' && w[0].is_ascii_alphanumeric() && w[2].is_ascii_alphabetic() {
            n += 1;
            if n >= limit {
                break;
            }
        }
    }
    n
}

/// Count literal string concatenation joins (`"a"+"b"`, `'a'+'b'`, `"a"&"b"`), stopping at `limit`.
fn count_concat_joins(data: &[u8], limit: usize) -> usize {
    let mut n = 0usize;
    let mut p = 0usize;
    while p < data.len() {
        let Some(rel) = memchr::memchr2(b'+', b'&', &data[p..]) else { break };
        let idx = p + rel;
        p = idx + 1;
        let mut l = idx;
        while l > 0 && matches!(data[l - 1], b' ' | b'\t' | b'\r' | b'\n' | b'_') {
            l -= 1;
        }
        if l == 0 || !matches!(data[l - 1], b'"' | b'\'') {
            continue;
        }
        let q = data[l - 1];
        let mut r = idx + 1;
        while r < data.len() && matches!(data[r], b' ' | b'\t' | b'\r' | b'\n' | b'_') {
            r += 1;
        }
        if data.get(r) == Some(&q) {
            n += 1;
            if n >= limit {
                break;
            }
        }
    }
    n
}

/// Count VBScript `Chr(` / `ChrW(` calls, stopping at `limit`.
fn count_chr_calls(data: &[u8], limit: usize) -> usize {
    let mut n = 0usize;
    let mut i = 0usize;
    while i + 4 <= data.len() {
        if (data[i] == b'c' || data[i] == b'C')
            && (data[i + 1] == b'h' || data[i + 1] == b'H')
            && (data[i + 2] == b'r' || data[i + 2] == b'R')
            && (i == 0 || !(data[i - 1].is_ascii_alphanumeric() || data[i - 1] == b'_' || data[i - 1] == b'.'))
        {
            let mut j = i + 3;
            if matches!(data.get(j), Some(b'w' | b'W' | b'b' | b'B')) {
                j += 1;
            }
            if data.get(j) == Some(&b'(') {
                n += 1;
                if n >= limit {
                    break;
                }
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    n
}

/// Count `\xHH` and `\uXXXX` escapes, stopping at `limit`.
fn count_hex_escapes(data: &[u8], limit: usize) -> usize {
    if memchr::memchr(b'\\', data).is_none() {
        return 0;
    }
    let mut n = 0usize;
    let mut i = 0usize;
    while i + 3 < data.len() {
        if data[i] == b'\\' {
            if data[i + 1] == b'x' && data[i + 2].is_ascii_hexdigit() && data[i + 3].is_ascii_hexdigit() {
                n += 1;
                if n >= limit {
                    break;
                }
                i += 4;
                continue;
            }
            if data[i + 1] == b'u'
                && i + 5 < data.len()
                && data[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit)
            {
                n += 1;
                if n >= limit {
                    break;
                }
                i += 6;
                continue;
            }
        }
        i += 1;
    }
    n
}

/// True if `data` contains a mixed-class base64 run of at least `min_len` bytes (must include
/// digits and both cases or `+/`, preventing false matches on long words or separator bars).
fn has_b64_run(data: &[u8], min_len: usize) -> bool {
    let (mut run, mut has_up, mut has_lo, mut has_dig) = (0usize, false, false, false);
    for &b in data {
        if b.is_ascii_uppercase() {
            run += 1;
            has_up = true;
        } else if b.is_ascii_lowercase() {
            run += 1;
            has_lo = true;
        } else if b.is_ascii_digit() {
            run += 1;
            has_dig = true;
        } else if matches!(b, b'+' | b'/' | b'=') {
            run += 1;
        } else {
            run = 0;
            has_up = false;
            has_lo = false;
            has_dig = false;
            continue;
        }
        if run >= min_len && has_up && has_lo && has_dig {
            return true;
        }
    }
    false
}
