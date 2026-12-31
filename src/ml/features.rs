//! Fast, bit-faithful pure-Rust EMBER-v3 (`thrember`) format-agnostic feature extractor
//! (dimensions `0..696`) plus exact `scikit-learn` MurmurHash3_x86_32 `FeatureHasher`.
//!
//! Layout:
//! - `0..7`     : GeneralFileInfo (`size`, `entropy`, `is_pe`, `b0..b3`)
//! - `7..263`   : ByteHistogram (normalized 256-bin byte frequency)
//! - `263..519` : ByteEntropyHistogram (Saxe & Berlin 16x16 local byte-entropy map)
//! - `519..696` : StringExtractor (`numstrings`, `avlength`, `printables`, `printabledist[96]`, `entropy`, `regex_counts[77]`)

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::Regex;
use std::sync::OnceLock;

pub const GENERIC_DIM: usize = 696;
pub const GENERIC_V2_DIM: usize = 728;
pub const FULL_PE_DIM: usize = 2568;
pub const FULL_PE_V2_DIM: usize = 2616;

const ENT_WINDOW: usize = 2048;
const ENT_STEP: usize = 1024;

/// Exact `sklearn.utils.murmurhash3_32(key, seed=0, positive=False)` (MurmurHash3_x86_32).
#[inline]
pub fn murmurhash3_x86_32(data: &[u8], seed: u32) -> i32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;

    let len = data.len();
    let nblocks = len / 4;
    let mut h1 = seed;

    for i in 0..nblocks {
        let off = i * 4;
        let mut k1 = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);

        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }

    let tail = &data[nblocks * 4..];
    let mut k1 = 0u32;
    match tail.len() {
        3 => {
            k1 ^= (tail[2] as u32) << 16;
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
            h1 ^= k1;
        }
        2 => {
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
            h1 ^= k1;
        }
        1 => {
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
            h1 ^= k1;
        }
        _ => {}
    }

    h1 ^= len as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;

    h1 as i32
}

/// Exact `sklearn.feature_extraction.FeatureHasher` update into `out` (length `n_features`).
#[inline]
pub fn feature_hasher_add(out: &mut [f32], key: &[u8], value: f64, alternate_sign: bool) {
    let h = murmurhash3_x86_32(key, 0);
    // Match sklearn `_hashing_fast.pyx`:
    //   if h == INT32_MIN: h = 2147483647 - (n_features - 1) ... (standard abs in u32)
    let abs_h = if h == i32::MIN {
        (2147483647u32).wrapping_sub((out.len() as u32).wrapping_sub(1)) as usize
    } else {
        h.unsigned_abs() as usize
    };
    let idx = abs_h % out.len();
    let delta = if alternate_sign && h < 0 { -value } else { value };
    out[idx] += delta as f32;
}

/// Compute Shannon entropy in bits matching `thrember`'s `GeneralFileInfo`.
#[inline]
pub fn shannon_entropy_bytes(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    count_bytes_fast(data, &mut counts);
    entropy_from_counts(&counts, data.len())
}

#[inline]
fn count_bytes_fast(data: &[u8], counts: &mut [u32; 256]) {
    let mut c0 = [0u32; 256];
    let mut c1 = [0u32; 256];
    let (chunks, rem) = data.as_chunks::<4>();
    for ch in chunks {
        c0[ch[0] as usize] += 1;
        c1[ch[1] as usize] += 1;
        c0[ch[2] as usize] += 1;
        c1[ch[3] as usize] += 1;
    }
    for &b in rem {
        c0[b as usize] += 1;
    }
    for i in 0..256 {
        counts[i] = c0[i] + c1[i];
    }
}

#[inline]
fn entropy_from_counts(counts: &[u32; 256], len: usize) -> f32 {
    if len == 0 {
        return 0.0;
    }
    let inv = 1.0f64 / (len as f64);
    let mut h = 0.0f64;
    for &c in counts {
        if c > 0 {
            let p = (c as f64) * inv;
            h -= p * p.log2();
        }
    }
    h as f32
}

/// Precomputed `-p * log2(p)` for `p = c / 2048.0` (`c in 0..=2048`) to avoid calling `log2` inside the hot sliding window loop.
fn ent_lut() -> &'static [f32; ENT_WINDOW + 1] {
    static LUT: OnceLock<[f32; ENT_WINDOW + 1]> = OnceLock::new();
    LUT.get_or_init(|| {
        let mut t = [0.0f32; ENT_WINDOW + 1];
        for (c, slot) in t.iter_mut().enumerate().skip(1) {
            let p = (c as f32) / (ENT_WINDOW as f32);
            *slot = -p * p.log2();
        }
        t
    })
}

/// Exact `ByteEntropyHistogram` (`window=2048`, `step=1024`, 16x16 = 256 bins).
/// Uses non-overlapping 1024-byte half-block nibble histograms so every byte is read once.
fn extract_byte_entropy(data: &[u8], out: &mut [f32]) {
    debug_assert_eq!(out.len(), 256);
    if data.is_empty() {
        return;
    }
    let lut = ent_lut();
    let mut hist = [0u64; 256];

    let accumulate_block = |c: &[u32; 16], hist: &mut [u64; 256]| {
        let mut h = 0.0f32;
        for &cnt in c {
            if cnt > 0 {
                h += lut[cnt as usize];
            }
        }
        // Match thrember: H = sum(-p * log2(p)) * 2; Hbin = int(H * 2); clamp to 15.
        let mut hbin = ((h * 2.0) * 2.0) as usize;
        if hbin >= 16 {
            hbin = 15;
        }
        let base = hbin * 16;
        for i in 0..16 {
            hist[base + i] += c[i] as u64;
        }
    };

    if data.len() < ENT_WINDOW {
        let mut c = [0u32; 16];
        for &b in data {
            c[(b >> 4) as usize] += 1;
        }
        accumulate_block(&c, &mut hist);
    } else {
        let n_windows = (data.len() - ENT_WINDOW) / ENT_STEP + 1;
        let mut prev = [0u32; 16];
        for &b in &data[..ENT_STEP] {
            prev[(b >> 4) as usize] += 1;
        }
        for w in 0..n_windows {
            let start = (w + 1) * ENT_STEP;
            let mut next = [0u32; 16];
            for &b in &data[start..start + ENT_STEP] {
                next[(b >> 4) as usize] += 1;
            }
            let mut combined = [0u32; 16];
            for i in 0..16 {
                combined[i] = prev[i] + next[i];
            }
            accumulate_block(&combined, &mut hist);
            prev = next;
        }
    }

    let total: u64 = hist.iter().sum();
    if total > 0 {
        let inv = 1.0f32 / (total as f32);
        for i in 0..256 {
            out[i] = (hist[i] as f32) * inv;
        }
    }
}

/// Precompiled matchers for `StringExtractor`'s 77 sorted regexes.
struct StringMatchers {
    /// Case-sensitive literal patterns -> target regex index in `0..77`.
    cs_ac: AhoCorasick,
    cs_ids: Vec<u8>,
    /// Case-insensitive literal patterns -> target regex index in `0..77`.
    ci_ac: AhoCorasick,
    ci_ids: Vec<u8>,
    /// Structured regexes guarded by cheap ASCII byte prefilters.
    re_base64string: Regex,
    re_btc_wallet: Regex,
    re_mac_addr: Regex,
    re_ipv4: Regex,
    re_ipv6: Regex,
    re_registry: Regex,
    re_url: Regex,
}

fn string_matchers() -> &'static StringMatchers {
    static M: OnceLock<StringMatchers> = OnceLock::new();
    M.get_or_init(|| {
        // Exact sorted indices 0..77 matching thrember_features.py StringExtractor._regexes!
        const CS_PATS: &[(&str, u8)] = &[
            ("/EmbeddedFile", 1),
            ("/FlateDecode", 2),
            ("/URI", 3),
            ("/bin/", 4),
            ("/dev/", 5),
            ("/proc/", 6),
            ("/tmp/", 7),
            ("/usr/", 8),
            ("Invoke-Command", 10),
            ("Invoke-Expression", 11),
            ("Start-process", 12),
            ("crypt", 23),
            ("!This program ", 30),
        ];

        const CI_PATS: &[(&str, u8)] = &[
            // idx 0 (".click" with IGNORECASE) handled via "click" with start >= 1 check!
            ("click", 0),
            ("<script", 9),
            ("base64", 13),
            ("cache", 16),
            ("certificate", 17),
            ("clipboard", 18),
            ("command", 19),
            ("connect", 20),
            ("cookie", 21),
            ("create", 22),
            ("debug", 24),
            ("decode", 25),
            ("delete", 26),
            ("desktop", 27),
            ("directory", 28),
            ("disk", 29),
            ("download", 31),
            ("encode", 33),
            ("enum", 34),
            ("environment", 35),
            ("exit", 36),
            ("file", 37),
            ("ftp:", 39),
            ("GET /", 40),
            ("hidden", 41),
            ("hostname", 42),
            ("html", 43),
            ("HTTP/", 44),
            ("http://", 45),
            ("https://", 46),
            ("install", 47),
            ("internet", 48),
            ("javascript", 51),
            ("keyboard", 52),
            ("memory", 54),
            ("module", 55),
            ("mutex", 56),
            ("onclick", 57),
            ("password", 58),
            ("POST /", 59),
            ("powershell", 60),
            ("privilege", 61),
            ("process", 62),
            ("remote", 64),
            ("resource", 65),
            ("security", 66),
            ("service", 67),
            ("shell", 68),
            ("snapshot", 69),
            ("system", 70),
            ("thread", 71),
            ("token", 72),
            ("User-Agent", 74),
            ("wallet", 75),
            ("window", 76),
        ];

        let cs_ac = AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build(CS_PATS.iter().map(|p| p.0))
            .expect("cs string ac");
        let cs_ids = CS_PATS.iter().map(|p| p.1).collect();

        let ci_ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(CI_PATS.iter().map(|p| p.0))
            .expect("ci string ac");
        let ci_ids = CI_PATS.iter().map(|p| p.1).collect();

        StringMatchers {
            cs_ac,
            cs_ids,
            ci_ac,
            ci_ids,
            // Exact thrember regex patterns:
            re_base64string: Regex::new(r"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/").unwrap(),
            re_btc_wallet: Regex::new(r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}").unwrap(),
            re_mac_addr: Regex::new(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\b").unwrap(),
            re_ipv4: Regex::new(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b").unwrap(),
            re_ipv6: Regex::new(r"\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\b|\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\b|\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\b").unwrap(),
            re_registry: Regex::new(r"\b(?:KHEY_|KHLM|HKCU)").unwrap(),
            re_url: Regex::new(r"\b(?:http|https|ftp)://[a-zA-Z0-9\-._~:?#\[\]@!$&'()*+,;=]+").unwrap(),
        }
    })
}

#[inline]
fn is_ascii_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Fast exact check for `\bC:/` (index 38).
#[inline]
fn has_win_file_path(s: &[u8]) -> bool {
    if s.len() < 3 {
        return false;
    }
    let mut off = 0;
    while let Some(pos) = memchr::memmem::find(&s[off..], b"C:/") {
        let idx = off + pos;
        if idx == 0 || !is_ascii_word(s[idx - 1]) {
            return true;
        }
        off = idx + 1;
    }
    false
}

/// Extract `StringExtractor` (177 floats at `out[0..177]`).
fn extract_strings(data: &[u8], out: &mut [f32]) {
    debug_assert_eq!(out.len(), 177);
    let m = string_matchers();

    let mut numstrings = 0u64;
    let mut printables = 0u64;
    let mut char_dist = [0u64; 96];
    let mut regex_counts = [0u32; 77];

    let mut i = 0usize;
    let n = data.len();
    while i < n {
        // Skip non-printable bytes quickly.
        let b = data[i];
        if !(0x20..=0x7f).contains(&b) {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < n && (0x20..=0x7f).contains(&data[i]) {
            i += 1;
        }
        let len = i - start;
        if len < 5 {
            continue;
        }
        let s = &data[start..i];
        numstrings += 1;
        printables += len as u64;

        // Track cheap character presence flags in the same pass as char_dist!
        let mut has_colon = false;
        let mut has_dash = false;
        let mut dot_count = 0u32;
        let mut has_slash = false;
        let mut has_1_or_3 = false;
        let mut has_c_upper = false;
        let mut has_k_or_h = false;

        for &ch in s {
            char_dist[(ch - 0x20) as usize] += 1;
            match ch {
                b':' => has_colon = true,
                b'-' => has_dash = true,
                b'.' => dot_count += 1,
                b'/' => has_slash = true,
                b'1' | b'3' => has_1_or_3 = true,
                b'C' => has_c_upper = true,
                b'K' | b'H' => has_k_or_h = true,
                _ => {}
            }
        }

        // Single bitmask per string so each regex counts at most +1 per string (matches Python re.search).
        let mut hit: u128 = 0;

        // Case-sensitive literals (Aho-Corasick overlapping handles shared substrings like /dev/ + /tmp/)
        for mat in m.cs_ac.find_overlapping_iter(s) {
            let idx = m.cs_ids[mat.pattern().as_usize()];
            hit |= 1u128 << idx;
        }

        // Case-insensitive literals
        for mat in m.ci_ac.find_overlapping_iter(s) {
            let idx = m.ci_ids[mat.pattern().as_usize()];
            if idx == 0 {
                // thrember pattern is `.click` (IGNORECASE): requires >= 1 char before `click`!
                if mat.start() >= 1 {
                    hit |= 1u128 << 0;
                }
            } else {
                hit |= 1u128 << idx;
            }
        }

        // Fast prefiltered structured regexes:
        if len >= 64 && has_slash && memchr::memmem::find(s, b"ABCDEF").is_some() && m.re_base64string.is_match(s) {
            hit |= 1u128 << 14;
        }
        if len >= 26 && has_1_or_3 && m.re_btc_wallet.is_match(s) {
            hit |= 1u128 << 15;
        }
        if len >= 17 && (has_colon || has_dash) && m.re_mac_addr.is_match(s) {
            // Note: thrember_features.py uses the exact same MAC regex for both email_addr (32) and mac_addr (53).
            hit |= (1u128 << 32) | (1u128 << 53);
        }
        if has_c_upper && has_colon && has_slash && has_win_file_path(s) {
            hit |= 1u128 << 38;
        }
        if len >= 7 && dot_count >= 3 && m.re_ipv4.is_match(s) {
            hit |= 1u128 << 49;
        }
        if has_colon && m.re_ipv6.is_match(s) {
            hit |= 1u128 << 50;
        }
        if has_k_or_h && m.re_registry.is_match(s) {
            hit |= 1u128 << 63;
        }
        if has_colon && has_slash && memchr::memmem::find(s, b"://").is_some() && m.re_url.is_match(s) {
            hit |= 1u128 << 73;
        }

        while hit != 0 {
            let bit = hit.trailing_zeros() as usize;
            regex_counts[bit] += 1;
            hit &= hit - 1;
        }
    }

    out[0] = numstrings as f32;
    out[1] = if numstrings > 0 { (printables as f64 / numstrings as f64) as f32 } else { 0.0 };
    out[2] = printables as f32;

    if printables > 0 {
        let div = printables as f32;
        let mut h = 0.0f32;
        for k in 0..96 {
            let p = (char_dist[k] as f32) / div;
            out[3 + k] = p;
            if char_dist[k] > 0 {
                h -= p * p.log2();
            }
        }
        out[99] = h;
    }

    for k in 0..77 {
        out[100 + k] = regex_counts[k] as f32;
    }
}

/// Extract the 696 format-agnostic EMBER-v3 features into `out[0..696]`.
/// `is_pe` should be `true` when the caller successfully parsed PE headers.
pub fn extract_generic_into(data: &[u8], is_pe: bool, out: &mut [f32]) {
    debug_assert!(out.len() >= GENERIC_DIM);
    if data.is_empty() {
        return;
    }

    // 1. GeneralFileInfo (0..7) + ByteHistogram (7..263) in one pass
    let mut counts = [0u32; 256];
    count_bytes_fast(data, &mut counts);
    let entropy = entropy_from_counts(&counts, data.len());

    out[0] = data.len() as f32;
    out[1] = entropy;
    out[2] = if is_pe { 1.0 } else { 0.0 };
    out[3] = data[0] as f32;
    out[4] = if data.len() >= 2 { data[1] as f32 } else { 0.0 };
    out[5] = if data.len() >= 3 { data[2] as f32 } else { 0.0 };
    out[6] = if data.len() >= 4 { data[3] as f32 } else { 0.0 };

    let inv_len = 1.0f32 / (data.len() as f32);
    for i in 0..256 {
        out[7 + i] = (counts[i] as f32) * inv_len;
    }

    // 2. ByteEntropyHistogram (263..519)
    extract_byte_entropy(data, &mut out[263..519]);

    // 3. StringExtractor (519..696)
    extract_strings(data, &mut out[519..696]);
}

/// Extract a 696-element generic vector (for ELF, PDF, APK, etc.).
pub fn extract_generic(data: &[u8]) -> Vec<f32> {
    let mut v = vec![0.0f32; GENERIC_DIM];
    extract_generic_into(data, false, &mut v);
    v
}

/// Append 32 Scour-ML v2 nonlinear statistical, entropy-geometry, uniformity, string-density,
/// and indicator-diversity features computed deterministically from `feats[0..696]`.
///
/// Bit-identical to Python `append_v2_generic_derived()` in `train_scour_ml_v2.py` so every
/// v2 generic specialist (`728` dims) has zero train/inference skew.
pub fn append_v2_generic_derived(feats: &mut Vec<f32>) {
    debug_assert!(feats.len() >= GENERIC_DIM);
    let size = feats[0].max(0.0);
    let general_ent = feats[1];
    let hist = &feats[7..263];
    let be = &feats[263..519];
    let numstrings = feats[519].max(0.0);
    let avlength = feats[520].max(0.0);
    let pdist = &feats[522..618];
    let str_ent = feats[618];
    let inds = &feats[619..696];

    let ln_size = (size + 1.0).ln();
    let null_ratio = hist[0];
    let ff_ratio = hist[255];
    let ascii_ratio: f32 = hist[32..127].iter().sum();
    let ctrl_ratio: f32 = hist[1..32].iter().sum();
    let high_ratio: f32 = hist[128..255].iter().sum();

    let mut active_bytes = 0u32;
    let mut max_prob = 0.0f32;
    let mut top4 = [0.0f32; 4];
    let mut hist_ent = 0.0f32;
    let mut l1_unif = 0.0f32;
    const UNIF: f32 = 1.0 / 256.0;
    for &p in hist {
        if p > 0.0 {
            active_bytes += 1;
            hist_ent -= p * p.log2();
        }
        if p > max_prob {
            max_prob = p;
        }
        if p > top4[3] {
            top4[3] = p;
            for k in (1..4).rev() {
                if top4[k] > top4[k - 1] {
                    top4.swap(k, k - 1);
                }
            }
        }
        l1_unif += (p - UNIF).abs();
    }
    let active_frac = (active_bytes as f32) / 256.0;
    let top4_mass: f32 = top4.iter().sum();

    // 16 entropy-bin marginal weights from ByteEntropyHistogram (row-major 16x16)
    let mut row_mass = [0.0f32; 16];
    let mut total_be = 0.0f32;
    for r in 0..16 {
        let s: f32 = be[r * 16..(r + 1) * 16].iter().sum();
        row_mass[r] = s;
        total_be += s;
    }
    if total_be > 1e-6 {
        let inv = 1.0 / total_be;
        for m in &mut row_mass {
            *m *= inv;
        }
    }
    let ent_high = row_mass[14] + row_mass[15];
    let ent_vhigh = row_mass[15];
    let ent_low: f32 = row_mass[0..4].iter().sum();
    let ent_mid: f32 = row_mass[8..13].iter().sum();
    let ent_bimodal = ent_low * ent_high;
    let mut ent_mean = 0.0f32;
    for (r, &m) in row_mass.iter().enumerate() {
        ent_mean += ((r as f32) / 15.0) * m;
    }
    let mut ent_var = 0.0f32;
    for (r, &m) in row_mass.iter().enumerate() {
        let d = ((r as f32) / 15.0) - ent_mean;
        ent_var += d * d * m;
    }
    let ent_std = ent_var.max(0.0).sqrt();

    let strings_per_kb = numstrings / (size / 1024.0 + 1.0);
    let string_cov = (numstrings * avlength) / (size + 1.0);
    let avlen_log = (avlength + 1.0).ln();
    let str_ent_gap = general_ent - str_ent;

    let mut pdist_ent = 0.0f32;
    for &p in pdist {
        if p > 0.0 {
            pdist_ent -= p * p.log2();
        }
    }
    // Printable ASCII starts at 0x20 (idx 0): '0'..'9' = 16..26, 'A'..'Z' = 33..59, 'a'..'z' = 65..91
    let p_upper: f32 = pdist[33..59].iter().sum();
    let p_digit: f32 = pdist[16..26].iter().sum();
    let p_punct: f32 = pdist[0..16].iter().sum::<f32>()
        + pdist[26..33].iter().sum::<f32>()
        + pdist[59..65].iter().sum::<f32>()
        + pdist[91..96].iter().sum::<f32>();
    let p_hex: f32 = pdist[16..26].iter().sum::<f32>()
        + pdist[33..39].iter().sum::<f32>()
        + pdist[65..71].iter().sum::<f32>();

    let mut ind_sum = 0.0f32;
    let mut ind_div = 0u32;
    for &v in inds {
        if v > 0.0 {
            ind_sum += v;
            ind_div += 1;
        }
    }
    let ind_log = (ind_sum + 1.0).ln();
    let ind_density = ind_sum / (numstrings + 1.0);
    let size_x_hent = ln_size * ent_high;
    let hent_mid_ratio = ent_high / (ent_mid + 0.01);

    feats.extend_from_slice(&[
        ln_size,
        null_ratio,
        ff_ratio,
        ascii_ratio,
        ctrl_ratio,
        high_ratio,
        active_frac,
        max_prob,
        top4_mass,
        hist_ent,
        l1_unif,
        ent_high,
        ent_vhigh,
        ent_low,
        ent_mid,
        ent_bimodal,
        ent_mean,
        ent_std,
        strings_per_kb,
        string_cov,
        avlen_log,
        str_ent_gap,
        pdist_ent,
        p_upper,
        p_digit,
        p_punct,
        p_hex,
        ind_log,
        ind_density,
        ind_div as f32,
        size_x_hent,
        hent_mid_ratio,
    ]);
}

/// Append 32 generic derived + 16 PE interaction features (`2568 -> 2616` dims) for Scour-ML v2 PE models.
pub fn append_v2_pe_derived(feats: &mut Vec<f32>) {
    debug_assert!(feats.len() >= FULL_PE_DIM);
    append_v2_generic_derived(feats);
    let ent_high = feats[FULL_PE_DIM + 11];
    let ln_size = feats[FULL_PE_DIM];

    let n_sec = feats[770].max(0.0);
    let n_zero = feats[771].max(0.0);
    let n_empty = feats[772].max(0.0);
    let n_rx = feats[773].max(0.0);
    let n_w = feats[774].max(0.0);
    let max_sec_ent = feats[775];
    let min_sec_ent = feats[776];
    let max_vratio = feats[779];
    let ov_size = feats[991].max(0.0);
    let ov_ratio = feats[992];
    let ov_ent = feats[993];
    let total_imp = feats[994].max(0.0);
    let uniq_libs = feats[995].max(0.0);
    let has_exp = if feats[2276] > 0.0 { 1.0 } else { 0.0 };
    let dbg_sz = feats[2405 + 12].max(0.0);
    let tls_sz = feats[2405 + 18].max(0.0);
    let cert_sz = feats[2405 + 8].max(0.0);
    let rich_pairs = feats[2439].max(0.0);
    let num_certs = feats[2472].max(0.0);
    let self_signed = feats[2473];
    let pe_warns = feats[2567].max(0.0);

    let sec_ent_span = max_sec_ent - min_sec_ent;
    let imp_per_lib = total_imp / (uniq_libs + 1.0);
    let imp_per_sec = total_imp / (n_sec + 1.0);
    let zero_sec_frac = n_zero / (n_sec + 1.0);
    let empty_sec_frac = n_empty / (n_sec + 1.0);
    let rw_x_ratio = (n_w * n_rx) / (n_sec + 1.0);
    let ov_log = (ov_size + 1.0).ln();
    let ov_ent_x_ratio = ov_ent * ov_ratio;
    let unsigned_high_ent = if num_certs == 0.0 && cert_sz == 0.0 { ent_high } else { 0.0 };
    let has_debug = if dbg_sz > 0.0 { 1.0 } else { 0.0 };
    let has_tls = if tls_sz > 0.0 { 1.0 } else { 0.0 };
    let has_rich = if rich_pairs > 0.0 { 1.0 } else { 0.0 };
    let warns_log = (pe_warns + 1.0).ln();
    let imp_sparse = if total_imp < 15.0 && max_sec_ent >= 7.0 { 1.0 } else { 0.0 };
    let sig_anomaly = if num_certs > 0.0 && self_signed > 0.0 { 1.0 } else { 0.0 };
    let vratio_x_size = (max_vratio.max(0.0) + 1.0).ln() * ln_size;

    feats.extend_from_slice(&[
        sec_ent_span,
        imp_per_lib,
        imp_per_sec,
        zero_sec_frac,
        empty_sec_frac,
        rw_x_ratio,
        ov_log,
        ov_ent_x_ratio,
        unsigned_high_ent,
        has_debug,
        has_tls,
        has_rich,
        warns_log,
        imp_sparse,
        sig_anomaly,
        vratio_x_size,
    ]);
    let _ = has_exp;
}

/// Extract a 728-element Scour-ML v2 generic vector.
pub fn extract_generic_v2(data: &[u8]) -> Vec<f32> {
    let mut v = Vec::with_capacity(GENERIC_V2_DIM);
    v.resize(GENERIC_DIM, 0.0);
    extract_generic_into(data, false, &mut v);
    append_v2_generic_derived(&mut v);
    v
}
