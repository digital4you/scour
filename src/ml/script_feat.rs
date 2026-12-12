//! Pure-Rust 96-dimensional Script & Supply-Chain ML feature extractor covering Bash/Sh,
//! Python, JavaScript/Node, PowerShell, PHP, VBA, Batch, Perl, Ruby, and HTML `<script>`.
//!
//! Designed to catch obfuscated droppers, reverse shells, credential stealers, persistence
//! installers, and malicious `npm`/`pip` install hooks in < 0.2 ms per file.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use std::sync::OnceLock;

pub const SCRIPT_V1_DIM: usize = 96;
pub const SCRIPT_V2_DIM: usize = 128;
pub const SCRIPT_DIM: usize = SCRIPT_V2_DIM;
/// Maximum script prefix analyzed (256 KiB covers virtually all scripts & droppers without DoS).
const MAX_SCRIPT_BYTES: usize = 256 << 10;

/// 20 additional v2 supply-chain, AMSI bypass, webhook exfil & recon indicators (indices 96..116).
const SCRIPT_V2_EXTRA_INDICATORS: [&str; 20] = [
    "preinstall",
    "postinstall",
    "cmdclass",
    "discord.com/api/webhooks",
    "api.telegram.org/bot",
    "os.environ",
    "process.env",
    "amsiinitfailed",
    "reflection.assembly",
    "memorystream",
    "gzipstream",
    "createthread",
    "net.webclient",
    "-executionpolicy bypass",
    "-windowstyle hidden",
    "whoami",
    "uname -a",
    "/etc/passwd",
    "base64_decode",
    "system(",
];

fn extra_v2_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(SCRIPT_V2_EXTRA_INDICATORS)
            .expect("script v2 extra AC")
    })
}

/// 64 curated behavioral script indicators matched in a single case-insensitive Aho-Corasick pass.
const SCRIPT_INDICATORS: [&str; 64] = [
    // Reverse shells & network sockets (0..10)
    "/dev/tcp/",
    "nc -e",
    "ncat ",
    "mkfifo",
    "bash -i",
    "sh -i",
    "socket.connect",
    "pty.spawn",
    "os.dup2",
    "tcpclient",
    // Download cradles (10..19)
    "curl ",
    "wget ",
    "fetch(",
    "downloadstring",
    "downloadfile",
    "invoke-webrequest",
    "iwr ",
    "bitsadmin",
    "certutil",
    // Dynamic execution & deobfuscation (19..32)
    "eval(",
    "exec(",
    "iex ",
    "invoke-expression",
    "new function",
    "frombase64string",
    "base64 -d",
    "base64.b64decode",
    "atob(",
    "gzip.decompress",
    "zlib.decompress",
    "-encodedcommand",
    "-enc ",
    // Process & shell spawning (32..40)
    "subprocess",
    "os.system",
    "child_process",
    "wscript.shell",
    "start-process",
    "powershell",
    "cmd.exe",
    "chmod +x",
    // Persistence & privilege escalation (40..50)
    "crontab",
    "@reboot",
    "authorized_keys",
    ".bashrc",
    ".profile",
    "autostart",
    "systemd",
    "ld.so.preload",
    "schtasks",
    "hkcu\\",
    // Credential theft & exfiltration (50..59)
    "/.ssh",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    ".npmrc",
    "cookies.sqlite",
    "login data",
    "wallet.dat",
    "keylog",
    // Crypto, memory injection & evasion (59..64)
    "stratum+",
    "xmrig",
    "memfd_create",
    "virtualalloc",
    "amsi",
];

fn indicator_ac() -> &'static AhoCorasick {
    static AC: OnceLock<AhoCorasick> = OnceLock::new();
    AC.get_or_init(|| {
        AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .build(SCRIPT_INDICATORS)
            .expect("script indicator AC")
    })
}

/// Heuristic check whether raw bytes look like a text script or web/command payload worth scoring.
pub fn looks_like_script(data: &[u8]) -> bool {
    if data.len() < 24 || data.len() > (4 << 20) {
        return false;
    }
    // Reject obvious binary magics
    if data.starts_with(b"MZ")
        || data.starts_with(b"\x7fELF")
        || data.starts_with(b"%PDF-")
        || data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"\x89PNG")
        || data.starts_with(b"\xff\xd8\xff")
    {
        return false;
    }
    let sample = &data[..data.len().min(4096)];
    let mut printable = 0usize;
    let mut nul_count = 0usize;
    for &b in sample {
        if b == 0 {
            nul_count += 1;
        } else if matches!(b, 0x09 | 0x0a | 0x0d | 0x20..=0x7e) || b >= 0x80 {
            printable += 1;
        }
    }
    if nul_count > 0 || (printable * 100) / sample.len().max(1) < 85 {
        return false;
    }
    // Quick script/code markers: shebang, script keywords, HTML script, PS1/JS/Python/Bash syntax
    if sample.starts_with(b"#!") {
        return true;
    }
    let lower: Vec<u8> = sample.iter().map(|b| b.to_ascii_lowercase()).collect();
    const MARKERS: &[&[u8]] = &[
        b"<script",
        b"function ",
        b"import ",
        b"def ",
        b"powershell",
        b"invoke-",
        b"curl ",
        b"wget ",
        b"/bin/sh",
        b"/bin/bash",
        b"/dev/tcp/",
        b"eval(",
        b"exec(",
        b"require(",
        b"<?php",
        b"sub ",
        b"wscript",
        b"cmd.exe",
        b"postinstall",
        b"preinstall",
        b"base64",
        b"chmod ",
        b"python",
        b"#!/",
        b"iex ",
        b"new-object",
        b"frombase64",
        b"child_process",
        b"subprocess",
        b"os.system",
        b"socket",
    ];
    MARKERS.iter().any(|m| memchr::memmem::find(&lower, m).is_some())
}

/// Extract a 128-dimensional Scour-Script v2 feature vector.
pub fn extract_script_features(raw: &[u8]) -> Vec<f32> {
    extract_script_features_dim(raw, SCRIPT_V2_DIM)
}

/// Extract script features matching either v1 (`96` dims) or v2 (`128` dims).
pub fn extract_script_features_dim(raw: &[u8], dim: usize) -> Vec<f32> {
    let want_v2 = dim >= SCRIPT_V2_DIM;
    let out_len = if want_v2 { SCRIPT_V2_DIM } else { SCRIPT_V1_DIM };
    let mut out = vec![0.0f32; out_len];
    if raw.is_empty() {
        return out;
    }
    let data = &raw[..raw.len().min(MAX_SCRIPT_BYTES)];
    let n = data.len() as f32;

    // 1. Byte counts, character ratios & line length stats
    let mut byte_counts = [0u32; 256];
    let mut line_lens: Vec<usize> = Vec::new();
    let mut cur_line = 0usize;
    let mut printable = 0u32;
    let mut whitespace = 0u32;
    let mut digits = 0u32;
    let mut symbols = 0u32;
    let mut quotes = 0u32;
    let mut backticks = 0u32;
    let mut dollars = 0u32;
    let mut backslashes = 0u32;
    let mut semicolons = 0u32;
    let mut pipes = 0u32;
    let mut pluses = 0u32;
    let mut carets = 0u32;
    let mut comment_lines = 0u32;
    let mut high_ent_lines = 0u32;

    // Token tracking for long base64/encoded blobs
    let mut cur_tok = 0usize;
    let mut max_tok = 0usize;
    let mut long_b64_toks = 0u32;
    let mut hex_escapes = 0u32;
    let mut unicode_escapes = 0u32;
    let mut line_start = 0usize;

    for (idx, &b) in data.iter().enumerate() {
        byte_counts[b as usize] += 1;
        if b == b'\n' {
            let line_slice = &data[line_start..idx];
            line_lens.push(cur_line);
            let trimmed = trim_ascii_start(line_slice);
            if trimmed.starts_with(b"#") && !trimmed.starts_with(b"#!")
                || trimmed.starts_with(b"//")
                || trimmed.starts_with(b"/*")
            {
                comment_lines += 1;
            }
            if line_slice.len() >= 80 && super::features::shannon_entropy_bytes(line_slice) >= 5.2 {
                high_ent_lines += 1;
            }
            cur_line = 0;
            line_start = idx + 1;
        } else {
            cur_line += 1;
        }

        if (0x20..=0x7e).contains(&b) {
            printable += 1;
        }
        if b.is_ascii_whitespace() {
            whitespace += 1;
        } else if b.is_ascii_digit() {
            digits += 1;
        } else if b.is_ascii_punctuation() {
            symbols += 1;
        }
        match b {
            b'\'' | b'"' => quotes += 1,
            b'`' => backticks += 1,
            b'$' => dollars += 1,
            b'\\' => {
                backslashes += 1;
                if let Some(&next) = data.get(idx + 1) {
                    if next == b'x' || next == b'X' {
                        hex_escapes += 1;
                    } else if next == b'u' || next == b'U' {
                        unicode_escapes += 1;
                    }
                }
            }
            b';' => semicolons += 1,
            b'|' => pipes += 1,
            b'+' => pluses += 1,
            b'^' => carets += 1,
            _ => {}
        }

        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-') {
            cur_tok += 1;
            if cur_tok > max_tok {
                max_tok = cur_tok;
            }
        } else {
            if cur_tok >= 44 {
                long_b64_toks += 1;
            }
            cur_tok = 0;
        }
    }
    if cur_tok >= 44 {
        long_b64_toks += 1;
    }
    if cur_line > 0 || line_lens.is_empty() {
        let line_slice = &data[line_start..];
        line_lens.push(cur_line);
        if line_slice.len() >= 80 && super::features::shannon_entropy_bytes(line_slice) >= 5.2 {
            high_ent_lines += 1;
        }
    }

    // Shannon entropy
    let mut ent = 0.0f64;
    let inv_n = 1.0 / (data.len() as f64);
    for &c in &byte_counts {
        if c > 0 {
            let p = (c as f64) * inv_n;
            ent -= p * p.log2();
        }
    }

    let n_lines = line_lens.len().max(1);
    line_lens.sort_unstable();
    let max_line = *line_lens.last().unwrap_or(&0) as f32;
    let mean_line = (line_lens.iter().sum::<usize>() as f32) / (n_lines as f32);
    let p95_line = line_lens[(n_lines - 1) * 95 / 100] as f32;

    // 0..16 structural stats
    out[0] = raw.len() as f32;
    out[1] = ent as f32;
    out[2] = n_lines as f32;
    out[3] = max_line;
    out[4] = mean_line;
    out[5] = p95_line;
    out[6] = printable as f32 / n;
    out[7] = whitespace as f32 / n;
    out[8] = digits as f32 / n;
    out[9] = symbols as f32 / n;
    out[10] = quotes as f32 / n;
    out[11] = backticks as f32 / n;
    out[12] = dollars as f32 / n;
    out[13] = backslashes as f32 / n;
    out[14] = semicolons as f32 / n;
    out[15] = pipes as f32 / n;

    // 16..28 obfuscation & encoding signals
    out[16] = max_tok as f32;
    out[17] = long_b64_toks as f32;
    out[18] = hex_escapes as f32;
    out[19] = unicode_escapes as f32;
    out[20] = (pluses + carets) as f32 / n;
    out[21] = high_ent_lines as f32 / (n_lines as f32);
    out[22] = comment_lines as f32 / (n_lines as f32);
    out[23] = count_ci(data, b"chr(") as f32 + count_ci(data, b"charcodeat") as f32 + count_ci(data, b"fromcharcode") as f32;
    out[24] = count_ci(data, b"http://") as f32 + count_ci(data, b"https://") as f32;
    out[25] = count_ipv4_rough(data) as f32;
    out[26] = if max_line > 500.0 && n_lines <= 5 { 1.0 } else { 0.0 };
    out[27] = (max_line / mean_line.max(1.0)).min(200.0);

    // 28..92: 64 behavioral indicators via single-pass Aho-Corasick
    let ac = indicator_ac();
    let mut ind_counts = [0u32; 64];
    for mat in ac.find_overlapping_iter(data) {
        ind_counts[mat.pattern().as_usize()] += 1;
    }
    for i in 0..64 {
        out[28 + i] = ind_counts[i] as f32;
    }

    // 92..96 language hints
    let head = &data[..data.len().min(256)];
    let is_shell = head.starts_with(b"#!/bin/sh")
        || head.starts_with(b"#!/bin/bash")
        || head.starts_with(b"#!/usr/bin/env bash")
        || head.starts_with(b"#!/usr/bin/env sh");
    let is_python = head.starts_with(b"#!/usr/bin/env python")
        || head.starts_with(b"#!/usr/bin/python")
        || count_ci(data, b"import ") > 0 && count_ci(data, b"def ") > 0;
    let is_js = count_ci(data, b"<script") > 0
        || count_ci(data, b"function(") > 0
        || count_ci(data, b"require(") > 0;
    let is_ps = count_ci(data, b"powershell") > 0
        || count_ci(data, b"invoke-") > 0
        || count_ci(data, b"new-object") > 0;
    out[92] = if is_shell { 1.0 } else { 0.0 };
    out[93] = if is_python { 1.0 } else { 0.0 };
    out[94] = if is_js { 1.0 } else { 0.0 };
    out[95] = if is_ps { 1.0 } else { 0.0 };

    if want_v2 {
        // 96..116: 20 v2 supply-chain, webhook, AMSI & recon indicators
        let mut ex_counts = [0u32; 20];
        for mat in extra_v2_ac().find_overlapping_iter(data) {
            ex_counts[mat.pattern().as_usize()] += 1;
        }
        for i in 0..20 {
            out[96 + i] = ex_counts[i] as f32;
        }

        // 116..128: 12 v2 interaction, obfuscation & language-context features
        let total_v1_ind: f32 = ind_counts.iter().map(|&c| c as f32).sum();
        let total_v2_ind: f32 = ex_counts.iter().map(|&c| c as f32).sum();
        let distinct_ind = ind_counts.iter().filter(|&&c| c > 0).count()
            + ex_counts.iter().filter(|&&c| c > 0).count();
        let net_ind: f32 = ind_counts[0..19].iter().map(|&c| c as f32).sum();
        let exec_ind: f32 = ind_counts[19..40].iter().map(|&c| c as f32).sum();
        let cred_pers_ind: f32 = ind_counts[40..59].iter().map(|&c| c as f32).sum();

        let is_php = count_ci(data, b"<?php") > 0 || count_ci(data, b"$_post") > 0 || count_ci(data, b"$_get") > 0;
        let is_pkg_json = count_ci(data, b"\"scripts\"") > 0 && count_ci(data, b"\"name\"") > 0;
        let non_ascii = data.iter().filter(|&&b| b >= 0x80).count() as f32 / n;
        let upper_ratio = data.iter().filter(|b| b.is_ascii_uppercase()).count() as f32 / n;
        let alpha_count = data.iter().filter(|b| b.is_ascii_alphabetic()).count().max(1) as f32;
        let upper_of_alpha = data.iter().filter(|b| b.is_ascii_uppercase()).count() as f32 / alpha_count;

        out[116] = (raw.len() as f32 + 1.0).ln();
        out[117] = (total_v1_ind + total_v2_ind + 1.0).ln();
        out[118] = distinct_ind as f32;
        out[119] = (net_ind + 1.0).ln() * (exec_ind + 1.0).ln();
        out[120] = (cred_pers_ind + 1.0).ln();
        out[121] = (total_v1_ind + total_v2_ind) / (n_lines as f32);
        out[122] = non_ascii;
        out[123] = upper_ratio;
        out[124] = upper_of_alpha;
        out[125] = if is_php { 1.0 } else { 0.0 };
        out[126] = if is_pkg_json { 1.0 } else { 0.0 };
        out[127] = (max_tok as f32 + 1.0).ln() * (ent as f32);
    }

    out
}

fn trim_ascii_start(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn count_ci(hay: &[u8], needle_lower: &[u8]) -> u32 {
    if needle_lower.is_empty() || hay.len() < needle_lower.len() {
        return 0;
    }
    let mut cnt = 0u32;
    let n = needle_lower.len();
    let mut i = 0;
    while i + n <= hay.len() {
        if hay[i..i + n]
            .iter()
            .zip(needle_lower)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            cnt += 1;
            i += n;
        } else {
            i += 1;
        }
    }
    cnt
}

/// Fast approximate IPv4 literal counter without regex overhead.
fn count_ipv4_rough(data: &[u8]) -> u32 {
    let mut hits = 0u32;
    let mut i = 0;
    while i < data.len() {
        if !data[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        let mut dots = 0u32;
        let mut oct_digits = 0u32;
        let mut ok = true;
        while i < data.len() {
            let b = data[i];
            if b.is_ascii_digit() {
                oct_digits += 1;
                if oct_digits > 3 {
                    ok = false;
                }
            } else if b == b'.' {
                if oct_digits == 0 {
                    ok = false;
                }
                dots += 1;
                oct_digits = 0;
            } else {
                break;
            }
            i += 1;
        }
        if ok && dots == 3 && oct_digits > 0 && i - start >= 7 && i - start <= 15 {
            hits += 1;
        }
    }
    hits
}
