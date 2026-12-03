//! Clean TOML-style configuration parser for `scour.toml` (zero external dependencies).
//!
//! Supported sections & keys:
//!   [server]
//!   db = "/var/lib/scour/sigs.scdb"
//!   http = "127.0.0.1:8080"
//!   http_socket = "/run/scour/scour.sock"
//!   socket_mode = "0660"
//!   api_key = "secret"
//!   sandbox = "auto"         # auto | strict | off
//!   threads = 4
//!   cache_size = 65536
//!   stream_max = "100M"
//!   tmpdir = "/var/tmp"
//!   check_interval = 60
//!   read_timeout = 120
//!
//!   [clamd_compat]           # optional stateless INSTREAM/PING/VERSION adapter
//!   socket = "/run/scour/clamd.sock"
//!   tcp = "127.0.0.1:3310"
//!
//!   [limits]
//!   max_file_size = "100M"
//!   max_scan_size = "400M"
//!   max_recursion = 17
//!   max_files = 10000
//!
//!   [alerts]
//!   encrypted = false
//!   exceeds_max = false
//!   macros = false
//!   pdf_js = false
//!   svg_script = false
//!   polyglot = false

use crate::engine::Limits;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Default)]
pub struct FileConfig {
    pub db_path: Option<PathBuf>,
    pub http_addr: Option<String>,
    pub http_socket: Option<PathBuf>,
    pub socket_mode: Option<u32>,
    pub http_api_key: Option<String>,
    pub clamd_socket: Option<PathBuf>,
    pub clamd_tcp: Option<String>,
    pub sandbox: Option<String>,
    pub threads: Option<usize>,
    pub stream_max: Option<u64>,
    pub spill_max: Option<u64>,
    pub image_work_memory: Option<u64>,
    pub tmpdir: Option<PathBuf>,
    pub check_interval: Option<Duration>,
    pub read_timeout: Option<Duration>,
    pub cache_size: Option<usize>,
    pub limits: Limits,
}

pub fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mul) = match s.chars().last() {
        Some('K' | 'k') => (&s[..s.len() - 1], 1u64 << 10),
        Some('M' | 'm') => (&s[..s.len() - 1], 1 << 20),
        Some('G' | 'g') => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    Ok(num.trim().parse::<u64>().with_context(|| format!("bad size {s:?}"))? * mul)
}

fn parse_bool(s: &str) -> Result<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Ok(true),
        "no" | "false" | "0" => Ok(false),
        other => bail!("bad boolean {other:?}"),
    }
}

fn strip_inline_comment(s: &str) -> &str {
    let mut in_q = false;
    let mut prev_esc = false;
    for (i, c) in s.char_indices() {
        if in_q {
            if prev_esc {
                prev_esc = false;
            } else if c == '\\' {
                prev_esc = true;
            } else if c == '"' {
                in_q = false;
            }
        } else if c == '"' {
            in_q = true;
        } else if c == '#' {
            return &s[..i];
        }
    }
    s
}

pub fn load_config(path: &Path) -> Result<FileConfig> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading config {}", path.display()))?;
    let mut cfg = FileConfig::default();
    let mut section = String::new();
    for (lineno, raw) in text.lines().enumerate() {
        let line = strip_inline_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            bail!("{}:{}: expected 'key = value'", path.display(), lineno + 1);
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        match (section.as_str(), key.as_str()) {
            ("" | "server", "db" | "database") => cfg.db_path = Some(PathBuf::from(val)),
            ("" | "server", "http" | "http_addr") => cfg.http_addr = Some(val.to_string()),
            ("" | "server", "http_socket") => cfg.http_socket = Some(PathBuf::from(val)),
            ("" | "server", "socket_mode") => {
                cfg.socket_mode = Some(
                    u32::from_str_radix(val.trim_start_matches("0o"), 8)
                        .with_context(|| format!("bad socket_mode {val:?}"))?,
                );
            }
            ("" | "server", "api_key" | "http_api_key") => cfg.http_api_key = Some(val.to_string()),
            ("" | "server", "sandbox") => cfg.sandbox = Some(val.to_string()),
            ("" | "server", "threads") => cfg.threads = Some(val.parse().context("bad threads")?),
            ("" | "server", "stream_max" | "max_upload_size") => cfg.stream_max = Some(parse_size(val)?),
            ("" | "server", "spill_max") => cfg.spill_max = Some(parse_size(val)?),
            ("" | "server", "image_work_memory") => cfg.image_work_memory = Some(parse_size(val)?),
            ("" | "server", "tmpdir") => cfg.tmpdir = Some(PathBuf::from(val)),
            ("" | "server", "check_interval") => cfg.check_interval = Some(Duration::from_secs(val.parse().context("bad check_interval")?)),
            ("" | "server", "read_timeout") => cfg.read_timeout = Some(Duration::from_secs(val.parse().context("bad read_timeout")?)),
            ("" | "server", "cache_size") => cfg.cache_size = Some(val.parse().context("bad cache_size")?),

            ("clamd_compat", "socket") | ("" | "server", "clamd_socket") => cfg.clamd_socket = Some(PathBuf::from(val)),
            ("clamd_compat", "tcp") | ("" | "server", "clamd_tcp") => cfg.clamd_tcp = Some(val.to_string()),

            ("" | "limits", "max_file_size") => cfg.limits.max_file_size = parse_size(val)?,
            ("" | "limits", "max_scan_size") => cfg.limits.max_scan_size = parse_size(val)?,
            ("" | "limits", "max_recursion") => cfg.limits.max_recursion = val.parse().context("bad max_recursion")?,
            ("" | "limits", "max_files") => cfg.limits.max_files = val.parse().context("bad max_files")?,

            ("alerts", "encrypted") | ("", "alert_encrypted") => cfg.limits.alert_encrypted = parse_bool(val)?,
            ("alerts", "exceeds_max") | ("", "alert_exceeds_max") => cfg.limits.alert_exceeds_max = parse_bool(val)?,
            ("alerts", "macros") | ("", "alert_macros") => cfg.limits.alert_macros = parse_bool(val)?,
            ("alerts", "pdf_js") | ("", "alert_pdf_js") => cfg.limits.alert_pdf_js = parse_bool(val)?,
            ("alerts", "svg_script") | ("", "alert_svg_script") => cfg.limits.alert_svg_script = parse_bool(val)?,
            ("alerts", "polyglot") | ("", "alert_polyglot") => cfg.limits.alert_polyglot = parse_bool(val)?,
            ("alerts", "lnk") | ("", "alert_lnk") => cfg.limits.alert_lnk = parse_bool(val)?,

            (sec, other) => bail!("{}:{}: unknown config key [{sec}].{other}", path.display(), lineno + 1),
        }
    }
    Ok(cfg)
}
