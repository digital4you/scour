//! Clean TOML-style configuration parser for `scour.toml` (zero external dependencies).
//!
//! Supported sections & keys:
//!   [server]
//!   db = "/var/lib/scour/sigs.scdb"
//!   url_db = "/var/lib/scour/urls.scurl"   # optional URL database for POST /url and URL checks
//!   url_policy = "report"    # URLs in scanned files: off | report | alert
//!   url_heuristics = "report" # suspicious (unlisted) URLs in scanned files: off | report | alert
//!   file_heuristics = "report" # scored behaviour heuristics of scanned files: off | report | alert
//!   sim_db = "/var/lib/scour/known.scsim"  # optional similarity database (scour sim-compile)
//!   sim_policy = "report"    # similarity matches: off | report | alert
//!   sim_budget = 0.001       # expected false matches per object and hash kind (thresholds from it)
//!   sim_tlsh_max = 40        # TLSH match: distance at most this (instead of the budget)
//!   sim_ssdeep_min = 70      # ssdeep match: score at least this (instead of the budget)
//!   http = "127.0.0.1:8080"
//!   http_socket = "/run/scour/scour.sock"
//!   socket_mode = "0660"
//!   api_key = "secret"
//!   sandbox = "auto"         # auto | strict | off
//!   threads = 4
//!   cache_size = 65536
//!   delta_cache = false      # keep clean all-match results across a reload with a delta database
//!   stream_max = "100M"
//!   tmpdir = "/var/tmp"
//!   check_interval = 60
//!   read_timeout = 120
//!   image_work_memory = "64M"
//!   image_max_pixels = 0     # skip fuzzy image hashing above this many pixels (0 = no cap)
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
//!   max_scan_time_ms = 30000      # per-scan wall-clock budget in ms (0 = unlimited)
//!   skip_unsized_hashes = false   # ignore hash signatures without a file size (fewer detections, less CPU)
//!
//!   [alerts]
//!   encrypted = false
//!   exceeds_max = false
//!   macros = false
//!   pdf_js = false
//!   svg_script = false
//!   polyglot = false
//!   phishing = "alert"       # phishing links in mail (.pdb/.wdb): off | report | alert
//!   phishing_ssl = false     # also report shown https:// links whose target is not https
//!   phishing_cloak = false   # also report links with a %00 in the target host

use crate::engine::Limits;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Default)]
pub struct FileConfig {
    pub db_path: Option<PathBuf>,
    pub url_db_path: Option<PathBuf>,
    pub url_policy: Option<crate::url::extract::Policy>,
    pub url_heuristics: Option<crate::url::extract::Policy>,
    pub file_heuristics: Option<crate::url::extract::Policy>,
    pub sim_db_path: Option<PathBuf>,
    pub sim_policy: Option<crate::url::extract::Policy>,
    pub sim_tlsh_max: Option<u32>,
    pub sim_ssdeep_min: Option<u32>,
    pub sim_budget: Option<f64>,
    pub ml_db_path: Option<PathBuf>,
    pub ml_policy: Option<crate::url::extract::Policy>,
    pub http_addr: Option<String>,
    pub http_socket: Option<PathBuf>,
    pub socket_mode: Option<u32>,
    pub http_api_key: Option<String>,
    pub clamd_socket: Option<PathBuf>,
    pub clamd_tcp: Option<String>,
    pub icap_tcp: Option<String>,
    pub audit_log: Option<PathBuf>,
    pub webhook_url: Option<String>,
    pub syslog_addr: Option<String>,
    pub sandbox: Option<String>,
    pub threads: Option<usize>,
    pub stream_max: Option<u64>,
    pub spill_max: Option<u64>,
    pub image_work_memory: Option<u64>,
    pub tmpdir: Option<PathBuf>,
    pub check_interval: Option<Duration>,
    pub read_timeout: Option<Duration>,
    pub cache_size: Option<usize>,
    pub delta_cache: Option<bool>,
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

#[optimize(size)]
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
            ("" | "server", "url_db") => cfg.url_db_path = Some(PathBuf::from(val)),
            ("" | "server", "url_policy") => cfg.url_policy = Some(crate::url::extract::Policy::parse(val)?),
            ("" | "server", "url_heuristics") => cfg.url_heuristics = Some(crate::url::extract::Policy::parse(val)?),
            ("" | "server", "file_heuristics") => cfg.file_heuristics = Some(crate::heur::parse_policy(val)?),
            ("" | "server", "sim_db") => cfg.sim_db_path = Some(PathBuf::from(val)),
            ("" | "server", "sim_policy") => cfg.sim_policy = Some(crate::sim::parse_policy(val)?),
            ("" | "server", "sim_tlsh_max") => cfg.sim_tlsh_max = Some(crate::sim::parse_tlsh_max(val)?),
            ("" | "server", "sim_ssdeep_min") => cfg.sim_ssdeep_min = Some(crate::sim::parse_ssdeep_min(val)?),
            ("" | "server", "sim_budget") => cfg.sim_budget = Some(crate::sim::parse_budget(val)?),
            ("" | "server", "ml_db") => cfg.ml_db_path = Some(PathBuf::from(val)),
            ("" | "server", "ml_policy") => cfg.ml_policy = Some(crate::ml::parse_policy(val)?),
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
            ("" | "server", "image_max_pixels") => cfg.limits.max_image_pixels = val.parse().context("bad image_max_pixels")?,
            ("" | "server", "tmpdir") => cfg.tmpdir = Some(PathBuf::from(val)),
            ("" | "server", "check_interval") => cfg.check_interval = Some(Duration::from_secs(val.parse().context("bad check_interval")?)),
            ("" | "server", "read_timeout") => cfg.read_timeout = Some(Duration::from_secs(val.parse().context("bad read_timeout")?)),
            ("" | "server", "cache_size") => cfg.cache_size = Some(val.parse().context("bad cache_size")?),
            ("" | "server", "delta_cache") => cfg.delta_cache = Some(parse_bool(val)?),

            ("clamd_compat", "socket") | ("" | "server", "clamd_socket") => cfg.clamd_socket = Some(PathBuf::from(val)),
            ("clamd_compat", "tcp") | ("" | "server", "clamd_tcp") => cfg.clamd_tcp = Some(val.to_string()),
            ("icap", "tcp") | ("" | "server", "icap_tcp") => cfg.icap_tcp = Some(val.to_string()),
            ("audit", "jsonl" | "log") | ("" | "server", "audit_log") => cfg.audit_log = Some(PathBuf::from(val)),
            ("audit", "webhook" | "webhook_url") | ("" | "server", "webhook_url") => cfg.webhook_url = Some(val.to_string()),
            ("audit", "syslog" | "syslog_addr") | ("" | "server", "syslog_addr") => cfg.syslog_addr = Some(val.to_string()),

            ("" | "limits", "max_file_size") => cfg.limits.max_file_size = parse_size(val)?,
            ("" | "limits", "max_scan_size") => cfg.limits.max_scan_size = parse_size(val)?,
            ("" | "limits", "max_recursion") => cfg.limits.max_recursion = val.parse().context("bad max_recursion")?,
            ("" | "limits", "max_files") => cfg.limits.max_files = val.parse().context("bad max_files")?,
            ("" | "limits", "max_scan_time_ms" | "max_scan_ms") => cfg.limits.max_scan_ms = val.parse().context("bad max_scan_time_ms")?,
            ("" | "limits", "skip_unsized_hashes") => cfg.limits.skip_unsized_hashes = parse_bool(val)?,

            ("alerts", "encrypted") | ("", "alert_encrypted") => cfg.limits.alert_encrypted = parse_bool(val)?,
            ("alerts", "exceeds_max") | ("", "alert_exceeds_max") => cfg.limits.alert_exceeds_max = parse_bool(val)?,
            ("alerts", "macros") | ("", "alert_macros") => cfg.limits.alert_macros = parse_bool(val)?,
            ("alerts", "pdf_js") | ("", "alert_pdf_js") => cfg.limits.alert_pdf_js = parse_bool(val)?,
            ("alerts", "svg_script") | ("", "alert_svg_script") => cfg.limits.alert_svg_script = parse_bool(val)?,
            ("alerts", "polyglot") | ("", "alert_polyglot") => cfg.limits.alert_polyglot = parse_bool(val)?,
            ("alerts", "lnk") | ("", "alert_lnk") => cfg.limits.alert_lnk = parse_bool(val)?,
            ("alerts", "phishing") | ("", "phishing") => cfg.limits.phishing = crate::url::extract::Policy::parse(val).context("phishing")?,
            ("alerts", "phishing_ssl") | ("", "alert_phishing_ssl") => cfg.limits.phishing_opts.ssl = parse_bool(val)?,
            ("alerts", "phishing_cloak") | ("", "alert_phishing_cloak") => cfg.limits.phishing_opts.cloak = parse_bool(val)?,

            (sec, other) => bail!("{}:{}: unknown config key [{sec}].{other}", path.display(), lineno + 1),
        }
    }
    Ok(cfg)
}
