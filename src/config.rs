//! clamd.conf-compatible configuration file parser.

use crate::engine::Limits;
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Default)]
pub struct FileConfig {
    pub db_path: Option<PathBuf>,
    pub unix_socket: Option<PathBuf>,
    pub socket_mode: Option<u32>,
    pub tcp_addr: Option<String>,
    pub tcp_port: Option<u16>,
    pub http_addr: Option<String>,
    pub http_api_key: Option<String>,
    pub sandbox: Option<String>,
    pub threads: Option<usize>,
    pub stream_max: Option<u64>,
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

pub fn load_config(path: &Path) -> Result<FileConfig> {
    let text = std::fs::read_to_string(path).with_context(|| format!("reading config {}", path.display()))?;
    let mut cfg = FileConfig::default();
    for (lineno, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once(char::is_whitespace) else {
            bail!("{}:{}: expected 'Key Value'", path.display(), lineno + 1);
        };
        let val = val.trim().trim_matches('"');
        match key {
            "DatabaseFile" => cfg.db_path = Some(PathBuf::from(val)),
            "LocalSocket" => cfg.unix_socket = Some(PathBuf::from(val)),
            "LocalSocketMode" => {
                cfg.socket_mode = Some(u32::from_str_radix(val.trim_start_matches("0o"), 8).with_context(|| format!("bad LocalSocketMode {val:?}"))?);
            }
            "TCPAddr" => cfg.tcp_addr = Some(val.to_string()),
            "TCPSocket" => cfg.tcp_port = Some(val.parse().context("bad TCPSocket")?),
            "HttpAddr" => cfg.http_addr = Some(val.to_string()),
            "HttpApiKey" => cfg.http_api_key = Some(val.to_string()),
            "Sandbox" => cfg.sandbox = Some(val.to_string()),
            "MaxThreads" => cfg.threads = Some(val.parse().context("bad MaxThreads")?),
            "StreamMaxLength" => cfg.stream_max = Some(parse_size(val)?),
            "TemporaryDirectory" => cfg.tmpdir = Some(PathBuf::from(val)),
            "SelfCheck" => cfg.check_interval = Some(Duration::from_secs(val.parse().context("bad SelfCheck")?)),
            "ReadTimeout" => cfg.read_timeout = Some(Duration::from_secs(val.parse().context("bad ReadTimeout")?)),
            "MaxFileSize" => cfg.limits.max_file_size = parse_size(val)?,
            "MaxScanSize" => cfg.limits.max_scan_size = parse_size(val)?,
            "MaxRecursion" => cfg.limits.max_recursion = val.parse().context("bad MaxRecursion")?,
            "MaxFiles" => cfg.limits.max_files = val.parse().context("bad MaxFiles")?,
            "AlertEncrypted" | "AlertEncryptedArchive" => cfg.limits.alert_encrypted = parse_bool(val)?,
            "AlertExceedsMax" => cfg.limits.alert_exceeds_max = parse_bool(val)?,
            "AlertMacros" => cfg.limits.alert_macros = parse_bool(val)?,
            "AlertPdfJs" => cfg.limits.alert_pdf_js = parse_bool(val)?,
            "AlertSvgScript" => cfg.limits.alert_svg_script = parse_bool(val)?,
            "AlertPolyglot" => cfg.limits.alert_polyglot = parse_bool(val)?,
            "DisableCache" => {
                if parse_bool(val)? {
                    cfg.cache_size = Some(0);
                }
            }
            "CacheSize" => cfg.cache_size = Some(val.parse().context("bad CacheSize")?),
            // Gracefully ignore clamd-only directives that don't affect clamlite
            "Foreground" | "LogFile" | "LogTime" | "LogSyslog" | "PidFile" | "User" | "LocalSocketGroup"
            | "DatabaseDirectory" | "ConcurrentDatabaseReload" | "ExtendedDetectionInfo" | "MaxDirectoryRecursion" => {}
            other => bail!("{}:{}: unknown config directive {other:?}", path.display(), lineno + 1),
        }
    }
    Ok(cfg)
}
