//! Multi-feed signature and URL feed updater (`scour update`).
//!
//! Downloads curated open-source threat-intelligence feeds at runtime with ETag / `304` caching,
//! extracts recognized signature formats (`.cvd`/`.cld`, `.hdb`/`.hsb`/`.ndb`/`.ldb`/`.cdb`,
//! `.yar`/`.yara`, `.sha256`/`.sha1`/`.md5`/`.csv`), compiles them atomically into one `.scdb`,
//! and optionally triggers zero-downtime `POST /reload` on a running `scour serve`.
//!
//! URL blocklist feeds are downloaded separately (conditional requests, per-feed minimum
//! interval kept across runs, size caps, sanity checks before a copy is replaced), compiled
//! into a `.scurl` URL database and reloaded via `POST /url/reload`; `--url-only` refreshes
//! them alone. A popularity ranking is downloaded with them for the popular-domain guard, and
//! a feed whose entries have not changed for `--url-stale-days` is reported.
//!
//! An update holds a lock file in the directory it writes (FEEDS_DIR/.lock for the signature
//! feeds, FEEDS_DIR/url/.lock for the URL feeds); a second run on the same directory exits.
//!
//! No third-party signatures are bundled inside `scour` itself so the repository stays 100% Apache-2.0.

use crate::compile::{self, CompileOptions};
use crate::url::build::{self as urlbuild, FeedFormat, FeedSpec, Popular, Psl, POPULAR_MAX_BYTES, PSL_MAX_BYTES};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{BufRead, Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_DOWNLOAD_BYTES: u64 = 128 << 20;
const USER_AGENT: &str = concat!("scour/", env!("CARGO_PKG_VERSION"), " (+https://github.com/digital4you/scour)");

#[derive(Clone, Copy, Debug)]
pub struct FeedDef {
    pub id: &'static str,
    pub name: &'static str,
    pub license: &'static str,
    pub description: &'static str,
    pub default_enabled: bool,
}

pub const FEEDS: &[FeedDef] = &[
    FeedDef {
        id: "clamav",
        name: "ClamAV Official",
        license: "GPL-2.0",
        description: "Cisco Talos official ClamAV databases (via local --clamav-dir, freshclam, or --clamav-mirror)",
        default_enabled: true,
    },
    FeedDef {
        id: "malwarebazaar",
        name: "abuse.ch MalwareBazaar (recent CSV)",
        license: "CC0-1.0",
        description: "Recent MalwareBazaar malware hashes (requires free auth.abuse.ch key via --abusech-key or ABUSECH_AUTH_KEY)",
        default_enabled: false,
    },
    FeedDef {
        id: "eset",
        name: "ESET Research malware-ioc",
        license: "BSD-2-Clause",
        description: "ESET APT/ransomware YARA rules & hash IOCs (github.com/eset/malware-ioc)",
        default_enabled: true,
    },
    FeedDef {
        id: "yara-forge",
        name: "YARA-Forge Core",
        license: "Mixed OSS (see YARAHQ/yara-forge)",
        description: "Curated low-FP open-source YARA bundle (Nextron, Elastic, CISA, ESET, Mandiant)",
        default_enabled: true,
    },
    FeedDef {
        id: "yara-forge-extended",
        name: "YARA-Forge Extended",
        license: "Mixed OSS (see YARAHQ/yara-forge)",
        description: "Broader open-source YARA bundle (~2x Core rules; higher coverage, no API key required)",
        default_enabled: false,
    },
    FeedDef {
        id: "sanesecurity",
        name: "Sanesecurity ClamAV Unofficial",
        license: "GPL-2.0 / BSD",
        description: "High-signal email/upload/macro/archive ClamAV rules (foxhole_*, rogue, scam, winnow)",
        default_enabled: false,
    },
    FeedDef {
        id: "amnesty",
        name: "Amnesty Tech Investigations",
        license: "CC-BY-2.0",
        description: "Commercial spyware SHA-256 indicators (github.com/AmnestyTech/investigations)",
        default_enabled: false,
    },
    FeedDef {
        id: "scour-ml",
        name: "Scour-ML v3 Tri-Family Static ML Suite",
        license: "Apache-2.0",
        description: "Scour-trained 9-specialist zero-day tri-family ML suite (Win32, Win64, .NET, ELF, PDF, APK, PdfStruct, ApkStruct, Script)",
        default_enabled: true,
    },
    FeedDef {
        id: "ember-ml",
        name: "EMBER2024 Static ML v1 (Legacy)",
        license: "Apache-2.0",
        description: "Legacy upstream EMBER2024 6-specialist models from HuggingFace (superseded by scour-ml)",
        default_enabled: false,
    },
];

pub struct UpdateOptions {
    pub feeds: Vec<String>,
    pub feeds_dir: PathBuf,
    pub out_db: Option<PathBuf>,
    pub ml_out: Option<PathBuf>,
    pub clamav_dir: Option<PathBuf>,
    pub clamav_mirror: Option<String>,
    pub run_freshclam: bool,
    pub extra_inputs: Vec<PathBuf>,
    pub include_pua: bool,
    pub include_indicators: bool,
    pub ignore_sigs: Vec<String>,
    /// Also write the delta database `OUT.delta` from the previous inputs (`OUT.inputs`).
    pub delta: bool,
    pub abusech_key: Option<String>,
    pub reload_url: Option<String>,
    /// API key for `reload_url` and the URL database reload.
    pub api_key: Option<String>,
    /// URL feeds and database to update as well (`--url-db`).
    pub url: Option<UrlUpdateOptions>,
    /// Similarity database to update as well (`--sim-db`).
    pub sim: Option<SimUpdateOptions>,
}

/// Default minimum interval between MalwareBazaar `full.csv.zip` similarity feed fetches (6 hours).
pub const SIM_DEFAULT_INTERVAL: u64 = 6 * 3600;
const SIM_MAX_ZIP_BYTES: u64 = 512 << 20;
const SIM_MAX_CSV_BYTES: u64 = 2 << 30;

pub struct SimUpdateOptions {
    pub out_db: PathBuf,
    /// Optional local `NAME:FORMAT:FILE` lists (when empty, fetches MalwareBazaar `full.csv.zip`).
    pub inputs: Vec<String>,
    pub exclude_files: Vec<PathBuf>,
    pub default_exclude: bool,
    pub min_interval: u64,
    pub force: bool,
}

#[derive(Debug)]
pub struct SimUpdateReport {
    pub status: String,
    pub compiled: bool,
    pub samples: usize,
    pub imp: usize,
    pub tlsh: usize,
    pub ssdeep: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeedResult {
    pub id: String,
    pub status: String,
    pub files: usize,
    pub bytes: u64,
    pub verified: bool,
    pub verification: Option<String>,
    pub state: String,
    pub detail: Option<String>,
}

impl FeedResult {
    pub fn ok(
        id: impl Into<String>,
        status: impl Into<String>,
        files: usize,
        bytes: u64,
        verified: bool,
        verification: Option<&str>,
    ) -> Self {
        Self {
            id: id.into(),
            status: status.into(),
            files,
            bytes,
            verified,
            verification: verification.map(str::to_string),
            state: "ok".into(),
            detail: None,
        }
    }

    pub fn missing_dep(
        id: impl Into<String>,
        status: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            status: status.into(),
            files: 0,
            bytes: 0,
            verified: false,
            verification: None,
            state: "missing_dependency".into(),
            detail: Some(detail.into()),
        }
    }

    pub fn err(id: impl Into<String>, status: impl Into<String>) -> Self {
        let s = status.into();
        Self {
            id: id.into(),
            detail: Some(s.clone()),
            status: s,
            files: 0,
            bytes: 0,
            verified: false,
            verification: None,
            state: "error".into(),
        }
    }
}

#[derive(Debug)]
pub struct UpdateReport {
    pub feeds: Vec<FeedResult>,
    pub compiled_db: Option<PathBuf>,
    pub reloaded: bool,
    pub url: Option<UrlUpdateReport>,
    pub sim: Option<SimUpdateReport>,
    pub elapsed_ms: u64,
}

pub fn default_feed_ids() -> Vec<String> {
    FEEDS.iter().filter(|f| f.default_enabled).map(|f| f.id.to_string()).collect()
}

pub fn list_feeds_text() -> String {
    let mut s = String::from("Available signature feeds (downloaded at runtime, never bundled in scour):\n\n");
    for f in FEEDS {
        let def = if f.default_enabled { " [default]" } else { " [opt-in]" };
        s.push_str(&format!(
            "  {:<20} {} ({}){}\n                       {}\n",
            f.id, f.name, f.license, def, f.description
        ));
    }
    s.push_str("\nURL feeds (scour update --url-db FILE.scurl [--url-only] [--url-feeds LIST]):\n\n");
    for f in URL_FEEDS {
        let def = if f.default_enabled { "default" } else { "opt-in" };
        let key = match f.key {
            FeedKey::None => "",
            FeedKey::AbuseCh => ", needs --abusech-key",
            FeedKey::PhishTank => ", needs --phishtank-key and --phishtank-user",
        };
        let lists: Vec<&str> = f.lists.iter().map(|l| l.name).collect();
        s.push_str(&format!(
            "  {:<18} {} ({}) [{def}, at most every {} min{key}]\n                     lists: {}\n                     {}\n",
            f.id,
            f.name,
            f.license,
            f.min_interval / 60,
            lists.join(", "),
            f.terms
        ));
    }
    s.push_str(&format!(
        "\nThe Public Suffix List ({}) is refreshed at most daily with the URL feeds.\n\
         The popular-domain guard uses the first {} rows (--url-popular-top) of the Majestic Million\n\
         ({}, CC BY 3.0, https://majestic.com/reports/majestic-million), refreshed at most daily:\n\
         host and root-page entries for those domains (or www. plus one) are dropped and listed in\n\
         FILE.scurl.popular-dropped.tsv. The same domains are stored in the URL database for the\n\
         URL heuristics (lookalike, confusable, brand signals; 0 rows turns those signals off).\n",
        PSL_LIST.sources[0],
        urlbuild::POPULAR_DEFAULT_TOP,
        POPULAR_LIST.sources[0]
    ));
    s.push_str(
        "\nSimilarity database (scour update --sim-db FILE.scsim [--sim-only] [--sim-input NAME:FORMAT:FILE]):\n\n\
          Without --sim-input, downloads abuse.ch MalwareBazaar full.csv.zip (CC0-1.0, at most every\n\
          6 hours unless --sim-force; requires free auth.abuse.ch key via --abusech-key or\n\
          ABUSECH_AUTH_KEY) and compiles imphash + TLSH + ssdeep into FILE.scsim.\n\
          With --sim-input NAME:FORMAT:FILE (repeatable), compiles local lists with no API key.\n",
    );
    s
}

fn http_agent() -> ureq::Agent {
    let cfg = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(90)))
        .user_agent(USER_AGENT)
        .http_status_as_error(false)
        .build();
    cfg.into()
}

fn read_meta_token(dir: &Path, file: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(file))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn write_meta_token(dir: &Path, file: &str, val: &str) {
    let _ = write_atomic(&dir.join(file), val.trim().as_bytes());
}

fn read_etag(dir: &Path, key: &str) -> Option<String> {
    read_meta_token(dir, &format!(".etag_{key}"))
}

fn write_etag(dir: &Path, key: &str, etag: &str) {
    write_meta_token(dir, &format!(".etag_{key}"), etag);
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Parse an upstream SHA-256 checksum sidecar (coreutils, binary `*`, Sanesecurity `?SHA256*`,
/// BSD `SHA256 (file) = ...`, or bare 64-hex line).
pub fn parse_sha256_sidecar(text: &str, expected_filename: Option<&str>) -> Option<String> {
    let mut first_valid: Option<String> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // BSD format: SHA256 (filename) = <hex>
        if let Some((lhs, rhs)) = line.split_once('=') {
            let hex = rhs.trim();
            if is_valid_hex_len(hex, 64) {
                let low = hex.to_ascii_lowercase();
                if let Some(fname) = expected_filename {
                    if lhs.contains(fname) {
                        return Some(low);
                    }
                } else {
                    return Some(low);
                }
                if first_valid.is_none() {
                    first_valid = Some(low);
                }
                continue;
            }
        }
        let mut parts = line.split_whitespace();
        let Some(first) = parts.next() else { continue };
        if !is_valid_hex_len(first, 64) {
            continue;
        }
        let low = first.to_ascii_lowercase();
        if let Some(fname) = expected_filename {
            let rest = parts.next().unwrap_or("");
            let cleaned = rest
                .trim_start_matches("?SHA256*")
                .trim_start_matches('*')
                .trim_start_matches("./");
            if cleaned == fname || cleaned.ends_with(&format!("/{fname}")) {
                return Some(low);
            }
            if first_valid.is_none() {
                first_valid = Some(low);
            }
        } else {
            return Some(low);
        }
    }
    first_valid
}

fn write_dir_manifest(dir: &Path, entries: &[(String, String)]) -> Result<()> {
    let mut rows: Vec<_> = entries.to_vec();
    rows.sort();
    let mut out = String::new();
    for (name, digest) in rows {
        out.push_str(&digest);
        out.push_str("  ");
        out.push_str(&name);
        out.push('\n');
    }
    write_atomic(&dir.join(".manifest.sha256"), out.as_bytes())
}

/// Verify every cached signature file in `dir` against `.manifest.sha256` on disk.
/// Returns `true` only when the manifest exists, lists at least one file, and every listed
/// file's on-disk SHA-256 matches its recorded digest.
fn verify_dir_manifest(dir: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(dir.join(".manifest.sha256")) else {
        return false;
    };
    let mut count = 0usize;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        let Some((expected, name)) = line.split_once("  ") else {
            return false;
        };
        if !is_valid_hex_len(expected, 64) || name.is_empty() || name.contains('/') || name.contains('\\') {
            return false;
        }
        let Ok(bytes) = std::fs::read(dir.join(name)) else {
            return false;
        };
        if !sha256_hex(&bytes).eq_ignore_ascii_case(expected) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn rebuild_dir_manifest(dir: &Path) -> Result<()> {
    let mut entries = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || !p.is_file() {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&p) {
                entries.push((name.to_string(), sha256_hex(&bytes)));
            }
        }
    }
    write_dir_manifest(dir, &entries)
}

/// Atomically stage validated signature files into `dir`, remove stale non-dot files no longer
/// present in `staged`, and write `.manifest.sha256`. Existing cached files remain untouched
/// if validation fails before this function is called.
fn commit_staged_files(dir: &Path, staged: &[(String, Vec<u8>)]) -> Result<(usize, u64)> {
    std::fs::create_dir_all(dir)?;
    let mut keep = HashSet::with_capacity(staged.len());
    let mut manifest = Vec::with_capacity(staged.len());
    let mut total_bytes = 0u64;
    for (name, bytes) in staged {
        write_atomic(&dir.join(name), bytes)?;
        keep.insert(name.as_str());
        manifest.push((name.clone(), sha256_hex(bytes)));
        total_bytes += bytes.len() as u64;
    }
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with('.') || keep.contains(name) {
                continue;
            }
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    write_dir_manifest(dir, &manifest)?;
    Ok((staged.len(), total_bytes))
}

fn sanitize_status_field(s: &str) -> String {
    s.chars()
        .map(|c| if matches!(c, '\t' | '\n' | '\r') { ' ' } else { c })
        .collect()
}

/// Persist per-feed verification & status metadata to `feeds_dir/.feed_status` so `scour agent`
/// can report accurate integrity badges even immediately after restart.
pub fn write_feed_status_file(feeds_dir: &Path, results: &[FeedResult]) {
    let mut out = String::new();
    for r in results {
        let ver = r.verification.as_deref().unwrap_or("");
        let det = r.detail.as_deref().unwrap_or("");
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            sanitize_status_field(&r.id),
            sanitize_status_field(&r.state),
            if r.verified { 1 } else { 0 },
            sanitize_status_field(ver),
            r.files,
            r.bytes,
            sanitize_status_field(det),
            sanitize_status_field(&r.status),
        ));
    }
    let _ = write_atomic(&feeds_dir.join(".feed_status"), out.as_bytes());
}

pub fn load_feed_status_file(feeds_dir: &Path) -> Vec<FeedResult> {
    let Ok(text) = std::fs::read_to_string(feeds_dir.join(".feed_status")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 8 || cols[0].is_empty() {
            continue;
        }
        out.push(FeedResult {
            id: cols[0].to_string(),
            state: cols[1].to_string(),
            verified: cols[2] == "1",
            verification: (!cols[3].is_empty()).then(|| cols[3].to_string()),
            files: cols[4].parse().unwrap_or(0),
            bytes: cols[5].parse().unwrap_or(0),
            detail: (!cols[6].is_empty()).then(|| cols[6].to_string()),
            status: cols[7].to_string(),
        });
    }
    out
}

enum FetchOutcome {
    NotModified,
    Downloaded { bytes: Vec<u8>, etag: Option<String> },
}

fn fetch_url(agent: &ureq::Agent, url: &str, prev_etag: Option<&str>) -> Result<FetchOutcome> {
    let mut req = agent.get(url);
    if let Some(et) = prev_etag {
        req = req.header("If-None-Match", et);
    }
    let mut resp = req.call().with_context(|| format!("GET {url}"))?;
    let status = resp.status().as_u16();
    if status == 304 {
        return Ok(FetchOutcome::NotModified);
    }
    if !(200..300).contains(&status) {
        bail!("HTTP {status} fetching {url}");
    }
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let content_encoding = resp
        .headers()
        .get("content-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase());
    let expected_len: Option<u64> = if content_encoding.as_deref().is_none_or(|ce| ce.is_empty() || ce == "identity") {
        resp.headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
    } else {
        None
    };
    if let Some(cl) = expected_len
        && cl > MAX_DOWNLOAD_BYTES
    {
        bail!("download from {url} declared {cl} bytes (exceeds {} MiB limit)", MAX_DOWNLOAD_BYTES >> 20);
    }
    let mut buf = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(MAX_DOWNLOAD_BYTES + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading body from {url}"))?;
    if buf.len() as u64 > MAX_DOWNLOAD_BYTES {
        bail!("download from {url} exceeded {} MiB limit", MAX_DOWNLOAD_BYTES >> 20);
    }
    if let Some(cl) = expected_len
        && buf.len() as u64 != cl
    {
        bail!("truncated download from {url}: expected {cl} bytes, got {}", buf.len());
    }
    Ok(FetchOutcome::Downloaded { bytes: buf, etag })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GitHubAssetMeta {
    download_url: String,
    sha256: Option<String>,
    size: Option<u64>,
}

fn json_extract_str_field(obj: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let pos = obj.find(&pat)? + pat.len();
    let rest = obj[pos..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

fn json_extract_u64_field(obj: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\"");
    let pos = obj.find(&pat)? + pat.len();
    let rest = obj[pos..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse().ok()
}

/// Extract `browser_download_url`, `digest` (`sha256:...`), and `size` for `asset_name`
/// from a GitHub Releases API JSON response (zero serde dependency).
fn parse_github_release_asset(json: &str, asset_name: &str) -> Option<GitHubAssetMeta> {
    let pos = json.find("\"assets\"")? + "\"assets\"".len();
    let rest = json[pos..].trim_start().strip_prefix(':')?.trim_start();
    let arr_start = rest.find('[')?;
    let bytes = rest.as_bytes();
    let mut i = arr_start + 1;
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0usize;
    let mut obj_start: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0
                    && let Some(st) = obj_start.take()
                {
                    let obj = &rest[st..=i];
                    if json_extract_str_field(obj, "name").as_deref() == Some(asset_name)
                        && let Some(url) = json_extract_str_field(obj, "browser_download_url")
                    {
                        let sha256 = json_extract_str_field(obj, "digest")
                            .and_then(|d| d.strip_prefix("sha256:").map(|h| h.trim().to_ascii_lowercase()))
                            .filter(|h| is_valid_hex_len(h, 64));
                        let size = json_extract_u64_field(obj, "size");
                        return Some(GitHubAssetMeta {
                            download_url: url,
                            sha256,
                            size,
                        });
                    }
                }
            }
            b']' if depth == 0 => break,
            _ => {}
        }
        i += 1;
    }
    None
}

fn fetch_github_release_asset(agent: &ureq::Agent, owner_repo: &str, asset_name: &str) -> Option<GitHubAssetMeta> {
    let url = format!("https://api.github.com/repos/{owner_repo}/releases/latest");
    let mut resp = agent
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .call()
        .ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let mut body = Vec::new();
    resp.body_mut().as_reader().take(2 << 20).read_to_end(&mut body).ok()?;
    let text = std::str::from_utf8(&body).ok()?;
    parse_github_release_asset(text, asset_name)
}

fn fetch_github_branch_sha(agent: &ureq::Agent, owner_repo: &str, branch: &str) -> Option<String> {
    let url = format!("https://api.github.com/repos/{owner_repo}/commits/{branch}");
    let mut resp = agent
        .get(&url)
        .header("Accept", "application/vnd.github.sha")
        .call()
        .ok()?;
    if resp.status().as_u16() != 200 {
        return None;
    }
    let text = resp.body_mut().read_to_string().ok()?;
    let sha = text.trim().to_ascii_lowercase();
    is_valid_hex_len(&sha, 40).then_some(sha)
}

fn count_sig_files(dir: &Path) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')) {
                continue;
            }
            if p.is_dir() {
                stack.push(p);
            } else if let Ok(md) = e.metadata() {
                files += 1;
                bytes += md.len();
            }
        }
    }
    (files, bytes)
}

fn is_valid_hex_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn sanitize_flat_name(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' })
        .collect()
}

fn update_malwarebazaar(agent: &ureq::Agent, dir: &Path, auth_key: Option<&str>) -> Result<FeedResult> {
    let key = auth_key
        .map(|s| s.to_string())
        .or_else(|| std::env::var("ABUSECH_AUTH_KEY").ok())
        .filter(|s| !s.trim().is_empty());
    let Some(key) = key else {
        bail!("requires free auth key from https://auth.abuse.ch/ (pass --abusech-key or set ABUSECH_AUTH_KEY)");
    };
    std::fs::create_dir_all(dir)?;
    let url = format!("https://mb-api.abuse.ch/v2/files/exports/{}/recent.csv", key.trim());
    let manifest_ok = verify_dir_manifest(dir);
    let etag = manifest_ok.then(|| read_etag(dir, "recent_csv")).flatten();
    match fetch_url(agent, &url, etag.as_deref())? {
        FetchOutcome::NotModified => {
            let (files, bytes) = count_sig_files(dir);
            Ok(FeedResult::ok("malwarebazaar", "up-to-date (304)", files, bytes, false, Some("tls-sha256")))
        }
        FetchOutcome::Downloaded { bytes, etag } => {
            if bytes.is_empty() {
                bail!("malwarebazaar feed returned empty body");
            }
            let (files, total) = commit_staged_files(dir, &[("malwarebazaar_recent.csv".into(), bytes.clone())])?;
            if let Some(et) = etag {
                write_etag(dir, "recent_csv", &et);
            }
            let lines = bytes.iter().filter(|&&b| b == b'\n').count();
            Ok(FeedResult::ok(
                "malwarebazaar",
                format!("updated ({lines} rows)"),
                files,
                total,
                false,
                Some("tls-sha256"),
            ))
        }
    }
}

fn update_eset(agent: &ureq::Agent, dir: &Path) -> Result<FeedResult> {
    std::fs::create_dir_all(dir)?;
    let manifest_ok = verify_dir_manifest(dir);
    let remote_sha = fetch_github_branch_sha(agent, "eset/malware-ioc", "master");
    let local_sha = read_meta_token(dir, ".commit_sha");
    if manifest_ok
        && let Some(ref rsha) = remote_sha
        && local_sha.as_deref() == Some(rsha.as_str())
    {
        let (files, bytes) = count_sig_files(dir);
        return Ok(FeedResult::ok("eset", "up-to-date (git-sha verified)", files, bytes, true, Some("git-sha")));
    }

    let url = match &remote_sha {
        Some(sha) => format!("https://github.com/eset/malware-ioc/archive/{sha}.zip"),
        None => "https://github.com/eset/malware-ioc/archive/refs/heads/master.zip".to_string(),
    };
    let etag = (manifest_ok && remote_sha.is_none()).then(|| read_etag(dir, "master")).flatten();
    match fetch_url(agent, &url, etag.as_deref())? {
        FetchOutcome::NotModified => {
            let (files, bytes) = count_sig_files(dir);
            let verified = local_sha.is_some();
            Ok(FeedResult::ok(
                "eset",
                "up-to-date (304)",
                files,
                bytes,
                verified,
                Some(if verified { "git-sha" } else { "zip-crc" }),
            ))
        }
        FetchOutcome::Downloaded { bytes, etag } => {
            let mut za = zip::ZipArchive::new(Cursor::new(&bytes)).context("opening eset zip")?;
            let verified = if let Some(ref expected_sha) = remote_sha {
                let comment = std::str::from_utf8(za.comment()).unwrap_or("").trim();
                if !comment.eq_ignore_ascii_case(expected_sha) {
                    bail!("eset zip commit mismatch: expected {expected_sha}, got {comment:?}");
                }
                true
            } else {
                false
            };

            let mut staged: Vec<(String, Vec<u8>)> = Vec::new();
            let mut hashes_sha256 = HashSet::new();
            let mut hashes_sha1 = HashSet::new();
            let mut hashes_md5 = HashSet::new();

            for i in 0..za.len() {
                let mut f = za.by_index(i)?;
                if f.is_dir() {
                    continue;
                }
                let name = f.name().map(|s| s.into_owned()).unwrap_or_default();
                let stripped = name.split_once('/').map_or(name.as_str(), |(_, rest)| rest);
                let lower = stripped.to_ascii_lowercase();
                if lower.ends_with(".yar") || lower.ends_with(".yara") {
                    let mut buf = Vec::new();
                    f.by_ref().take(8 << 20).read_to_end(&mut buf)?;
                    let flat = sanitize_flat_name(stripped);
                    staged.push((flat, buf));
                } else if lower.contains("samples.sha256")
                    || lower.ends_with(".sha256")
                    || lower.contains("samples.sha1")
                    || lower.ends_with(".sha1")
                    || lower.contains("samples.md5")
                    || lower.ends_with(".md5")
                {
                    let mut text = String::new();
                    f.by_ref().take(4 << 20).read_to_string(&mut text)?;
                    let fam = stripped.split('/').next().unwrap_or("Generic");
                    let fam = sanitize_flat_name(fam);
                    for line in text.lines() {
                        let tok = line.split_whitespace().next().unwrap_or("").trim();
                        if is_valid_hex_len(tok, 64) {
                            hashes_sha256.insert((tok.to_ascii_lowercase(), fam.clone()));
                        } else if is_valid_hex_len(tok, 40) {
                            hashes_sha1.insert((tok.to_ascii_lowercase(), fam.clone()));
                        } else if is_valid_hex_len(tok, 32) {
                            hashes_md5.insert((tok.to_ascii_lowercase(), fam.clone()));
                        }
                    }
                }
            }
            for (fname, set) in [
                ("eset_iocs.sha256", &hashes_sha256),
                ("eset_iocs.sha1", &hashes_sha1),
                ("eset_iocs.md5", &hashes_md5),
            ] {
                if set.is_empty() {
                    continue;
                }
                let mut rows: Vec<_> = set.iter().collect();
                rows.sort();
                let mut out = String::new();
                for (h, fam) in rows {
                    out.push_str(h);
                    out.push_str(" ESET.");
                    out.push_str(fam);
                    out.push('\n');
                }
                staged.push((fname.to_string(), out.into_bytes()));
            }
            if staged.is_empty() {
                bail!("eset archive contained no usable YARA or hash IOC files");
            }
            let (nfiles, total_bytes) = commit_staged_files(dir, &staged)?;
            if let Some(sha) = remote_sha {
                write_meta_token(dir, ".commit_sha", &sha);
            }
            if let Some(et) = etag {
                write_etag(dir, "master", &et);
            }
            let vtag = if verified { "git-sha" } else { "zip-crc" };
            Ok(FeedResult::ok(
                "eset",
                format!(
                    "updated ({nfiles} files, {} sha256 / {} sha1 / {} md5, {vtag} verified)",
                    hashes_sha256.len(),
                    hashes_sha1.len(),
                    hashes_md5.len()
                ),
                nfiles,
                total_bytes,
                verified,
                Some(vtag),
            ))
        }
    }
}

fn update_yara_forge_tier(agent: &ureq::Agent, dir: &Path, id: &str, tier: &str) -> Result<FeedResult> {
    std::fs::create_dir_all(dir)?;
    let asset_name = format!("yara-forge-rules-{tier}.zip");
    let manifest_ok = verify_dir_manifest(dir);
    let release_meta = fetch_github_release_asset(agent, "YARAHQ/yara-forge", &asset_name);
    let stored_sha = read_meta_token(dir, &format!(".sha256_{tier}"));

    if manifest_ok
        && let Some(ref meta) = release_meta
        && let Some(ref remote_sha) = meta.sha256
        && stored_sha.as_deref() == Some(remote_sha.as_str())
    {
        let (files, bytes) = count_sig_files(dir);
        return Ok(FeedResult::ok(id, "up-to-date (sha256 verified)", files, bytes, true, Some("sha256")));
    }

    let url = release_meta
        .as_ref()
        .map(|m| m.download_url.clone())
        .unwrap_or_else(|| format!("https://github.com/YARAHQ/yara-forge/releases/latest/download/{asset_name}"));
    let etag = (manifest_ok && release_meta.as_ref().and_then(|m| m.sha256.as_ref()).is_none())
        .then(|| read_etag(dir, tier))
        .flatten();
    match fetch_url(agent, &url, etag.as_deref())? {
        FetchOutcome::NotModified => {
            let (files, bytes) = count_sig_files(dir);
            let verified = stored_sha.is_some();
            Ok(FeedResult::ok(
                id,
                "up-to-date (304)",
                files,
                bytes,
                verified,
                Some(if verified { "sha256" } else { "zip-crc" }),
            ))
        }
        FetchOutcome::Downloaded { bytes, etag } => {
            let mut verified = false;
            if let Some(ref meta) = release_meta {
                if let Some(exp_size) = meta.size
                    && bytes.len() as u64 != exp_size
                {
                    bail!("{id} size mismatch: expected {exp_size} bytes, got {}", bytes.len());
                }
                if let Some(ref expected_sha) = meta.sha256 {
                    let got = sha256_hex(&bytes);
                    if !got.eq_ignore_ascii_case(expected_sha) {
                        bail!("{id} SHA-256 mismatch: expected {expected_sha}, got {got}");
                    }
                    verified = true;
                }
            }
            let mut za = zip::ZipArchive::new(Cursor::new(&bytes)).with_context(|| format!("opening {id} zip"))?;
            let mut staged: Vec<(String, Vec<u8>)> = Vec::new();
            for i in 0..za.len() {
                let mut f = za.by_index(i)?;
                if f.is_dir() {
                    continue;
                }
                let name = f.name().map(|s| s.into_owned()).unwrap_or_default();
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".yar") || lower.ends_with(".yara") {
                    let mut buf = Vec::new();
                    f.by_ref().take(128 << 20).read_to_end(&mut buf)?;
                    let fallback = format!("yara-forge-{tier}.yar");
                    let base = Path::new(&name)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(&fallback);
                    staged.push((sanitize_flat_name(base), buf));
                }
            }
            if staged.is_empty() {
                bail!("{id} archive contained no .yar files");
            }
            let (nfiles, total_bytes) = commit_staged_files(dir, &staged)?;
            if let Some(sha) = release_meta.and_then(|m| m.sha256) {
                write_meta_token(dir, &format!(".sha256_{tier}"), &sha);
            }
            if let Some(et) = etag {
                write_etag(dir, tier, &et);
            }
            let vtag = if verified { "sha256" } else { "zip-crc" };
            Ok(FeedResult::ok(
                id,
                format!("updated ({nfiles} bundles, {:.1} MiB, {vtag} verified)", total_bytes as f64 / 1048576.0),
                nfiles,
                total_bytes,
                verified,
                Some(vtag),
            ))
        }
    }
}

fn update_sanesecurity(agent: &ureq::Agent, dir: &Path) -> Result<FeedResult> {
    std::fs::create_dir_all(dir)?;
    const MIRRORS: &[&str] = &[
        "https://mirror.rollernet.us/sanesecurity",
        "https://ftp.swin.edu.au/sanesecurity",
    ];
    const FILES: &[&str] = &[
        "foxhole_generic.cdb",
        "foxhole_filename.cdb",
        "rogue.hdb",
        "scam.ndb",
        "junk.ndb",
        "winnow_malware.hdb",
    ];
    let manifest_ok = verify_dir_manifest(dir);
    let mut updated = 0usize;
    let mut not_mod = 0usize;
    let mut failed = 0usize;
    let mut verified_all = true;
    for fname in FILES {
        let etag = (manifest_ok && dir.join(fname).is_file()).then(|| read_etag(dir, fname)).flatten();
        let mut ok = false;
        for m in MIRRORS {
            let url = format!("{m}/{fname}");
            match fetch_url(agent, &url, etag.as_deref()) {
                Ok(FetchOutcome::NotModified) => {
                    not_mod += 1;
                    ok = true;
                    break;
                }
                Ok(FetchOutcome::Downloaded { bytes, etag }) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    // Verify upstream .sha256 sidecar before accepting the downloaded database
                    let sha_url = format!("{url}.sha256");
                    match fetch_url(agent, &sha_url, None) {
                        Ok(FetchOutcome::Downloaded { bytes: sha_bytes, .. }) => {
                            let sidecar = String::from_utf8_lossy(&sha_bytes);
                            if let Some(expected) = parse_sha256_sidecar(&sidecar, Some(fname)) {
                                let got = sha256_hex(&bytes);
                                if !got.eq_ignore_ascii_case(&expected) {
                                    eprintln!(
                                        "scour update: [sanesecurity] SHA-256 mismatch on {url} (expected {expected}, got {got}); trying next mirror"
                                    );
                                    continue;
                                }
                            } else {
                                verified_all = false;
                            }
                        }
                        _ => {
                            verified_all = false;
                        }
                    }
                    write_atomic(&dir.join(fname), &bytes)?;
                    if let Some(et) = etag {
                        write_etag(dir, fname, &et);
                    }
                    updated += 1;
                    ok = true;
                    break;
                }
                Err(_) => continue,
            }
        }
        if !ok {
            failed += 1;
        }
    }
    let _ = rebuild_dir_manifest(dir);
    let (files, bytes) = count_sig_files(dir);
    if files == 0 && failed > 0 {
        bail!("all Sanesecurity mirrors failed");
    }
    let verified = verified_all && failed == 0 && files > 0;
    Ok(FeedResult::ok(
        "sanesecurity",
        format!(
            "updated {updated}, unchanged {not_mod}, failed {failed}{}",
            if verified { " (sha256 verified)" } else { "" }
        ),
        files,
        bytes,
        verified,
        verified.then_some("sha256"),
    ))
}

fn update_amnesty(agent: &ureq::Agent, dir: &Path) -> Result<FeedResult> {
    std::fs::create_dir_all(dir)?;
    let manifest_ok = verify_dir_manifest(dir);
    let remote_sha = fetch_github_branch_sha(agent, "AmnestyTech/investigations", "master");
    let local_sha = read_meta_token(dir, ".commit_sha");
    if manifest_ok
        && let Some(ref rsha) = remote_sha
        && local_sha.as_deref() == Some(rsha.as_str())
    {
        let (files, bytes) = count_sig_files(dir);
        return Ok(FeedResult::ok("amnesty", "up-to-date (git-sha verified)", files, bytes, true, Some("git-sha")));
    }

    let url = match &remote_sha {
        Some(sha) => format!("https://github.com/AmnestyTech/investigations/archive/{sha}.zip"),
        None => "https://github.com/AmnestyTech/investigations/archive/refs/heads/master.zip".to_string(),
    };
    let etag = (manifest_ok && remote_sha.is_none()).then(|| read_etag(dir, "master")).flatten();
    match fetch_url(agent, &url, etag.as_deref())? {
        FetchOutcome::NotModified => {
            let (files, bytes) = count_sig_files(dir);
            let verified = local_sha.is_some();
            Ok(FeedResult::ok(
                "amnesty",
                "up-to-date (304)",
                files,
                bytes,
                verified,
                Some(if verified { "git-sha" } else { "zip-crc" }),
            ))
        }
        FetchOutcome::Downloaded { bytes, etag } => {
            let mut za = zip::ZipArchive::new(Cursor::new(&bytes)).context("opening amnesty zip")?;
            let verified = if let Some(ref expected_sha) = remote_sha {
                let comment = std::str::from_utf8(za.comment()).unwrap_or("").trim();
                if !comment.eq_ignore_ascii_case(expected_sha) {
                    bail!("amnesty zip commit mismatch: expected {expected_sha}, got {comment:?}");
                }
                true
            } else {
                false
            };

            let mut sha256s: HashSet<(String, String)> = HashSet::new();
            for i in 0..za.len() {
                let mut f = za.by_index(i)?;
                if f.is_dir() {
                    continue;
                }
                let name = f.name().map(|s| s.into_owned()).unwrap_or_default();
                let stripped = name.split_once('/').map_or(name.as_str(), |(_, rest)| rest);
                let lower = stripped.to_ascii_lowercase();
                if !(lower.ends_with(".csv") || lower.ends_with(".stix2") || lower.ends_with(".txt")) {
                    continue;
                }
                let mut text = String::new();
                if f.by_ref().take(8 << 20).read_to_string(&mut text).is_err() {
                    continue;
                }
                let case_name = stripped.split('/').next().unwrap_or("Spyware");
                let case_name = sanitize_flat_name(case_name);
                for tok in text.split(|c: char| !c.is_ascii_hexdigit()) {
                    if is_valid_hex_len(tok, 64) {
                        sha256s.insert((tok.to_ascii_lowercase(), case_name.clone()));
                    }
                }
            }
            let mut rows: Vec<_> = sha256s.into_iter().collect();
            rows.sort();
            let mut out = String::new();
            for (h, case_name) in &rows {
                out.push_str(h);
                out.push_str(" AmnestyTech.");
                out.push_str(case_name);
                out.push('\n');
            }
            if rows.is_empty() {
                bail!("amnesty archive contained no SHA-256 indicators");
            }
            let (nfiles, total_bytes) = commit_staged_files(dir, &[("amnesty_iocs.sha256".into(), out.into_bytes())])?;
            if let Some(sha) = remote_sha {
                write_meta_token(dir, ".commit_sha", &sha);
            }
            if let Some(et) = etag {
                write_etag(dir, "master", &et);
            }
            let vtag = if verified { "git-sha" } else { "zip-crc" };
            Ok(FeedResult::ok(
                "amnesty",
                format!("updated ({} sha256, {vtag} verified)", rows.len()),
                nfiles,
                total_bytes,
                verified,
                Some(vtag),
            ))
        }
    }
}

fn update_clamav(
    agent: &ureq::Agent,
    dir: &Path,
    clamav_dir: Option<&Path>,
    mirror: Option<&str>,
    run_freshclam: bool,
) -> Result<(FeedResult, Option<PathBuf>)> {
    if let Some(m) = mirror {
        std::fs::create_dir_all(dir)?;
        let base = m.trim_end_matches('/');
        let manifest_ok = verify_dir_manifest(dir);
        let mut updated = 0usize;
        let mut not_mod = 0usize;
        for fname in ["main.cvd", "daily.cvd"] {
            let etag = (manifest_ok && dir.join(fname).is_file()).then(|| read_etag(dir, fname)).flatten();
            let url = format!("{base}/{fname}");
            match fetch_url(agent, &url, etag.as_deref())? {
                FetchOutcome::NotModified => not_mod += 1,
                FetchOutcome::Downloaded { bytes, etag } => {
                    if bytes.len() < 512 || !bytes.starts_with(b"ClamAV-VDB:") {
                        bail!("invalid ClamAV CVD header from {url}");
                    }
                    write_atomic(&dir.join(fname), &bytes)?;
                    if let Some(et) = etag {
                        write_etag(dir, fname, &et);
                    }
                    updated += 1;
                }
            }
        }
        let _ = rebuild_dir_manifest(dir);
        let (files, bytes) = count_sig_files(dir);
        return Ok((
            FeedResult::ok(
                "clamav",
                format!("mirror updated {updated}, unchanged {not_mod}"),
                files,
                bytes,
                files > 0,
                Some("cvd"),
            ),
            Some(dir.to_path_buf()),
        ));
    }

    if let Some(cd) = clamav_dir {
        if run_freshclam {
            let _ = std::process::Command::new("freshclam").status();
        }
        if !cd.exists() {
            bail!("--clamav-dir {} does not exist", cd.display());
        }
        let (files, bytes) = count_sig_files(cd);
        return Ok((
            FeedResult::ok("clamav", format!("local dir ({})", cd.display()), files, bytes, files > 0, Some("cvd")),
            Some(cd.to_path_buf()),
        ));
    }

    // Try system /var/lib/clamav if present, otherwise try freshclam into feeds/clamav
    let sys_dir = Path::new("/var/lib/clamav");
    if sys_dir.exists() {
        let (files, bytes) = count_sig_files(sys_dir);
        if files > 0 {
            return Ok((
                FeedResult::ok("clamav", "system /var/lib/clamav", files, bytes, true, Some("cvd")),
                Some(sys_dir.to_path_buf()),
            ));
        }
    }
    if run_freshclam {
        std::fs::create_dir_all(dir)?;
        let conf_path = dir.join(".freshclam.conf");
        let dir_str = dir.to_string_lossy();
        let conf = format!(
            "DatabaseMirror database.clamav.net\n\
             DNSDatabaseInfo current.cvd.clamav.net\n\
             DatabaseDirectory {dir_str}\n\
             Foreground yes\n"
        );
        let _ = write_atomic(&conf_path, conf.as_bytes());
        let st = std::process::Command::new("freshclam")
            .arg(format!("--config-file={}", conf_path.display()))
            .arg(format!("--datadir={dir_str}"))
            .arg("--stdout")
            .status();
        if let Ok(s) = st && s.success() {
            let (files, bytes) = count_sig_files(dir);
            if files > 0 {
                return Ok((
                    FeedResult::ok("clamav", "updated via freshclam", files, bytes, true, Some("cvd")),
                    Some(dir.to_path_buf()),
                ));
            }
        }
        // Keep previously downloaded CVDs if freshclam hit a transient error or rate limit
        let (files, bytes) = count_sig_files(dir);
        if files > 0 {
            return Ok((
                FeedResult::ok("clamav", "cached local CVDs", files, bytes, true, Some("cvd")),
                Some(dir.to_path_buf()),
            ));
        }
    }
    Ok((
        FeedResult::missing_dep(
            "clamav",
            "skipped (no freshclam, --clamav-dir, or --clamav-mirror)",
            "freshclam missing",
        ),
        None,
    ))
}

/// Pinned Scour-ML v3.0.0 9-specialist tri-family Apache-2.0 `.scml` v2 bundle hosted on `digital4you/scour`.
const SCOUR_ML_V3_URL: &str =
    "https://github.com/digital4you/scour/releases/download/ml-v3.0.0/scour-ml-v3.scml";
const SCOUR_ML_V3_FNAME: &str = "scour-ml-v3.scml";
const SCOUR_ML_V3_SHA256: &str =
    "dcfa0df988b2f129a0e188f19b11e0c4c89b88edaf0b086466065898d2e0d67e";

fn update_scour_ml(agent: &ureq::Agent, dir: &Path, ml_out: &Path) -> Result<(FeedResult, bool)> {
    std::fs::create_dir_all(dir)?;
    if let Some(parent) = ml_out.parent() && !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    let cached_path = dir.join(SCOUR_ML_V3_FNAME);
    let out_valid = std::fs::read(ml_out)
        .ok()
        .is_some_and(|b| sha256_hex(&b).eq_ignore_ascii_case(SCOUR_ML_V3_SHA256));
    if out_valid {
        let len = std::fs::metadata(ml_out).map(|m| m.len()).unwrap_or(0);
        return Ok((
            FeedResult::ok(
                "scour-ml",
                "up-to-date (Scour-ML v3.0.0, 9 specialists, sha256+blake3 verified)",
                9,
                len,
                true,
                Some("sha256"),
            ),
            false,
        ));
    }

    let bytes = match std::fs::read(&cached_path) {
        Ok(b) if sha256_hex(&b).eq_ignore_ascii_case(SCOUR_ML_V3_SHA256) => b,
        _ => match fetch_url(agent, SCOUR_ML_V3_URL, None)? {
            FetchOutcome::Downloaded { bytes, .. } => {
                let got = sha256_hex(&bytes);
                if !got.eq_ignore_ascii_case(SCOUR_ML_V3_SHA256) {
                    bail!(
                        "scour-ml SHA-256 mismatch for {SCOUR_ML_V3_FNAME}: expected {SCOUR_ML_V3_SHA256}, got {got}"
                    );
                }
                write_atomic(&cached_path, &bytes)?;
                bytes
            }
            FetchOutcome::NotModified => {
                bail!("unexpected 304 for {SCOUR_ML_V3_FNAME} without local cache");
            }
        },
    };

    // Verify internal BLAKE3 integrity and `.scml` v2 bundle schema before installing atomically.
    let bundle = crate::ml::MlBundle::from_bytes(&bytes)
        .context("verifying downloaded Scour-ML v3 bundle")?;
    let n_models = bundle.models.len();
    write_atomic(ml_out, &bytes)?;
    Ok((
        FeedResult::ok(
            "scour-ml",
            format!("installed Scour-ML v3.0.0 ({n_models} specialists, sha256+blake3 verified)"),
            n_models,
            bytes.len() as u64,
            true,
            Some("sha256"),
        ),
        true,
    ))
}

/// Pinned official Apache-2.0 EMBER2024 specialist LightGBM models from
/// `https://huggingface.co/joyce8/EMBER2024-benchmark-models`.
const EMBER_ML_BASE_URL: &str = "https://huggingface.co/joyce8/EMBER2024-benchmark-models/resolve/main";
const EMBER_ML_MODELS: &[(crate::ml::ModelKind, &str, &str)] = &[
    (
        crate::ml::ModelKind::Win32,
        "EMBER2024_Win32.model",
        "b1e9fc174e4fcc6c0aba3ff29eb6d96ee9e240057f76940a8a1d6009ac0a4267",
    ),
    (
        crate::ml::ModelKind::Win64,
        "EMBER2024_Win64.model",
        "8eddddc26eb346d74810a0dfcc672342eca5709ece4da259934d6d3c77ca971b",
    ),
    (
        crate::ml::ModelKind::DotNet,
        "EMBER2024_Dot_Net.model",
        "cbd91b4a823d5dac3f56f38640a5599836501ccbd4fcce273d28c9aed0afc24c",
    ),
    (
        crate::ml::ModelKind::Elf,
        "EMBER2024_ELF.model",
        "8e4072938955ac6020f80bca6cff7c12e97865102d578b3099e2011048eb9c43",
    ),
    (
        crate::ml::ModelKind::Pdf,
        "EMBER2024_PDF.model",
        "a7e30eb883f8918cf28aaa98b6124cf2eb25a98ea3d58f3053a4fb49e24c3161",
    ),
    (
        crate::ml::ModelKind::Apk,
        "EMBER2024_APK.model",
        "a13274463201e7d3ddec74b098350051266fcf0812aff302617397f1765cbc90",
    ),
];

fn update_ember_ml(agent: &ureq::Agent, dir: &Path, ml_out: &Path) -> Result<(FeedResult, bool)> {
    std::fs::create_dir_all(dir)?;
    if let Some(parent) = ml_out.parent() && !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }

    let mut downloaded = 0usize;
    let mut cached = 0usize;
    let mut specs = Vec::with_capacity(EMBER_ML_MODELS.len());

    for &(kind, fname, expected_sha256) in EMBER_ML_MODELS {
        let local_path = dir.join(fname);
        let cache_valid = std::fs::read(&local_path)
            .ok()
            .is_some_and(|b| sha256_hex(&b).eq_ignore_ascii_case(expected_sha256));

        if cache_valid {
            cached += 1;
        } else {
            let url = format!("{EMBER_ML_BASE_URL}/{fname}");
            match fetch_url(agent, &url, None)? {
                FetchOutcome::Downloaded { bytes, .. } => {
                    let got = sha256_hex(&bytes);
                    if !got.eq_ignore_ascii_case(expected_sha256) {
                        bail!("ember-ml SHA-256 mismatch for {fname}: expected {expected_sha256}, got {got}");
                    }
                    write_atomic(&local_path, &bytes)?;
                    downloaded += 1;
                }
                FetchOutcome::NotModified => {
                    bail!("unexpected 304 for {fname} without local cache");
                }
            }
        }
        specs.push(crate::ml::CompileSpec {
            kind,
            path: local_path,
            threshold_report: crate::ml::default_report_threshold(kind),
            threshold_alert: crate::ml::default_alert_threshold(kind),
        });
    }

    let need_compile = downloaded > 0 || !ml_out.is_file() || crate::ml::MlBundle::load_file(ml_out).is_err();
    let bundle_bytes = if need_compile {
        crate::ml::compile_bundle(&specs, "scour-ml v1 (EMBER2024 Apache-2.0, 6 specialists)", ml_out)? as u64
    } else {
        std::fs::metadata(ml_out).map(|m| m.len()).unwrap_or(0)
    };

    let status = if downloaded > 0 {
        format!("downloaded {downloaded}, cached {cached}, compiled ml.scml (sha256 verified)")
    } else if need_compile {
        format!("compiled {cached} cached models into ml.scml (sha256 verified)")
    } else {
        format!("up-to-date ({cached} specialists, sha256 verified)")
    };

    Ok((
        FeedResult::ok("ember-ml", status, EMBER_ML_MODELS.len(), bundle_bytes, true, Some("sha256")),
        need_compile,
    ))
}

fn remove_if_present(p: &Path) -> Result<()> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("removing {}", p.display())),
        _ => Ok(()),
    }
}

fn trigger_reload(agent: &ureq::Agent, url: &str, api_key: Option<&str>) -> Result<()> {
    let mut req = agent.post(url);
    if let Some(k) = api_key {
        req = req.header("X-API-Key", k);
    }
    let resp = req.send_empty().with_context(|| format!("POST {url}"))?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        bail!("reload endpoint {url} returned HTTP {status}");
    }
    Ok(())
}

#[optimize(size)]
pub fn run_update(opts: &UpdateOptions) -> Result<UpdateReport> {
    let started = Instant::now();
    std::fs::create_dir_all(&opts.feeds_dir)
        .with_context(|| format!("creating feeds dir {}", opts.feeds_dir.display()))?;
    let agent = http_agent();

    // URL and similarity feeds: independent of signature feeds.
    let url = opts
        .url
        .as_ref()
        .map(|u| update_urls(&agent, &opts.feeds_dir, opts.abusech_key.as_deref(), opts.api_key.as_deref(), u));
    let sim = opts
        .sim
        .as_ref()
        .map(|s| update_sim(&opts.feeds_dir, opts.abusech_key.as_deref(), s));

    let _lock = if opts.feeds.is_empty() && opts.out_db.is_none() { None } else { Some(lock_dir(&opts.feeds_dir, "signature feeds")?) };
    let mut results = Vec::new();
    let mut compile_inputs: Vec<PathBuf> = Vec::new();
    let mut ml_updated = false;
    let default_ml_out = opts
        .ml_out
        .clone()
        .or_else(|| {
            opts.out_db
                .as_ref()
                .and_then(|p| p.parent())
                .map(|d| d.join("ml.scml"))
        })
        .unwrap_or_else(|| opts.feeds_dir.join("ml.scml"));

    for feed_id in &opts.feeds {
        let id = feed_id.trim().to_ascii_lowercase();
        let fdir = opts.feeds_dir.join(&id);
        let res = match id.as_str() {
            "clamav" => {
                match update_clamav(
                    &agent,
                    &fdir,
                    opts.clamav_dir.as_deref(),
                    opts.clamav_mirror.as_deref(),
                    opts.run_freshclam,
                ) {
                    Ok((r, Some(p))) => {
                        compile_inputs.push(p);
                        r
                    }
                    Ok((r, None)) => r,
                    Err(e) => FeedResult::err(id.clone(), format!("error: {e:#}")),
                }
            }
            "malwarebazaar" => match update_malwarebazaar(&agent, &fdir, opts.abusech_key.as_deref()) {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult::err(id.clone(), format!("error: {e:#}")),
            },
            "eset" => match update_eset(&agent, &fdir) {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult::err(id.clone(), format!("error: {e:#}")),
            },
            "yara-forge" => match update_yara_forge_tier(&agent, &fdir, "yara-forge", "core") {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult::err(id.clone(), format!("error: {e:#}")),
            },
            "yara-forge-extended" => match update_yara_forge_tier(&agent, &fdir, "yara-forge-extended", "extended") {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult::err(id.clone(), format!("error: {e:#}")),
            },
            "sanesecurity" => match update_sanesecurity(&agent, &fdir) {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult::err(id.clone(), format!("error: {e:#}")),
            },
            "amnesty" => match update_amnesty(&agent, &fdir) {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult::err(id.clone(), format!("error: {e:#}")),
            },
            "scour-ml" => match update_scour_ml(&agent, &fdir, &default_ml_out) {
                Ok((r, updated)) => {
                    ml_updated |= updated;
                    r
                }
                Err(e) => FeedResult::err(id.clone(), format!("error: {e:#}")),
            },
            "ember-ml" => match update_ember_ml(&agent, &fdir, &default_ml_out) {
                Ok((r, updated)) => {
                    ml_updated |= updated;
                    r
                }
                Err(e) => FeedResult::err(id.clone(), format!("error: {e:#}")),
            },
            other => bail!("unknown feed '{other}' (run `scour update --list-feeds` to see available feeds)"),
        };
        eprintln!("scour update: [{:<19}] {} ({} files)", res.id, res.status, res.files);
        results.push(res);
    }

    compile_inputs.extend(opts.extra_inputs.iter().cloned());

    // Layer 7A: Automatically include local Auto-YARA vaccines (`<feeds_dir>/vaccines/*.yar`)
    let vaccines_dir = opts.feeds_dir.join("vaccines");
    if vaccines_dir.is_dir() {
        let has_vaccines = std::fs::read_dir(&vaccines_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"))
            });
        if has_vaccines {
            compile_inputs.push(vaccines_dir);
        }
    }

    // Record update timestamp and per-feed integrity status metadata
    if !opts.feeds.is_empty() {
        let _ = write_atomic(&opts.feeds_dir.join(".last_update"), format!("{}\n", unix_now()).as_bytes());
        write_feed_status_file(&opts.feeds_dir, &results);
    }

    let mut compiled_db = None;
    if let Some(out) = &opts.out_db {
        if compile_inputs.is_empty()
            && !ml_updated
            && !results.iter().any(|r| (r.id == "scour-ml" || r.id == "ember-ml") && r.state == "ok")
        {
            bail!("no signature feeds available to compile");
        }
        if !compile_inputs.is_empty() {
        if let Some(parent) = out.parent() && !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
        let copts = CompileOptions {
            include_pua: opts.include_pua,
            skip_yara_indicators: !opts.include_indicators,
            ignore_sigs: opts.ignore_sigs.clone(),
        };
        let (delta_path, index_path) = (crate::delta::delta_path(out), crate::delta::index_path(out));
        let index_tmp = index_path.with_extension("inputs.tmp");
        if opts.delta {
            // The delta goes in place before the database it leads to, the index of these
            // inputs after it.
            let t = Instant::now();
            let new = match crate::delta::InputIndex::read(&index_path) {
                Ok(old) => {
                    let (new, refused) = compile::compile_delta_from(old, &compile_inputs, &delta_path, copts.clone())?;
                    match refused {
                        None => eprintln!("scour update: wrote delta database {} in {:.1}s", delta_path.display(), t.elapsed().as_secs_f64()),
                        Some(why) => eprintln!("scour update: no delta database: {why}"),
                    }
                    new
                }
                Err(e) => {
                    eprintln!("scour update: no delta database: no index of the previous inputs ({e:#})");
                    remove_if_present(&delta_path)?;
                    crate::delta::InputIndex::build(&compile::expand_inputs(&compile_inputs)?, &copts)?
                }
            };
            new.write(&index_tmp)?;
        } else {
            remove_if_present(&delta_path)?;
            remove_if_present(&index_path)?;
        }
        eprintln!("scour update: compiling {} source(s) into {}...", compile_inputs.len(), out.display());
        compile::compile_with_opts(&compile_inputs, out, copts)?;
        if opts.delta {
            std::fs::rename(&index_tmp, &index_path).with_context(|| format!("renaming {}", index_tmp.display()))?;
        }
        compiled_db = Some(out.clone());
        }
    }

    let mut reloaded = false;
    if let Some(url) = &opts.reload_url {
        if compiled_db.is_some() {
            trigger_reload(&agent, url, opts.api_key.as_deref())?;
            eprintln!("scour update: triggered live reload at {url}");
            reloaded = true;
        }
        if ml_updated || default_ml_out.is_file() {
            let ml_reload_url = if let Some(base) = url.strip_suffix("/reload") {
                format!("{base}/ml/reload")
            } else {
                format!("{}/ml/reload", url.trim_end_matches('/'))
            };
            if trigger_reload(&agent, &ml_reload_url, opts.api_key.as_deref()).is_ok() {
                eprintln!("scour update: triggered live ML reload at {ml_reload_url}");
                reloaded = true;
            }
        }
    }

    Ok(UpdateReport {
        feeds: results,
        compiled_db,
        reloaded,
        url: url.transpose()?,
        sim: sim.transpose()?,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn sim_inputs(out: &Path, o: &crate::sim::build::CompileOptions) -> String {
    let stat = |p: &Path| match std::fs::metadata(p) {
        Ok(md) => {
            let ns = md.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
            format!("{} {} {ns}", p.display(), md.len())
        }
        Err(_) => format!("{} missing", p.display()),
    };
    let mut s = format!("scour {}\nout {}\ndefault_exclude {}\n", env!("CARGO_PKG_VERSION"), stat(out), o.default_exclude);
    for f in &o.feeds {
        s.push_str(&format!("feed {} {} {}\n", f.name, f.format.name(), stat(&f.path)));
    }
    for p in &o.exclude_files {
        s.push_str(&format!("exclude {}\n", stat(p)));
    }
    s
}

/// Stream MalwareBazaar's `full.csv.zip` export to disk and extract its CSV member into `dest`.
fn fetch_malwarebazaar_sim_csv(dir: &Path, key: &str, dest: &Path) -> Result<String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(20)))
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .timeout_global(Some(Duration::from_secs(600)))
        .user_agent(USER_AGENT)
        .http_status_as_error(false)
        .build()
        .into();
    let url = format!("https://mb-api.abuse.ch/v2/files/exports/{key}/full.csv.zip");
    let etag = read_etag(dir, "mb_full_csv_zip");
    let mut req = agent.get(&url);
    if let Some(et) = etag.as_deref() {
        req = req.header("If-None-Match", et);
    }
    let mut resp = req.call().map_err(|e| anyhow::anyhow!("{}", e.to_string().replace(key, "***")))?;
    let status = resp.status().as_u16();
    if status == 304 && dest.is_file() {
        return Ok("up-to-date (304)".into());
    }
    if !(200..300).contains(&status) {
        bail!("HTTP {status} fetching MalwareBazaar full.csv.zip");
    }
    let new_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let zip_tmp = dir.join(format!(".full.csv.zip.tmp-{}", std::process::id()));
    let csv_tmp = dir.join(format!(".malwarebazaar_full.csv.tmp-{}", std::process::id()));
    let res = (|| -> Result<u64> {
        {
            let mut zf = std::fs::File::create(&zip_tmp).with_context(|| format!("creating {}", zip_tmp.display()))?;
            let copied = std::io::copy(&mut resp.body_mut().as_reader().take(SIM_MAX_ZIP_BYTES + 1), &mut zf)
                .context("streaming MalwareBazaar full.csv.zip")?;
            if copied > SIM_MAX_ZIP_BYTES {
                bail!("MalwareBazaar full.csv.zip exceeded {} MiB limit", SIM_MAX_ZIP_BYTES >> 20);
            }
            if copied < 64 {
                bail!("MalwareBazaar full.csv.zip response too small ({copied} bytes)");
            }
        }
        let zf = std::fs::File::open(&zip_tmp)?;
        let mut za = zip::ZipArchive::new(zf).context("opening MalwareBazaar full.csv.zip")?;
        let mut extracted: Option<u64> = None;
        for i in 0..za.len() {
            let mut entry = za.by_index(i)?;
            if entry.is_dir() {
                continue;
            }
            let name = entry.name().map(|s| s.into_owned()).unwrap_or_default();
            if name.to_ascii_lowercase().ends_with(".csv") {
                let mut cf = std::fs::File::create(&csv_tmp).with_context(|| format!("creating {}", csv_tmp.display()))?;
                let n = std::io::copy(&mut entry.by_ref().take(SIM_MAX_CSV_BYTES + 1), &mut cf)
                    .context("extracting MalwareBazaar full.csv")?;
                if n > SIM_MAX_CSV_BYTES {
                    bail!("MalwareBazaar full.csv exceeded {} MiB limit", SIM_MAX_CSV_BYTES >> 20);
                }
                if n < 64 {
                    bail!("MalwareBazaar full.csv too small ({n} bytes)");
                }
                cf.sync_all()?;
                extracted = Some(n);
                break;
            }
        }
        let Some(bytes) = extracted else {
            bail!("MalwareBazaar full.csv.zip contained no .csv file");
        };
        std::fs::rename(&csv_tmp, dest).with_context(|| format!("renaming {} to {}", csv_tmp.display(), dest.display()))?;
        Ok(bytes)
    })();
    let _ = std::fs::remove_file(&zip_tmp);
    let _ = std::fs::remove_file(&csv_tmp);
    let csv_bytes = res?;
    if let Some(et) = new_etag {
        write_etag(dir, "mb_full_csv_zip", &et);
    }
    Ok(format!("updated ({:.1} MiB CSV)", csv_bytes as f64 / 1048576.0))
}

/// Update similarity feeds (MalwareBazaar `full.csv.zip` or explicit `--sim-input` lists) and
/// compile them atomically into `s.out_db` whenever inputs changed.
fn update_sim(feeds_dir: &Path, abusech_key: Option<&str>, s: &SimUpdateOptions) -> Result<SimUpdateReport> {
    let dir = feeds_dir.join("sim");
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let _lock = lock_dir(&dir, "similarity feeds")?;

    let (specs, status) = if !s.inputs.is_empty() {
        let mut specs = Vec::with_capacity(s.inputs.len());
        for raw in &s.inputs {
            specs.push(crate::sim::build::FeedSpec::parse(raw)?);
        }
        (specs, format!("{} local input(s)", s.inputs.len()))
    } else {
        let csv_path = dir.join("malwarebazaar_full.csv");
        let last_file = dir.join(".last_fetch");
        let now = unix_now();
        let last_fetch = std::fs::read_to_string(&last_file)
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let status = if !s.force && csv_path.is_file() && now.saturating_sub(last_fetch) < s.min_interval {
            let rem = s.min_interval - now.saturating_sub(last_fetch);
            format!("fresh (next check in {}m)", rem.div_ceil(60))
        } else {
            let key = match secret(abusech_key, "--abusech-key", "ABUSECH_AUTH_KEY", "an auth.abuse.ch Auth-Key") {
                Ok(k) => k,
                Err(msg) => {
                    if csv_path.is_file() {
                        eprintln!("scour update: [sim/malwarebazaar] {msg}; using cached {}", csv_path.display());
                        String::new()
                    } else {
                        bail!("similarity feed download {msg} (from https://auth.abuse.ch/), or pass local lists via --sim-input NAME:FORMAT:FILE");
                    }
                }
            };
            if key.is_empty() {
                "cached (no auth key)".into()
            } else {
                match fetch_malwarebazaar_sim_csv(&dir, &key, &csv_path) {
                    Ok(st) => {
                        let _ = std::fs::write(&last_file, format!("{now}\n"));
                        st
                    }
                    Err(e) if csv_path.is_file() => {
                        eprintln!("scour update: [sim/malwarebazaar] error: {e:#}; keeping cached copy");
                        "kept cached copy (fetch failed)".into()
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        eprintln!("scour update: [{:<19}] {status}", "sim/malwarebazaar");
        let spec = crate::sim::build::FeedSpec {
            name: "malwarebazaar".into(),
            format: crate::sim::build::Format::MalwareBazaarCsv,
            path: csv_path,
        };
        (vec![spec], status)
    };

    let copts = crate::sim::build::CompileOptions {
        feeds: specs,
        exclude_files: s.exclude_files.clone(),
        default_exclude: s.default_exclude,
    };
    let inputs_file = dir.join(".sim-db.inputs");
    let fp = sim_inputs(&s.out_db, &copts);
    if !s.force && s.out_db.is_file() && std::fs::read_to_string(&inputs_file).is_ok_and(|prev| prev == fp) {
        eprintln!("scour update: similarity database {} is up to date", s.out_db.display());
        return Ok(SimUpdateReport { status, compiled: false, samples: 0, imp: 0, tlsh: 0, ssdeep: 0 });
    }
    if let Some(parent) = s.out_db.parent() && !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)?;
    }
    let t = Instant::now();
    let compiled = crate::sim::build::compile(&copts, &s.out_db)?;
    eprint!("{}", crate::sim::build::summary(&compiled, &s.out_db.display().to_string()));
    eprintln!("scour update: compiled similarity database in {:.1}s", t.elapsed().as_secs_f64());
    let new_fp = sim_inputs(&s.out_db, &copts);
    write_atomic(&inputs_file, new_fp.as_bytes())?;
    Ok(SimUpdateReport {
        status,
        compiled: true,
        samples: compiled.samples,
        imp: compiled.imp,
        tlsh: compiled.tlsh,
        ssdeep: compiled.ssdeep,
    })
}

// ------------------------------------------------------------------------------------------
// URL feeds: downloaded into FEEDS_DIR/url/ and compiled into a separate `.scurl` database
// (`scour update --url-db`, or `--url-only` to refresh them alone, every few minutes).

const MIB: u64 = 1 << 20;
const URL_TIMEOUT_CONNECT: Duration = Duration::from_secs(20);
const URL_TIMEOUT_RESPONSE: Duration = Duration::from_secs(60);
/// Whole download of one list, including redirects.
const URL_TIMEOUT_TOTAL: Duration = Duration::from_secs(180);
const MAX_REDIRECTS: usize = 3;
/// A list that shrinks to less than half of the previous copy (of at least this many
/// entries), or to nothing, replaces it only when the next download is the same.
const SHRINK_MIN_PREVIOUS: u64 = 100;
const PSL_INTERVAL: u64 = 86_400;
const POPULAR_INTERVAL: u64 = 86_400;
/// Fewest domains a downloaded ranking must have (or all rows asked for, if fewer).
const POPULAR_MIN_DOMAINS: u64 = 1000;
/// Default `--url-stale-days`.
pub const DEFAULT_STALE_DAYS: u64 = 14;

/// How a downloaded list is packed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Packing {
    Plain,
    Gzip,
    /// ZIP archive; the first `.csv` member is the list.
    Zip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListKind {
    Feed(FeedFormat),
    /// The Public Suffix List used by the URL compiler.
    Psl,
    /// Popularity ranking for the popular-domain guard; only its first rows are downloaded.
    Popular,
}

/// Key a URL feed needs in its download URL (`{key}` in the source URLs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeedKey {
    None,
    /// auth.abuse.ch Auth-Key (`--abusech-key` or `ABUSECH_AUTH_KEY`).
    AbuseCh,
    /// PhishTank application key (`--phishtank-key` or `PHISHTANK_APP_KEY`).
    PhishTank,
}

/// One downloaded file of a URL feed.
#[derive(Clone, Copy, Debug)]
pub struct UrlList {
    /// Feed name in the URL database and file name in FEEDS_DIR/url/.
    pub name: &'static str,
    kind: ListKind,
    /// Download URLs, tried in order (mirrors of the same data).
    pub sources: &'static [&'static str],
    /// Hosts other than the source's own that it may redirect to.
    redirect_hosts: &'static [&'static str],
    packing: Packing,
    /// Largest accepted download and unpacked list.
    max_bytes: u64,
    /// Text the provider puts into the first 4 KiB of every copy.
    marker: Option<&'static str>,
    /// Comment prefix followed by the provider's own entry count, compared with the data lines.
    count_marker: Option<&'static str>,
    /// The list can legitimately stay unchanged for months (a small list of active C2
    /// servers): no staleness warning, never `stale` in the database.
    may_be_static: bool,
}

const fn list(name: &'static str, format: FeedFormat, max_mib: u64, sources: &'static [&'static str]) -> UrlList {
    UrlList {
        name,
        kind: ListKind::Feed(format),
        sources,
        redirect_hosts: &[],
        packing: Packing::Plain,
        max_bytes: max_mib * MIB,
        marker: None,
        count_marker: None,
        may_be_static: false,
    }
}

#[derive(Debug)]
pub struct UrlFeedDef {
    pub id: &'static str,
    pub name: &'static str,
    pub license: &'static str,
    /// One-line note on the provider's terms, printed when an opt-in feed is used.
    pub terms: &'static str,
    pub default_enabled: bool,
    pub key: FeedKey,
    /// Minimum seconds between two downloads of a list, kept across runs.
    pub min_interval: u64,
    pub lists: &'static [UrlList],
}

const ABUSECH_TERMS: &str = "abuse.ch terms: free for not-for-profit use within fair-use limits; commercial use needs a Spamhaus subscription (https://abuse.ch/terms-of-use/)";
const HAGEZI_TERMS: &str = "HaGeZi lists are GPL-3.0 and partly compiled from third-party sources with their own terms (https://github.com/hagezi/dns-blocklists#disclaimer)";
const HAGEZI_FULL: &[&str] = &[
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt",
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif-onlydomains.txt",
];
const HAGEZI_MEDIUM: &[&str] = &[
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium-onlydomains.txt",
];
const HAGEZI_MINI: &[&str] = &[
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
    "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.mini-onlydomains.txt",
];

const fn hagezi(name: &'static str, sources: &'static [&'static str]) -> UrlList {
    UrlList { marker: Some("# Title: HaGeZi"), count_marker: Some("# Number of entries:"), ..list(name, FeedFormat::Domains, 128, sources) }
}

pub const URL_FEEDS: &[UrlFeedDef] = &[
    UrlFeedDef {
        id: "cert-pl",
        name: "CERT Polska Warning List (phishing and scam domains, subdomains included)",
        license: "free for any use, including commercial",
        terms: "CERT Polska: may be used for any purpose, including commercial use, without warranty (https://cert.pl/en/warning-list/)",
        default_enabled: true,
        key: FeedKey::None,
        min_interval: 300,
        lists: &[list("cert-pl", FeedFormat::Domains, 64, &["https://hole.cert.pl/domains/v2/domains.txt"])],
    },
    UrlFeedDef {
        id: "phishing-database",
        name: "Phishing.Database active phishing links and domains (not updated since October 2026, lists popular legitimate sites)",
        license: "MIT",
        terms: "Phishing.Database: MIT license (https://github.com/Phishing-Database/Phishing.Database)",
        default_enabled: false,
        key: FeedKey::None,
        min_interval: 3600,
        lists: &[
            list("phishing-database-links", FeedFormat::Urls, 256, &[
                "https://phish.co.za/latest/phishing-links-ACTIVE.txt",
                "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
            ]),
            list("phishing-database-domains", FeedFormat::Domains, 64, &[
                "https://phish.co.za/latest/phishing-domains-ACTIVE.txt",
                "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
            ]),
        ],
    },
    UrlFeedDef {
        id: "feodo",
        name: "abuse.ch Feodo Tracker botnet C2 IP blocklist (may be empty)",
        license: "CC0-1.0",
        terms: "Feodo Tracker: CC0, free for commercial and non-commercial use (https://abuse.ch/terms-of-use/)",
        default_enabled: true,
        key: FeedKey::None,
        min_interval: 300,
        lists: &[UrlList {
            marker: Some("Feodo Tracker"),
            count_marker: Some("# END"),
            may_be_static: true,
            ..list("feodo", FeedFormat::Ips, 4, &["https://feodotracker.abuse.ch/downloads/ipblocklist.txt"])
        }],
    },
    UrlFeedDef {
        id: "urlhaus",
        name: "abuse.ch URLhaus online malware URLs",
        license: "abuse.ch terms of use",
        terms: ABUSECH_TERMS,
        default_enabled: false,
        key: FeedKey::AbuseCh,
        min_interval: 300,
        lists: &[list("urlhaus", FeedFormat::UrlhausCsv, 128, &["https://urlhaus-api.abuse.ch/v2/files/exports/{key}/online.csv"])],
    },
    UrlFeedDef {
        id: "threatfox",
        name: "abuse.ch ThreatFox URL, domain and IP:port IOCs (past 6 months)",
        license: "abuse.ch terms of use",
        terms: ABUSECH_TERMS,
        default_enabled: false,
        key: FeedKey::AbuseCh,
        min_interval: 3600,
        lists: &[UrlList {
            packing: Packing::Zip,
            ..list("threatfox", FeedFormat::ThreatfoxCsv, 512, &["https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip"])
        }],
    },
    UrlFeedDef {
        id: "openphish",
        name: "OpenPhish Community Feed",
        license: "OpenPhish terms of use",
        terms: "OpenPhish terms forbid commercial use (including security operations, detection and customer protection) without written consent (https://openphish.com/terms.html)",
        default_enabled: false,
        key: FeedKey::None,
        min_interval: 3600,
        lists: &[UrlList {
            redirect_hosts: &["raw.githubusercontent.com"],
            ..list("openphish", FeedFormat::Urls, 16, &["https://openphish.com/feed.txt"])
        }],
    },
    UrlFeedDef {
        id: "phishtank",
        name: "PhishTank verified online phishing URLs",
        license: "PhishTank terms of use",
        terms: "PhishTank (Cisco Talos): free under PhishTank's own terms, check https://phishtank.org before use; needs an application key, downloads are rate-limited",
        default_enabled: false,
        key: FeedKey::PhishTank,
        min_interval: 3600,
        lists: &[UrlList {
            redirect_hosts: &["cdn.phishtank.com"],
            packing: Packing::Gzip,
            ..list("phishtank", FeedFormat::PhishtankCsv, 256, &["https://data.phishtank.com/data/{key}/online-valid.csv.gz"])
        }],
    },
    UrlFeedDef {
        id: "hagezi-tif",
        name: "HaGeZi Threat Intelligence Feeds, full (domains, subdomains included)",
        license: "GPL-3.0",
        terms: HAGEZI_TERMS,
        default_enabled: false,
        key: FeedKey::None,
        min_interval: 3600,
        lists: &[hagezi("hagezi-tif", HAGEZI_FULL)],
    },
    UrlFeedDef {
        id: "hagezi-tif-medium",
        name: "HaGeZi Threat Intelligence Feeds, medium (domains, subdomains included)",
        license: "GPL-3.0",
        terms: HAGEZI_TERMS,
        default_enabled: false,
        key: FeedKey::None,
        min_interval: 3600,
        lists: &[hagezi("hagezi-tif-medium", HAGEZI_MEDIUM)],
    },
    UrlFeedDef {
        id: "hagezi-tif-mini",
        name: "HaGeZi Threat Intelligence Feeds, mini (domains, subdomains included)",
        license: "GPL-3.0",
        terms: HAGEZI_TERMS,
        default_enabled: false,
        key: FeedKey::None,
        min_interval: 3600,
        lists: &[hagezi("hagezi-tif-mini", HAGEZI_MINI)],
    },
];

/// The Public Suffix List, refreshed daily with the URL feeds.
const PSL_LIST: UrlList = UrlList {
    name: "public-suffix-list",
    kind: ListKind::Psl,
    sources: &["https://publicsuffix.org/list/public_suffix_list.dat"],
    redirect_hosts: &[],
    packing: Packing::Plain,
    max_bytes: PSL_MAX_BYTES,
    marker: None,
    count_marker: None,
    may_be_static: false,
};

/// Popularity ranking for the popular-domain guard: the Majestic Million (CC BY 3.0, daily),
/// of which only the first `--url-popular-top` rows are read.
const POPULAR_LIST: UrlList = UrlList {
    name: "popular-domains",
    kind: ListKind::Popular,
    sources: &["https://downloads.majestic.com/majestic_million.csv"],
    redirect_hosts: &[],
    packing: Packing::Plain,
    max_bytes: POPULAR_MAX_BYTES,
    marker: None,
    count_marker: None,
    may_be_static: false,
};

pub fn default_url_feed_ids() -> Vec<String> {
    URL_FEEDS.iter().filter(|f| f.default_enabled).map(|f| f.id.to_string()).collect()
}

fn list_file(dir: &Path, l: &UrlList) -> PathBuf {
    match l.kind {
        ListKind::Psl => dir.join("public_suffix_list.dat"),
        ListKind::Popular => dir.join("popular-domains.csv"),
        ListKind::Feed(FeedFormat::UrlhausCsv | FeedFormat::ThreatfoxCsv | FeedFormat::PhishtankCsv) => dir.join(format!("{}.csv", l.name)),
        ListKind::Feed(_) => dir.join(format!("{}.txt", l.name)),
    }
}

/// URL feed part of `scour update`.
pub struct UrlUpdateOptions {
    pub feeds: Vec<String>,
    pub out_db: PathBuf,
    pub allow_files: Vec<PathBuf>,
    /// (list name, URL) pairs replacing a list's download URLs.
    pub mirrors: Vec<(String, String)>,
    pub phishtank_key: Option<String>,
    pub phishtank_user: Option<String>,
    /// `POST /url/reload` of a running `scour serve` after compiling.
    pub reload_url: Option<String>,
    /// Rows of the popularity ranking used by the popular-domain guard (0: no guard).
    pub popular_top: usize,
    /// Warn about a feed whose entries have not changed for this many days (0: never).
    pub stale_days: u64,
}

#[derive(Debug)]
pub struct UrlUpdateReport {
    pub lists: Vec<FeedResult>,
    pub compiled: bool,
    pub reloaded: bool,
}

/// Download state of one list (FEEDS_DIR/url/.NAME.state), so that intervals and
/// conditional requests hold across runs.
#[derive(Default, Debug)]
struct ListState {
    /// Last download attempt (Unix seconds).
    checked: u64,
    /// When the entries of the stored copy last changed: the first copy's `Last-Modified`
    /// (if earlier than its download), then the download that brought different entries.
    changed: u64,
    /// [`content_hash`] of the stored copy.
    content: String,
    /// Rows asked for when the stored copy of a ranking was downloaded.
    limit: u64,
    /// Source URL (as configured, without key) of the stored copy; the validators are its.
    source: String,
    etag: String,
    last_modified: String,
    /// Entries (rules for the Public Suffix List) in the stored copy.
    entries: u64,
    /// BLAKE3 of a download held back because it shrank too much.
    pending: String,
}

impl ListState {
    fn path(dir: &Path, l: &UrlList) -> PathBuf {
        dir.join(format!(".{}.state", l.name))
    }

    fn load(dir: &Path, l: &UrlList) -> ListState {
        let mut text = String::new();
        let Ok(f) = std::fs::File::open(ListState::path(dir, l)) else { return ListState::default() };
        if f.take(64 << 10).read_to_string(&mut text).is_err() {
            return ListState::default();
        }
        ListState::parse(&text)
    }

    fn parse(text: &str) -> ListState {
        let mut s = ListState::default();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('\t') else { continue };
            let v = v.to_string();
            match k {
                "checked" => s.checked = v.parse().unwrap_or(0),
                "changed" => s.changed = v.parse().unwrap_or(0),
                "content" => s.content = v,
                "limit" => s.limit = v.parse().unwrap_or(0),
                "source" => s.source = v,
                "etag" => s.etag = v,
                "last-modified" => s.last_modified = v,
                "entries" => s.entries = v.parse().unwrap_or(0),
                "pending" => s.pending = v,
                _ => {}
            }
        }
        s
    }

    fn save(&self, dir: &Path, l: &UrlList) {
        let text = format!(
            "checked\t{}\nchanged\t{}\ncontent\t{}\nlimit\t{}\nsource\t{}\netag\t{}\nlast-modified\t{}\nentries\t{}\npending\t{}\n",
            self.checked, self.changed, self.content, self.limit, self.source, self.etag, self.last_modified, self.entries, self.pending
        );
        let _ = write_atomic(&ListState::path(dir, l), text.as_bytes());
    }
}

/// Header values kept in the state file: printable ASCII, bounded.
fn header_value(v: Option<&str>) -> String {
    v.filter(|v| v.len() <= 512 && v.bytes().all(|b| (0x20..0x7f).contains(&b))).unwrap_or("").to_string()
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let name = path.file_name().context("no file name")?.to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.tmp-{}", std::process::id()));
    let res = (|| -> Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        std::io::Write::write_all(&mut f, data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.with_context(|| format!("writing {}", path.display()))
}

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Exclusive lock on DIR/.lock while an update writes into DIR, so that two runs on the same
/// feeds directory cannot interleave downloads, state files and compiles. Released when the
/// returned file is dropped or the process ends.
fn lock_dir(dir: &Path, what: &str) -> Result<std::fs::File> {
    let path = dir.join(".lock");
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .with_context(|| format!("opening lock file {}", path.display()))?;
    match f.try_lock() {
        Ok(()) => {
            let _ = f.set_len(0).and_then(|_| std::io::Write::write_all(&mut f, format!("{}\n", std::process::id()).as_bytes()));
            Ok(f)
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            let mut pid = String::new();
            let _ = (&f).take(32).read_to_string(&mut pid);
            let pid = pid.trim();
            let by = if !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()) { format!(" (PID {pid})") } else { String::new() };
            bail!("another scour update{by} is updating the {what} in {}; exiting (lock file {})", dir.display(), path.display())
        }
        Err(std::fs::TryLockError::Error(e)) => Err(e).with_context(|| format!("locking {}", path.display())),
    }
}

/// Unix seconds of an HTTP date in the IMF-fixdate form (`Tue, 30 Jun 2026 04:53:05 GMT`).
fn http_date(s: &str) -> Option<u64> {
    let f: Vec<&str> = s.split_ascii_whitespace().collect();
    let [_, day, mon, year, time, "GMT"] = f.as_slice() else { return None };
    let d: u64 = day.parse().ok().filter(|d| (1..=31).contains(d))?;
    let m = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|x| x == mon)? as u64 + 1;
    let y: u64 = year.parse().ok().filter(|y| (1970..=9999).contains(y))?;
    let hms: Vec<u64> = time.split(':').map(|t| t.parse().ok().filter(|_| t.len() == 2)).collect::<Option<_>>()?;
    let [hh, mm, ss] = hms[..] else { return None };
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // Days from civil (H. Hinnant), March-based years.
    let (y, m) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let (era, yoe) = (y / 400, y % 400);
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * m + 2) / 5 + d - 1;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// Fingerprint of a list's entries: its lines without blanks and `#`/`!` comments, so that a
/// new generation time in a header comment is not a content change.
fn content_hash(data: &[u8]) -> String {
    let mut h = blake3::Hasher::new();
    for line in data.split(|&b| b == b'\n') {
        let t = line.trim_ascii();
        if !t.is_empty() && t[0] != b'#' && t[0] != b'!' {
            h.update(t);
            h.update(b"\n");
        }
    }
    h.finalize().to_hex().to_string()
}

/// `; content last changed DATE (N days ago)` for a status line, if known.
fn content_age(st: &ListState, now: u64) -> String {
    if st.changed == 0 {
        return String::new();
    }
    format!("; content last changed {}", crate::url::age_text(st.changed as i64, now as i64))
}

fn url_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_connect(Some(URL_TIMEOUT_CONNECT))
        .timeout_recv_response(Some(URL_TIMEOUT_RESPONSE))
        .timeout_global(Some(URL_TIMEOUT_TOTAL))
        .user_agent(USER_AGENT)
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into()
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// HTTPS only; plain HTTP only to the loopback interface (local mirrors).
fn checked_uri(url: &str) -> Result<ureq::http::Uri> {
    let uri: ureq::http::Uri = url.parse().context("invalid URL")?;
    let host = uri.host().unwrap_or("");
    match uri.scheme_str() {
        Some("https") if !host.is_empty() => Ok(uri),
        Some("http") if is_loopback(host) => Ok(uri),
        _ => bail!("only https:// URLs are allowed (plain http only to 127.0.0.1, ::1 or localhost)"),
    }
}

/// Target of a redirect: absolute URL or absolute path on the same origin.
fn redirect_target(base: &ureq::http::Uri, location: &str) -> Result<ureq::http::Uri> {
    if location.starts_with('/') && !location.starts_with("//") {
        let authority = base.authority().context("redirect from a URL without host")?;
        return checked_uri(&format!("{}://{authority}{location}", base.scheme_str().unwrap_or("https")));
    }
    checked_uri(location)
}

struct Download {
    body: Vec<u8>,
    etag: Option<String>,
    last_modified: Option<String>,
    content_type: Option<String>,
}

enum ListFetch {
    NotModified,
    Body(Download),
}

/// GET with conditional headers, manual redirects (same host or the list's redirect hosts,
/// HTTPS only), size cap and length check. With `max_lines`, reading stops after that many
/// complete lines (a ranking is needed only up to a rank); the length check then does not apply.
fn fetch_list(agent: &ureq::Agent, url: &str, l: &UrlList, validators: Option<(&str, &str)>, user_agent: &str, max_lines: Option<u64>) -> Result<ListFetch> {
    let mut uri = checked_uri(url)?;
    let origin = uri.host().unwrap_or("").to_ascii_lowercase();
    for _ in 0..=MAX_REDIRECTS {
        let mut req = agent.get(uri.to_string()).header("User-Agent", user_agent);
        if let Some((etag, last_modified)) = validators {
            if !etag.is_empty() {
                req = req.header("If-None-Match", etag);
            }
            if !last_modified.is_empty() {
                req = req.header("If-Modified-Since", last_modified);
            }
        }
        let mut resp = req.call()?;
        let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
        match resp.status().as_u16() {
            304 => return Ok(ListFetch::NotModified),
            301 | 302 | 303 | 307 | 308 => {
                let next = redirect_target(&uri, &header("location").context("redirect without Location")?)?;
                let host = next.host().unwrap_or("").to_ascii_lowercase();
                if host != origin && !l.redirect_hosts.contains(&host.as_str()) {
                    bail!("redirect to another host ({host}) refused");
                }
                uri = next;
                continue;
            }
            200 => {}
            s => bail!("HTTP {s}"),
        }
        let declared = header("content-length").and_then(|v| v.trim().parse::<u64>().ok());
        let encoded = header("content-encoding").is_some_and(|e| !e.trim().eq_ignore_ascii_case("identity"));
        if declared.is_some_and(|n| n > l.max_bytes) {
            bail!("response of {} MiB exceeds the {} MiB limit", declared.unwrap_or(0) / MIB, l.max_bytes / MIB);
        }
        let (etag, last_modified, content_type) = (header("etag"), header("last-modified"), header("content-type"));
        let mut body = Vec::new();
        let reader = resp.body_mut().as_reader().take(l.max_bytes + 1);
        let mut stopped = false;
        match max_lines {
            None => {
                let mut reader = reader;
                reader.read_to_end(&mut body).context("reading response")?;
            }
            Some(n) => {
                let mut r = std::io::BufReader::new(reader);
                let mut lines = 0;
                while lines < n {
                    // A line without newline is the end of the response.
                    if r.read_until(b'\n', &mut body).context("reading response")? == 0 || body.last() != Some(&b'\n') {
                        break;
                    }
                    lines += 1;
                }
                stopped = lines == n;
            }
        }
        if body.len() as u64 > l.max_bytes {
            bail!("response exceeds the {} MiB limit", l.max_bytes / MIB);
        }
        if let Some(n) = declared.filter(|&n| !encoded && !stopped && n != body.len() as u64) {
            bail!("truncated response ({} of {n} bytes)", body.len());
        }
        return Ok(ListFetch::Body(Download { body, etag, last_modified, content_type }));
    }
    bail!("more than {MAX_REDIRECTS} redirects")
}

fn unpack(l: &UrlList, body: Vec<u8>) -> Result<Vec<u8>> {
    let max = l.max_bytes;
    let mut out = Vec::new();
    match l.packing {
        Packing::Plain => return Ok(body),
        Packing::Gzip => {
            flate2::read::MultiGzDecoder::new(&body[..]).take(max + 1).read_to_end(&mut out).context("not a valid gzip file")?;
        }
        Packing::Zip => {
            let mut za = zip::ZipArchive::new(Cursor::new(&body)).context("not a valid ZIP file")?;
            let mut member = None;
            for i in 0..za.len() {
                let f = za.by_index(i)?;
                if !f.is_dir() && f.name().is_ok_and(|n| n.to_ascii_lowercase().ends_with(".csv")) {
                    member = Some(i);
                    break;
                }
            }
            let mut f = za.by_index(member.context("ZIP file has no .csv member")?)?;
            if f.size() > max {
                bail!("unpacked list exceeds the {} MiB limit", max / MIB);
            }
            f.by_ref().take(max + 1).read_to_end(&mut out).context("unpacking ZIP member")?;
        }
    }
    if out.len() as u64 > max {
        bail!("unpacked list exceeds the {} MiB limit", max / MIB);
    }
    Ok(out)
}

/// Entry count the provider states in a comment (`PREFIX N ...`).
fn declared_count(data: &[u8], prefix: &str) -> Option<u64> {
    data.split(|&b| b == b'\n').find_map(|line| {
        let rest = line.strip_prefix(prefix.as_bytes())?;
        let rest = std::str::from_utf8(rest).ok()?.trim_start();
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        digits.parse().ok()
    })
}

fn data_lines(data: &[u8]) -> u64 {
    data.split(|&b| b == b'\n')
        .filter(|l| {
            let t = l.trim_ascii();
            !t.is_empty() && t[0] != b'#'
        })
        .count() as u64
}

struct Checked {
    entries: u64,
    /// The provider's own entry count matched, so a large drop is genuine.
    verified: bool,
}

/// Sanity checks before a download may replace the stored copy. `rows`: rows of a ranking
/// asked for.
fn check_list(l: &UrlList, data: &[u8], content_type: Option<&str>, psl: &Psl, rows: u64) -> Result<Checked> {
    let head = &data[..data.len().min(4096)];
    let first = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head).iter().copied().find(|b| !b.is_ascii_whitespace());
    if content_type.is_some_and(|t| t.to_ascii_lowercase().contains("html")) || first == Some(b'<') {
        bail!("got an HTML or XML page instead of the list");
    }
    if matches!(first, Some(b'{' | b'[')) {
        bail!("got a JSON document instead of the list");
    }
    if let Some(m) = l.marker
        && !head.windows(m.len()).any(|w| w == m.as_bytes())
    {
        bail!("provider header {m:?} missing");
    }
    match l.kind {
        ListKind::Psl => {
            let p = Psl::parse_checked(std::str::from_utf8(data).context("not UTF-8")?)?;
            Ok(Checked { entries: p.rule_count() as u64, verified: false })
        }
        ListKind::Popular => {
            let p = Popular::read(&mut &data[..], rows as usize)?;
            if p.misranked > 0 {
                bail!("{} of {} rows do not continue the ranking 1, 2, 3, ...", p.misranked, p.rows);
            }
            if p.invalid * 20 > p.rows {
                bail!("{} of {} rows are not domains", p.invalid, p.rows);
            }
            let need = rows.min(POPULAR_MIN_DOMAINS);
            if (p.ranks.len() as u64) < need {
                bail!("only {} domains (expected at least {need})", p.ranks.len());
            }
            Ok(Checked { entries: p.ranks.len() as u64, verified: false })
        }
        ListKind::Feed(format) => {
            let st = crate::url::build::check_feed(format, data, psl);
            let bad = st.malformed();
            if bad > st.entries {
                bail!("{bad} of {} lines are not {} entries", st.lines, format.name());
            }
            let mut verified = false;
            if let Some(n) = l.count_marker.and_then(|p| declared_count(data, p)) {
                let got = data_lines(data);
                if n != got {
                    bail!("provider states {n} entries but the list has {got} (truncated?)");
                }
                verified = true;
            }
            Ok(Checked { entries: st.entries, verified })
        }
    }
}

/// Download one list unless its interval has not passed; the stored copy is replaced only
/// by a download that passes [`check_list`] and brings different entries. `rows`: rows of a
/// ranking to keep (0 for other lists). Returns a status line.
#[optimize(size)]
#[allow(clippy::too_many_arguments)]
fn update_list(agent: &ureq::Agent, dir: &Path, l: &UrlList, interval: u64, sources: &[String], key: &str, user_agent: &str, psl: &Psl, now: u64, rows: u64) -> Result<String> {
    let file = list_file(dir, l);
    let mut st = ListState::load(dir, l);
    let have = file.is_file();
    let unit = match l.kind {
        ListKind::Psl => "rules",
        ListKind::Popular => "domains",
        ListKind::Feed(_) => "entries",
    };
    // A ranking stored with another row count is fetched unconditionally when next due (the
    // compile already uses at most the rows asked for).
    let reconfigured = have && st.limit != rows;
    if st.checked <= now && now - st.checked < interval {
        let copy = if have { format!("{} {unit}", st.entries) } else { "no copy yet".to_string() };
        let note = if reconfigured { format!("; {rows} rows asked for from the next download") } else { String::new() };
        return Ok(format!("not due ({copy}; every {} min, next in {} s){note}{}", interval / 60, interval - (now - st.checked), content_age(&st, now)));
    }
    st.checked = now;
    st.save(dir, l);
    let mut errors = Vec::new();
    for src in sources {
        let url = src.replace("{key}", key);
        let validators = (have && !reconfigured && st.source == *src).then_some((st.etag.as_str(), st.last_modified.as_str()));
        // A ranking: its rows plus a header row.
        let max_lines = (rows > 0).then_some(rows + 1);
        let dl = match fetch_list(agent, &url, l, validators, user_agent, max_lines) {
            Ok(ListFetch::NotModified) => return Ok(format!("unchanged (304), {} {unit}{}", st.entries, content_age(&st, now))),
            Ok(ListFetch::Body(dl)) => dl,
            Err(e) => {
                errors.push(format!("{src}: {e:#}"));
                continue;
            }
        };
        let data = match unpack(l, dl.body).and_then(|d| check_list(l, &d, dl.content_type.as_deref(), psl, rows).map(|c| (d, c))) {
            Ok(x) => x,
            Err(e) => {
                errors.push(format!("{src}: {e:#}"));
                continue;
            }
        };
        let (data, checked) = data;
        let content = content_hash(&data);
        if have && !reconfigured && content == st.content {
            // Same entries (at most a comment such as the generation time differs): the stored
            // copy stays, so the database is not recompiled for nothing.
            st.source = src.clone();
            st.etag = header_value(dl.etag.as_deref());
            st.last_modified = header_value(dl.last_modified.as_deref());
            st.pending.clear();
            st.save(dir, l);
            return Ok(format!("downloaded, same {} {unit} as the stored copy{}", st.entries, content_age(&st, now)));
        }
        let shrunk = have && !reconfigured && !checked.verified && st.entries > 0
            && (checked.entries == 0 || (st.entries >= SHRINK_MIN_PREVIOUS && checked.entries * 2 < st.entries));
        if shrunk {
            let hash = blake3::hash(&data).to_hex().to_string();
            if st.pending != hash {
                st.pending = hash;
                st.save(dir, l);
                errors.push(format!(
                    "{src}: held back, shrank from {} to {} {unit} (accepted if the next download is the same)",
                    st.entries, checked.entries
                ));
                continue;
            }
        }
        write_atomic(&file, &data)?;
        if content != st.content {
            // The first copy may be older than its download: the provider's Last-Modified
            // bounds when its entries last changed.
            st.changed = if st.content.is_empty() { dl.last_modified.as_deref().and_then(http_date).map_or(now, |t| t.min(now)) } else { now };
            st.content = content;
        }
        st.limit = rows;
        st.source = src.clone();
        st.etag = header_value(dl.etag.as_deref());
        st.last_modified = header_value(dl.last_modified.as_deref());
        st.entries = checked.entries;
        st.pending.clear();
        st.save(dir, l);
        let via = if src != &sources[0] { format!(" from fallback {src}") } else { String::new() };
        return Ok(format!("updated{via}: {} {unit}, {:.1} MiB{}", checked.entries, data.len() as f64 / MIB as f64, content_age(&st, now)));
    }
    let kept = if have { format!("kept previous copy ({} {unit})", st.entries) } else { "no copy yet".to_string() };
    let msg = errors.join("; ");
    bail!("{kept}; {}", if key.is_empty() { msg } else { msg.replace(key, "***") })
}

fn valid_token(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Option value, else environment variable, else an explanation.
fn secret(opt: Option<&str>, flag: &str, env: &str, what: &str) -> std::result::Result<String, String> {
    let v = opt.map(str::to_string).or_else(|| std::env::var(env).ok()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    match v {
        Some(v) if valid_token(&v, 256) => Ok(v),
        Some(_) => Err(format!("{what} ({flag} or {env}) may contain only A-Z a-z 0-9 - _ .")),
        None => Err(format!("needs {what} ({flag} or {env})")),
    }
}

/// Key and User-Agent for a feed's downloads.
fn feed_credentials(f: &UrlFeedDef, abusech_key: Option<&str>, u: &UrlUpdateOptions) -> std::result::Result<(String, String), String> {
    match f.key {
        FeedKey::None => Ok((String::new(), USER_AGENT.to_string())),
        FeedKey::AbuseCh => Ok((secret(abusech_key, "--abusech-key", "ABUSECH_AUTH_KEY", "an auth.abuse.ch Auth-Key")?, USER_AGENT.to_string())),
        FeedKey::PhishTank => {
            let key = secret(u.phishtank_key.as_deref(), "--phishtank-key", "PHISHTANK_APP_KEY", "a PhishTank application key")?;
            // PhishTank asks for a descriptive User-Agent of the form phishtank/USERNAME.
            let user = secret(u.phishtank_user.as_deref(), "--phishtank-user", "PHISHTANK_USER", "the PhishTank user name")?;
            Ok((key, format!("phishtank/{user}")))
        }
    }
}

/// Everything the URL database is built from; compiling is skipped while it is unchanged.
fn url_inputs(out: &Path, o: &urlbuild::CompileOptions) -> String {
    let stat = |p: &Path| match std::fs::metadata(p) {
        Ok(md) => {
            let ns = md.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
            format!("{} {} {ns}", p.display(), md.len())
        }
        Err(_) => format!("{} missing", p.display()),
    };
    let mut s = format!("scour {}\nout {}\n", env!("CARGO_PKG_VERSION"), stat(out));
    for f in &o.feeds {
        s.push_str(&format!("feed {} {} {} changed {} static {}\n", f.name, f.format.name(), stat(&f.path), f.changed, f.may_be_static));
    }
    for p in &o.allow_files {
        s.push_str(&format!("allow {}\n", stat(p)));
    }
    if let Some(p) = &o.psl_file {
        s.push_str(&format!("psl {}\n", stat(p)));
    }
    if let Some(p) = &o.popular_file {
        s.push_str(&format!("popular {} top {}\n", stat(p), o.popular_top));
    }
    s.push_str(&format!("stale-days {}\n", o.stale_days));
    s
}

/// Download the selected URL feeds (and the Public Suffix List), compile them into the URL
/// database when anything changed, and ask a running server to reload it.
fn update_urls(agent: &ureq::Agent, feeds_dir: &Path, abusech_key: Option<&str>, api_key: Option<&str>, u: &UrlUpdateOptions) -> Result<UrlUpdateReport> {
    let now = unix_now();
    let dir = feeds_dir.join("url");
    std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    let _lock = lock_dir(&dir, "URL feeds")?;
    let mut feeds: Vec<&UrlFeedDef> = Vec::new();
    for id in &u.feeds {
        let id = id.trim().to_ascii_lowercase();
        let f = URL_FEEDS.iter().find(|f| f.id == id).with_context(|| format!("unknown URL feed '{id}' (run `scour update --list-feeds`)"))?;
        if !feeds.iter().any(|g| g.id == f.id) {
            feeds.push(f);
        }
    }
    if feeds.is_empty() {
        bail!("no URL feeds selected");
    }
    for (i, (name, _)) in u.mirrors.iter().enumerate() {
        if name != PSL_LIST.name && name != POPULAR_LIST.name && !feeds.iter().any(|f| f.lists.iter().any(|l| l.name == name)) {
            bail!("--url-mirror {name}: not a list of the selected URL feeds, {} or {}", PSL_LIST.name, POPULAR_LIST.name);
        }
        if u.mirrors[..i].iter().any(|(n, _)| n == name) {
            bail!("--url-mirror {name}: given twice");
        }
    }
    let sources = |l: &UrlList| -> Vec<String> {
        match u.mirrors.iter().find(|(n, _)| n == l.name) {
            Some((_, url)) => vec![url.clone()],
            None => l.sources.iter().map(|s| s.to_string()).collect(),
        }
    };
    let dl_agent = url_agent();
    let mut results = Vec::new();
    let mut record = |l: &UrlList, res: Result<String>| {
        let status = match res {
            Ok(s) => s,
            Err(e) => format!("error: {e:#}"),
        };
        eprintln!("scour update: [{:<25}] {status}", l.name);
        let bytes = std::fs::metadata(list_file(&dir, l)).map(|m| m.len());
        results.push(FeedResult::ok(l.name, status, bytes.is_ok() as usize, bytes.unwrap_or(0), false, None));
    };

    // The Public Suffix List first: the checks below and the compile use it.
    let psl_file = list_file(&dir, &PSL_LIST);
    let embedded = Psl::embedded();
    record(&PSL_LIST, update_list(&dl_agent, &dir, &PSL_LIST, PSL_INTERVAL, &sources(&PSL_LIST), "", USER_AGENT, &embedded, now, 0));
    let psl = if psl_file.is_file() { Psl::load(&psl_file).unwrap_or(embedded) } else { embedded };
    let popular_file = list_file(&dir, &POPULAR_LIST);
    if u.popular_top > 0 {
        let res = update_list(&dl_agent, &dir, &POPULAR_LIST, POPULAR_INTERVAL, &sources(&POPULAR_LIST), "", USER_AGENT, &psl, now, u.popular_top as u64);
        record(&POPULAR_LIST, res);
    }

    for f in &feeds {
        if !f.default_enabled {
            eprintln!("scour update: [{}] terms: {}", f.id, f.terms);
        }
        let creds = feed_credentials(f, abusech_key, u);
        for l in f.lists {
            let res = match &creds {
                Ok((key, ua)) => update_list(&dl_agent, &dir, l, f.min_interval, &sources(l), key, ua, &psl, now, 0),
                Err(e) => Err(anyhow::anyhow!("{e}")),
            };
            record(l, res);
        }
    }

    let mut specs = Vec::new();
    for l in feeds.iter().flat_map(|f| f.lists) {
        let path = list_file(&dir, l);
        if let ListKind::Feed(format) = l.kind
            && path.is_file()
        {
            let changed = ListState::load(&dir, l).changed as i64;
            if !l.may_be_static
                && let Some(days) = crate::url::stale(changed, u.stale_days, now as i64)
            {
                eprintln!(
                    "scour update: warning: [{}] entries have not changed for {days} days (since {}); the provider may have stopped updating it (--url-stale-days {})",
                    l.name,
                    crate::url::rfc3339(changed),
                    u.stale_days
                );
            }
            specs.push(FeedSpec { name: l.name.to_string(), format, path, changed, may_be_static: l.may_be_static });
        }
    }
    if specs.is_empty() {
        bail!("no URL feed has been downloaded yet; {} not written", u.out_db.display());
    }
    let popular_opt = (u.popular_top > 0 && popular_file.is_file()).then(|| popular_file.clone());
    if u.popular_top > 0 && popular_opt.is_none() {
        eprintln!("scour update: warning: no popularity list downloaded yet; the URL database is built without the popular-domain guard");
    }
    let opts = urlbuild::CompileOptions {
        feeds: specs,
        allow_files: u.allow_files.clone(),
        default_allow: true,
        redirector_files: Vec::new(),
        default_redirectors: true,
        psl_file: psl_file.is_file().then(|| psl_file.clone()),
        popular_file: popular_opt,
        popular_top: u.popular_top,
        stale_days: u.stale_days,
    };
    let inputs_file = dir.join(".url-db.inputs");
    let compiled = if std::fs::read_to_string(&inputs_file).is_ok_and(|s| s == url_inputs(&u.out_db, &opts)) {
        eprintln!("scour update: URL database {} is up to date", u.out_db.display());
        false
    } else {
        if let Some(parent) = u.out_db.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let t = Instant::now();
        let c = urlbuild::compile(&opts, &u.out_db)?;
        eprint!("{}", urlbuild::summary(&c, &u.out_db.display().to_string()));
        eprintln!("scour update: compiled the URL database in {:.1}s", t.elapsed().as_secs_f64());
        write_atomic(&inputs_file, url_inputs(&u.out_db, &opts).as_bytes())?;
        true
    };
    let mut reloaded = false;
    if compiled && let Some(url) = &u.reload_url {
        trigger_reload(agent, url, api_key)?;
        eprintln!("scour update: triggered URL database reload at {url}");
        reloaded = true;
    }
    Ok(UrlUpdateReport { lists: results, compiled, reloaded })
}

/// Fuzz entrypoint: download checks, unpacking, state, HTTP date and fingerprint parsing on
/// untrusted bytes.
pub fn fuzz_url_feed(data: &[u8]) {
    static PSL: std::sync::OnceLock<Psl> = std::sync::OnceLock::new();
    let psl = PSL.get_or_init(Psl::embedded);
    let lossy = String::from_utf8_lossy(data);
    let _ = ListState::parse(&lossy);
    let _ = http_date(&lossy);
    let _ = content_hash(data);
    let _ = parse_sha256_sidecar(&lossy, Some("foxhole_generic.cdb"));
    let _ = parse_github_release_asset(&lossy, "yara-forge-rules-core.zip");
    for l in URL_FEEDS.iter().flat_map(|f| f.lists).chain([&PSL_LIST, &POPULAR_LIST]) {
        let small = UrlList { max_bytes: 1 << 20, ..*l };
        if let Ok(d) = unpack(&small, data.to_vec()) {
            let _ = check_list(&small, &d, Some("text/plain"), psl, 1000);
        }
    }
}

#[cfg(test)]
mod integrity_tests {
    use super::*;

    #[test]
    fn parse_sha256_sidecar_formats() {
        let h = "882d8650b4526f9395fbdb26b8370170bcd5df144be4718c97378fdcc69aeebd";
        // Sanesecurity format
        assert_eq!(
            parse_sha256_sidecar(&format!("{h} ?SHA256*foxhole_generic.cdb\n"), Some("foxhole_generic.cdb")),
            Some(h.into())
        );
        // Coreutils multi-line format
        let other = "0000000000000000000000000000000000000000000000000000000000000000";
        assert_eq!(
            parse_sha256_sidecar(&format!("{other}  other.cdb\n{h}  rogue.hdb\n"), Some("rogue.hdb")),
            Some(h.into())
        );
        // BSD format
        assert_eq!(
            parse_sha256_sidecar(&format!("SHA256 (rogue.hdb) = {}\n", h.to_ascii_uppercase()), Some("rogue.hdb")),
            Some(h.into())
        );
        // Bare hash
        assert_eq!(parse_sha256_sidecar(h, None), Some(h.into()));
        // Garbage
        assert_eq!(parse_sha256_sidecar("not-a-hash", Some("rogue.hdb")), None);
    }

    #[test]
    fn parse_github_release_asset_extracts_digest_and_size() {
        let sample = r#"{
            "tag_name": "20261206",
            "assets": [
                {"name": "other.txt", "size": 10, "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000", "browser_download_url": "https://example.com/other.txt"},
                {"name": "yara-forge-rules-core.zip", "uploader": {"login": "bot"}, "size": 1733965, "digest": "sha256:edcf7089d95c724bd878dd67f8465989ef081757ccf521e7138db6ec0fabd871", "browser_download_url": "https://github.com/YARAHQ/yara-forge/releases/download/20261206/yara-forge-rules-core.zip"}
            ]
        }"#;
        let meta = parse_github_release_asset(sample, "yara-forge-rules-core.zip").expect("asset found");
        assert_eq!(meta.size, Some(1733965));
        assert_eq!(
            meta.sha256.as_deref(),
            Some("edcf7089d95c724bd878dd67f8465989ef081757ccf521e7138db6ec0fabd871")
        );
        assert!(meta.download_url.ends_with("yara-forge-rules-core.zip"));
        assert!(parse_github_release_asset(sample, "missing.zip").is_none());
    }

    #[test]
    fn manifest_detects_tampering_and_status_roundtrips() {
        let dir = std::env::temp_dir().join(format!("scour_integrity_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (n, b) = commit_staged_files(
            &dir,
            &[
                ("rules.yar".into(), b"rule a { condition: true }\n".to_vec()),
                ("iocs.sha256".into(), b"aaaa ESET.Test\n".to_vec()),
            ],
        )
        .expect("commit staged");
        assert_eq!(n, 2);
        assert!(b > 0);
        assert!(verify_dir_manifest(&dir));

        // Tampering with a cached file must invalidate the manifest
        std::fs::write(dir.join("rules.yar"), b"tampered").unwrap();
        assert!(!verify_dir_manifest(&dir));

        // Feed status roundtrip
        let statuses = vec![
            FeedResult::ok("yara-forge", "updated (1 bundles, 1.7 MiB, sha256 verified)", 1, 1733965, true, Some("sha256")),
            FeedResult::missing_dep("clamav", "skipped (no freshclam)", "freshclam missing"),
        ];
        write_feed_status_file(&dir, &statuses);
        let loaded = load_feed_status_file(&dir);
        assert_eq!(loaded, statuses);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
