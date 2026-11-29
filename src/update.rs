//! Multi-feed signature updater (`scour update`).
//!
//! Downloads curated open-source threat-intelligence feeds at runtime with ETag / `304` caching,
//! extracts recognized signature formats (`.cvd`/`.cld`, `.hdb`/`.hsb`/`.ndb`/`.ldb`/`.cdb`,
//! `.yar`/`.yara`, `.sha256`/`.sha1`/`.md5`/`.csv`), compiles them atomically into one `.scdb`,
//! and optionally triggers zero-downtime `POST /reload` on a running `scour serve`.
//!
//! No third-party signatures are bundled inside `scour` itself so the repository stays 100% Apache-2.0.

use crate::compile::{self, CompileOptions};
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::io::{Cursor, Read};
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
];

pub struct UpdateOptions {
    pub feeds: Vec<String>,
    pub feeds_dir: PathBuf,
    pub out_db: Option<PathBuf>,
    pub clamav_dir: Option<PathBuf>,
    pub clamav_mirror: Option<String>,
    pub run_freshclam: bool,
    pub extra_inputs: Vec<PathBuf>,
    pub include_pua: bool,
    pub include_indicators: bool,
    pub ignore_sigs: Vec<String>,
    pub abusech_key: Option<String>,
    pub reload_url: Option<String>,
    pub api_key: Option<String>,
}

#[derive(Debug)]
pub struct FeedResult {
    pub id: String,
    pub status: String,
    pub files: usize,
    pub bytes: u64,
}

#[derive(Debug)]
pub struct UpdateReport {
    pub feeds: Vec<FeedResult>,
    pub compiled_db: Option<PathBuf>,
    pub reloaded: bool,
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
            "  {:<15} {} ({}){}\n                  {}\n",
            f.id, f.name, f.license, def, f.description
        ));
    }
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

fn read_etag(dir: &Path, key: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(format!(".etag_{key}")))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn write_etag(dir: &Path, key: &str, etag: &str) {
    let _ = std::fs::write(dir.join(format!(".etag_{key}")), etag.trim());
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
    let mut buf = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(MAX_DOWNLOAD_BYTES + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading body from {url}"))?;
    if buf.len() as u64 > MAX_DOWNLOAD_BYTES {
        bail!("download from {url} exceeded {} MiB limit", MAX_DOWNLOAD_BYTES >> 20);
    }
    Ok(FetchOutcome::Downloaded { bytes: buf, etag })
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

fn clear_non_dot_files(dir: &Path) -> Result<()> {
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
        return Ok(());
    }
    for e in std::fs::read_dir(dir)? {
        let p = e?.path();
        if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with('.')) {
            continue;
        }
        if p.is_dir() {
            let _ = std::fs::remove_dir_all(&p);
        } else {
            let _ = std::fs::remove_file(&p);
        }
    }
    Ok(())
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
    let etag = read_etag(dir, "recent_csv");
    match fetch_url(agent, &url, etag.as_deref())? {
        FetchOutcome::NotModified => {
            let (files, bytes) = count_sig_files(dir);
            Ok(FeedResult { id: "malwarebazaar".into(), status: "up-to-date (304)".into(), files, bytes })
        }
        FetchOutcome::Downloaded { bytes, etag } => {
            if bytes.is_empty() {
                bail!("malwarebazaar feed returned empty body");
            }
            let dest = dir.join("malwarebazaar_recent.csv");
            std::fs::write(&dest, &bytes)?;
            if let Some(et) = etag {
                write_etag(dir, "recent_csv", &et);
            }
            let lines = bytes.iter().filter(|&&b| b == b'\n').count();
            Ok(FeedResult {
                id: "malwarebazaar".into(),
                status: format!("updated ({lines} rows)"),
                files: 1,
                bytes: bytes.len() as u64,
            })
        }
    }
}

fn update_eset(agent: &ureq::Agent, dir: &Path) -> Result<FeedResult> {
    std::fs::create_dir_all(dir)?;
    let url = "https://github.com/eset/malware-ioc/archive/refs/heads/master.zip";
    let etag = read_etag(dir, "master");
    match fetch_url(agent, url, etag.as_deref())? {
        FetchOutcome::NotModified => {
            let (files, bytes) = count_sig_files(dir);
            Ok(FeedResult { id: "eset".into(), status: "up-to-date (304)".into(), files, bytes })
        }
        FetchOutcome::Downloaded { bytes, etag } => {
            clear_non_dot_files(dir)?;
            let mut za = zip::ZipArchive::new(Cursor::new(&bytes)).context("opening eset zip")?;
            let mut nfiles = 0usize;
            let mut total_bytes = 0u64;
            let mut hashes_sha256 = HashSet::new();
            let mut hashes_sha1 = HashSet::new();
            let mut hashes_md5 = HashSet::new();

            for i in 0..za.len() {
                let mut f = za.by_index(i)?;
                if f.is_dir() {
                    continue;
                }
                let name = f.name().map(|s| s.into_owned()).unwrap_or_default();
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".yar") || lower.ends_with(".yara") {
                    let mut buf = Vec::new();
                    f.by_ref().take(8 << 20).read_to_end(&mut buf)?;
                    let flat = sanitize_flat_name(name.trim_start_matches("malware-ioc-master/"));
                    let dest = dir.join(flat);
                    std::fs::write(&dest, &buf)?;
                    nfiles += 1;
                    total_bytes += buf.len() as u64;
                } else if lower.contains("samples.sha256")
                    || lower.ends_with(".sha256")
                    || lower.contains("samples.sha1")
                    || lower.ends_with(".sha1")
                    || lower.contains("samples.md5")
                    || lower.ends_with(".md5")
                {
                    let mut text = String::new();
                    f.by_ref().take(4 << 20).read_to_string(&mut text)?;
                    let fam = name
                        .trim_start_matches("malware-ioc-master/")
                        .split('/')
                        .next()
                        .unwrap_or("Generic");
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
            let write_hashes = |fname: &str, set: &HashSet<(String, String)>| -> Result<(usize, u64)> {
                if set.is_empty() {
                    return Ok((0, 0));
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
                let p = dir.join(fname);
                std::fs::write(&p, out.as_bytes())?;
                Ok((1, out.len() as u64))
            };
            for (fname, set) in [
                ("eset_iocs.sha256", &hashes_sha256),
                ("eset_iocs.sha1", &hashes_sha1),
                ("eset_iocs.md5", &hashes_md5),
            ] {
                let (c, b) = write_hashes(fname, set)?;
                nfiles += c;
                total_bytes += b;
            }
            if let Some(et) = etag {
                write_etag(dir, "master", &et);
            }
            Ok(FeedResult {
                id: "eset".into(),
                status: format!(
                    "updated ({nfiles} files, {} sha256 / {} sha1 / {} md5)",
                    hashes_sha256.len(),
                    hashes_sha1.len(),
                    hashes_md5.len()
                ),
                files: nfiles,
                bytes: total_bytes,
            })
        }
    }
}

fn update_yara_forge(agent: &ureq::Agent, dir: &Path) -> Result<FeedResult> {
    std::fs::create_dir_all(dir)?;
    let url = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
    let etag = read_etag(dir, "core");
    match fetch_url(agent, url, etag.as_deref())? {
        FetchOutcome::NotModified => {
            let (files, bytes) = count_sig_files(dir);
            Ok(FeedResult { id: "yara-forge".into(), status: "up-to-date (304)".into(), files, bytes })
        }
        FetchOutcome::Downloaded { bytes, etag } => {
            clear_non_dot_files(dir)?;
            let mut za = zip::ZipArchive::new(Cursor::new(&bytes)).context("opening yara-forge zip")?;
            let mut nfiles = 0usize;
            let mut total_bytes = 0u64;
            for i in 0..za.len() {
                let mut f = za.by_index(i)?;
                if f.is_dir() {
                    continue;
                }
                let name = f.name().map(|s| s.into_owned()).unwrap_or_default();
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".yar") || lower.ends_with(".yara") {
                    let mut buf = Vec::new();
                    f.by_ref().take(64 << 20).read_to_end(&mut buf)?;
                    let base = Path::new(&name)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("yara-forge-core.yar");
                    let dest = dir.join(sanitize_flat_name(base));
                    std::fs::write(&dest, &buf)?;
                    nfiles += 1;
                    total_bytes += buf.len() as u64;
                }
            }
            if nfiles == 0 {
                bail!("yara-forge archive contained no .yar files");
            }
            if let Some(et) = etag {
                write_etag(dir, "core", &et);
            }
            Ok(FeedResult {
                id: "yara-forge".into(),
                status: format!("updated ({nfiles} bundles, {:.1} MiB)", total_bytes as f64 / 1048576.0),
                files: nfiles,
                bytes: total_bytes,
            })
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
    let mut updated = 0usize;
    let mut not_mod = 0usize;
    let mut failed = 0usize;
    for fname in FILES {
        let etag = read_etag(dir, fname);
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
                    if !bytes.is_empty() {
                        std::fs::write(dir.join(fname), &bytes)?;
                        if let Some(et) = etag {
                            write_etag(dir, fname, &et);
                        }
                        updated += 1;
                        ok = true;
                        break;
                    }
                }
                Err(_) => continue,
            }
        }
        if !ok {
            failed += 1;
        }
    }
    let (files, bytes) = count_sig_files(dir);
    if files == 0 && failed > 0 {
        bail!("all Sanesecurity mirrors failed");
    }
    Ok(FeedResult {
        id: "sanesecurity".into(),
        status: format!("updated {updated}, unchanged {not_mod}, failed {failed}"),
        files,
        bytes,
    })
}

fn update_amnesty(agent: &ureq::Agent, dir: &Path) -> Result<FeedResult> {
    std::fs::create_dir_all(dir)?;
    let url = "https://github.com/AmnestyTech/investigations/archive/refs/heads/master.zip";
    let etag = read_etag(dir, "master");
    match fetch_url(agent, url, etag.as_deref())? {
        FetchOutcome::NotModified => {
            let (files, bytes) = count_sig_files(dir);
            Ok(FeedResult { id: "amnesty".into(), status: "up-to-date (304)".into(), files, bytes })
        }
        FetchOutcome::Downloaded { bytes, etag } => {
            clear_non_dot_files(dir)?;
            let mut za = zip::ZipArchive::new(Cursor::new(&bytes)).context("opening amnesty zip")?;
            let mut sha256s: HashSet<(String, String)> = HashSet::new();
            for i in 0..za.len() {
                let mut f = za.by_index(i)?;
                if f.is_dir() {
                    continue;
                }
                let name = f.name().map(|s| s.into_owned()).unwrap_or_default();
                let lower = name.to_ascii_lowercase();
                if !(lower.ends_with(".csv") || lower.ends_with(".stix2") || lower.ends_with(".txt")) {
                    continue;
                }
                let mut text = String::new();
                if f.by_ref().take(8 << 20).read_to_string(&mut text).is_err() {
                    continue;
                }
                let case_name = name
                    .trim_start_matches("investigations-master/")
                    .split('/')
                    .next()
                    .unwrap_or("Spyware");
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
            let dest = dir.join("amnesty_iocs.sha256");
            std::fs::write(&dest, out.as_bytes())?;
            if let Some(et) = etag {
                write_etag(dir, "master", &et);
            }
            Ok(FeedResult {
                id: "amnesty".into(),
                status: format!("updated ({} sha256)", rows.len()),
                files: 1,
                bytes: out.len() as u64,
            })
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
        let mut updated = 0usize;
        let mut not_mod = 0usize;
        for fname in ["main.cvd", "daily.cvd"] {
            let etag = read_etag(dir, fname);
            let url = format!("{base}/{fname}");
            match fetch_url(agent, &url, etag.as_deref())? {
                FetchOutcome::NotModified => not_mod += 1,
                FetchOutcome::Downloaded { bytes, etag } => {
                    std::fs::write(dir.join(fname), &bytes)?;
                    if let Some(et) = etag {
                        write_etag(dir, fname, &et);
                    }
                    updated += 1;
                }
            }
        }
        let (files, bytes) = count_sig_files(dir);
        return Ok((
            FeedResult {
                id: "clamav".into(),
                status: format!("mirror updated {updated}, unchanged {not_mod}"),
                files,
                bytes,
            },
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
            FeedResult {
                id: "clamav".into(),
                status: format!("local dir ({})", cd.display()),
                files,
                bytes,
            },
            Some(cd.to_path_buf()),
        ));
    }

    // Try system /var/lib/clamav if present, otherwise try freshclam into feeds/clamav
    let sys_dir = Path::new("/var/lib/clamav");
    if sys_dir.exists() {
        let (files, bytes) = count_sig_files(sys_dir);
        if files > 0 {
            return Ok((
                FeedResult {
                    id: "clamav".into(),
                    status: "system /var/lib/clamav".into(),
                    files,
                    bytes,
                },
                Some(sys_dir.to_path_buf()),
            ));
        }
    }
    if run_freshclam {
        std::fs::create_dir_all(dir)?;
        let st = std::process::Command::new("freshclam")
            .arg(format!("--datadir={}", dir.display()))
            .status();
        if let Ok(s) = st && s.success() {
            let (files, bytes) = count_sig_files(dir);
            return Ok((
                FeedResult {
                    id: "clamav".into(),
                    status: "updated via freshclam".into(),
                    files,
                    bytes,
                },
                Some(dir.to_path_buf()),
            ));
        }
    }
    Ok((
        FeedResult {
            id: "clamav".into(),
            status: "skipped (no freshclam, --clamav-dir, or --clamav-mirror)".into(),
            files: 0,
            bytes: 0,
        },
        None,
    ))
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

pub fn run_update(opts: &UpdateOptions) -> Result<UpdateReport> {
    let started = Instant::now();
    std::fs::create_dir_all(&opts.feeds_dir)
        .with_context(|| format!("creating feeds dir {}", opts.feeds_dir.display()))?;
    let agent = http_agent();

    let mut results = Vec::new();
    let mut compile_inputs: Vec<PathBuf> = Vec::new();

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
                    Err(e) => FeedResult { id: id.clone(), status: format!("error: {e:#}"), files: 0, bytes: 0 },
                }
            }
            "malwarebazaar" => match update_malwarebazaar(&agent, &fdir, opts.abusech_key.as_deref()) {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult { id: id.clone(), status: format!("error: {e:#}"), files: 0, bytes: 0 },
            },
            "eset" => match update_eset(&agent, &fdir) {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult { id: id.clone(), status: format!("error: {e:#}"), files: 0, bytes: 0 },
            },
            "yara-forge" => match update_yara_forge(&agent, &fdir) {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult { id: id.clone(), status: format!("error: {e:#}"), files: 0, bytes: 0 },
            },
            "sanesecurity" => match update_sanesecurity(&agent, &fdir) {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult { id: id.clone(), status: format!("error: {e:#}"), files: 0, bytes: 0 },
            },
            "amnesty" => match update_amnesty(&agent, &fdir) {
                Ok(r) => {
                    compile_inputs.push(fdir);
                    r
                }
                Err(e) => FeedResult { id: id.clone(), status: format!("error: {e:#}"), files: 0, bytes: 0 },
            },
            other => bail!("unknown feed '{other}' (run `scour update --list-feeds` to see available feeds)"),
        };
        eprintln!("scour update: [{:<14}] {} ({} files)", res.id, res.status, res.files);
        results.push(res);
    }

    compile_inputs.extend(opts.extra_inputs.iter().cloned());

    // Record update timestamp metadata
    let now_s = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let _ = std::fs::write(opts.feeds_dir.join(".last_update"), format!("{now_s}\n"));

    let mut compiled_db = None;
    if let Some(out) = &opts.out_db {
        if compile_inputs.is_empty() {
            bail!("no signature feeds available to compile");
        }
        if let Some(parent) = out.parent() && !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
        eprintln!("scour update: compiling {} source(s) into {}...", compile_inputs.len(), out.display());
        compile::compile_with_opts(
            &compile_inputs,
            out,
            CompileOptions {
                include_pua: opts.include_pua,
                skip_yara_indicators: !opts.include_indicators,
                ignore_sigs: opts.ignore_sigs.clone(),
            },
        )?;
        compiled_db = Some(out.clone());
    }

    let mut reloaded = false;
    if let Some(url) = &opts.reload_url {
        trigger_reload(&agent, url, opts.api_key.as_deref())?;
        eprintln!("scour update: triggered live reload at {url}");
        reloaded = true;
    }

    Ok(UpdateReport {
        feeds: results,
        compiled_db,
        reloaded,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}
