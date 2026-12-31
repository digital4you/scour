//! Privilege-separated endpoint agent (`scour agent`):
//! - Watches configured directories in real time (`notify`: inotify / ReadDirectoryChangesW / FSEvents)
//! - Streams file bytes to a sandboxed `scour serve` worker over localhost HTTP (NEVER parses files in-process!)
//! - Quarantines infected files into an inert XOR-masked `0700` vault with atomic JSON ledger
//! - Serves a loopback-only local Control API + Server-Sent Events (SSE) stream for desktop UIs & CLIs
//!
//! Container deployments (`scour serve`) remain 100% untouched with zero host-filesystem permissions.

use crate::update::{self, UpdateOptions};
use anyhow::{bail, Context, Result};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const QUAR_MAGIC: &[u8; 8] = b"SCQR\x01\0\0\0";
const MAX_RECENT_EVENTS: usize = 200;
const MAX_WATCH_FILE_BYTES: u64 = 100 << 20;
const MAX_ACTIVE_NOTIFICATIONS: usize = 8;
const MAX_PENDING_WATCH_EVENTS: usize = 4096;
const MAX_TEMP_SUBDIR_WATCHES: usize = 32;

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub listen_addr: String,
    pub api_key: Option<String>,
    pub scanner_url: Option<String>,
    pub scanner_api_key: Option<String>,
    pub db_path: Option<PathBuf>,
    pub ml_db_path: Option<PathBuf>,
    pub ml_enabled: bool,
    pub watch_paths: Vec<PathBuf>,
    pub excludes: Vec<String>,
    pub quarantine_dir: PathBuf,
    pub feeds_dir: PathBuf,
    pub feeds: Vec<String>,
    pub clamav_dir: Option<PathBuf>,
    pub auto_quarantine: bool,
    pub policy_strict: bool,
    pub desktop_notifications: bool,
}

#[derive(Clone, Debug)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: String,
    pub filename: String,
    pub blake3: String,
    pub size: u64,
    pub verdict: String,
    pub matches: Vec<String>,
    pub detected_type: String,
    pub quarantined_at: u64,
}

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub clean: bool,
    pub verdict: String,
    pub matches: Vec<String>,
    pub detected_type: String,
    pub blake3: String,
    pub size: u64,
    pub ml_model: Option<String>,
    pub ml_score: Option<f32>,
}

struct RuntimeSettings {
    auto_quarantine: bool,
    policy_strict: bool,
    desktop_notifications: bool,
    ml_enabled: bool,
    prompt_shield_enabled: bool,
    url_check_enabled: bool,
    immune_traps_enabled: bool,
    timemachine_enabled: bool,
    edr_enabled: bool,
    usb_autoscan_enabled: bool,
    auto_update_enabled: bool,
    update_interval_mins: u64,
    scheduled_scan_hours: u64,
    delta_cache_enabled: bool,
    watch_paused: bool,
    llm_url: Option<String>,
    llm_model: Option<String>,
    webhook_url: Option<String>,
    audit_log_path: Option<String>,
    syslog_addr: Option<String>,
    watch_paths: Vec<PathBuf>,
    excludes: Vec<String>,
    trusted_hashes: Vec<String>,
    feeds: Vec<String>,
    url_feeds: Vec<String>,
    custom_vault_deny: Vec<String>,
}

struct EventHub {
    recent: VecDeque<String>,
    subscribers: Vec<mpsc::SyncSender<String>>,
}

impl EventHub {
    fn new() -> Self {
        Self { recent: VecDeque::with_capacity(MAX_RECENT_EVENTS), subscribers: Vec::new() }
    }
    fn publish(&mut self, json_line: String) {
        if self.recent.len() >= MAX_RECENT_EVENTS {
            self.recent.pop_front();
        }
        self.recent.push_back(json_line.clone());
        self.subscribers.retain(|tx| tx.try_send(json_line.clone()).is_ok());
    }
    fn subscribe(&mut self) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::sync_channel(64);
        self.subscribers.push(tx);
        rx
    }
}

struct AgentState {
    cfg: AgentConfig,
    scanner_url: String,
    scanner_api_key: Option<String>,
    url_db_path: Option<PathBuf>,
    config_file: PathBuf,
    baseline_file: PathBuf,
    settings: RwLock<RuntimeSettings>,
    feed_status: RwLock<Vec<update::FeedResult>>,
    watcher: Mutex<Option<RecommendedWatcher>>,
    vault: Mutex<QuarantineVault>,
    immune: Mutex<crate::immune::ImmuneTrapManager>,
    timemachine: Mutex<crate::timemachine::TimeMachine>,
    edr_findings: RwLock<Vec<crate::edr::ProcessFinding>>,
    last_posture: RwLock<Option<crate::posture::PostureReport>>,
    net_policy: RwLock<(String, std::collections::HashSet<String>, std::collections::HashSet<String>)>,
    active_scans: Mutex<HashMap<String, Arc<AtomicBool>>>,
    audit: Arc<crate::audit::AuditSink>,
    honey_dir: PathBuf,
    hub: Mutex<EventHub>,
    suppressed: Mutex<HashMap<PathBuf, Instant>>,
    files_scanned: AtomicU64,
    threats_detected: AtomicU64,
    persistence_added: AtomicUsize,
    sensor_connected: AtomicBool,
    updating: AtomicBool,
    notify_capable: bool,
    active_notifs: Arc<AtomicUsize>,
    started: Instant,
    http: ureq::Agent,
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_escape(s));
    }
    out.push(']');
    out
}

/// Minimal JSON string/bool field extractors (zero serde dependency!).
fn json_get_str(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let pos = body.find(&pat)? + pat.len();
    let rest = body[pos..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Ok(v) = u32::from_str_radix(&hex, 16)
                        && let Some(ch) = char::from_u32(v)
                    {
                        out.push(ch);
                    }
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

fn json_get_bool(body: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{key}\"");
    let pos = body.find(&pat)? + pat.len();
    let rest = body[pos..].trim_start().strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn json_get_u64(body: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\"");
    let pos = body.find(&pat)? + pat.len();
    let rest = body[pos..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn json_get_f32(body: &str, key: &str) -> Option<f32> {
    let pat = format!("\"{key}\"");
    let pos = body.find(&pat)? + pat.len();
    let rest = body[pos..].trim_start().strip_prefix(':')?.trim_start();
    let end = rest
        .find(|c: char| !(c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e' | 'E')))
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn json_get_str_array(body: &str, key: &str) -> Option<Vec<String>> {
    let pat = format!("\"{key}\"");
    let pos = body.find(&pat)? + pat.len();
    let rest = body[pos..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('[')?;
    let mut items = Vec::new();
    let mut chars = rest.chars().peekable();
    loop {
        while matches!(chars.peek(), Some(' ' | '\t' | '\r' | '\n' | ',')) {
            chars.next();
        }
        match chars.peek() {
            Some(']') => return Some(items),
            Some('"') => {
                chars.next();
                let mut s = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => match chars.next()? {
                            '"' => s.push('"'),
                            '\\' => s.push('\\'),
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            o => s.push(o),
                        },
                        c => s.push(c),
                    }
                }
                items.push(s);
            }
            _ => return None,
        }
    }
}

fn xor_mask_in_place(id: &str, data: &mut [u8]) {
    let key = *blake3::hash(id.as_bytes()).as_bytes();
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= key[i & 31];
    }
}

/// Inert quarantine vault storing XOR-masked payloads and a simple line-delimited JSON ledger (`ledger.jsonl`).
pub struct QuarantineVault {
    dir: PathBuf,
    entries: Vec<QuarantineEntry>,
}

impl QuarantineVault {
    pub fn open(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("creating quarantine dir {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let mut entries = Vec::new();
        let ledger = dir.join("ledger.jsonl");
        if let Ok(text) = std::fs::read_to_string(&ledger) {
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                if let (Some(id), Some(original_path)) = (json_get_str(t, "id"), json_get_str(t, "original_path")) {
                    entries.push(QuarantineEntry {
                        filename: json_get_str(t, "filename").unwrap_or_default(),
                        blake3: json_get_str(t, "blake3").unwrap_or_default(),
                        size: json_get_u64(t, "size").unwrap_or(0),
                        verdict: json_get_str(t, "verdict").unwrap_or_else(|| "infected".into()),
                        matches: json_get_str_array(t, "matches").unwrap_or_default(),
                        detected_type: json_get_str(t, "detected_type").unwrap_or_else(|| "binary".into()),
                        quarantined_at: json_get_u64(t, "quarantined_at").unwrap_or(0),
                        id,
                        original_path,
                    });
                }
            }
        }
        Ok(Self { dir, entries })
    }

    fn save_ledger(&self) -> Result<()> {
        let mut out = String::new();
        for e in &self.entries {
            out.push_str(&e.to_json());
            out.push('\n');
        }
        let tmp = self.dir.join("ledger.jsonl.tmp");
        let dst = self.dir.join("ledger.jsonl");
        std::fs::write(&tmp, out.as_bytes())?;
        std::fs::rename(&tmp, &dst)?;
        Ok(())
    }

    pub fn list(&self) -> &[QuarantineEntry] {
        &self.entries
    }

    pub fn quarantine_file(&mut self, path: &Path, res: &ScanResult) -> Result<QuarantineEntry> {
        let mut raw = read_regular_file_nofollow(path, MAX_WATCH_FILE_BYTES)
            .with_context(|| format!("reading {} for quarantine", path.display()))?;
        let ts = now_unix();
        let short_hash = &res.blake3[..res.blake3.len().min(8)];
        let id = format!("q-{ts}-{short_hash}");
        let quar_path = self.dir.join(format!("{id}.quar"));

        xor_mask_in_place(&id, &mut raw);
        let mut f = std::fs::File::create(&quar_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&quar_path, std::fs::Permissions::from_mode(0o600));
        }
        f.write_all(QUAR_MAGIC)?;
        f.write_all(&raw)?;
        f.sync_all()?;
        drop(f);

        std::fs::remove_file(path)
            .with_context(|| format!("removing original infected file {}", path.display()))?;

        let entry = QuarantineEntry {
            id,
            original_path: path.to_string_lossy().into_owned(),
            filename: path.file_name().and_then(|n| n.to_str()).unwrap_or("unknown").to_string(),
            blake3: res.blake3.clone(),
            size: res.size,
            verdict: res.verdict.clone(),
            matches: res.matches.clone(),
            detected_type: res.detected_type.clone(),
            quarantined_at: ts,
        };
        self.entries.push(entry.clone());
        self.save_ledger()?;
        Ok(entry)
    }

    pub fn restore(&mut self, id: &str) -> Result<PathBuf> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .context("quarantine entry not found")?;
        let entry = self.entries[idx].clone();
        let quar_path = self.dir.join(format!("{id}.quar"));
        let raw = std::fs::read(&quar_path).context("reading quarantine blob")?;
        if raw.len() < 8 || &raw[..8] != QUAR_MAGIC {
            bail!("corrupt quarantine blob header");
        }
        let mut payload = raw[8..].to_vec();
        xor_mask_in_place(id, &mut payload);
        let dest = PathBuf::from(&entry.original_path);
        if let Some(p) = dest.parent() && !p.as_os_str().is_empty() {
            std::fs::create_dir_all(p)?;
        }
        std::fs::write(&dest, &payload)
            .with_context(|| format!("restoring file to {}", dest.display()))?;
        let _ = std::fs::remove_file(&quar_path);
        self.entries.remove(idx);
        self.save_ledger()?;
        Ok(dest)
    }

    pub fn delete(&mut self, id: &str) -> Result<bool> {
        let Some(idx) = self.entries.iter().position(|e| e.id == id) else {
            return Ok(false);
        };
        let quar_path = self.dir.join(format!("{id}.quar"));
        let _ = std::fs::remove_file(&quar_path);
        self.entries.remove(idx);
        self.save_ledger()?;
        Ok(true)
    }

    /// Safely unmask a quarantined payload in memory without writing it back to user directories.
    pub fn read_payload(&self, id: &str) -> Result<(QuarantineEntry, Vec<u8>)> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.id == id)
            .cloned()
            .context("quarantine entry not found")?;
        let quar_path = self.dir.join(format!("{id}.quar"));
        let raw = std::fs::read(&quar_path).context("reading quarantine blob")?;
        if raw.len() < 8 || &raw[..8] != QUAR_MAGIC {
            bail!("corrupt quarantine blob header");
        }
        let mut payload = raw[8..].to_vec();
        xor_mask_in_place(id, &mut payload);
        Ok((entry, payload))
    }
}

impl QuarantineEntry {
    fn to_json(&self) -> String {
        format!(
            "{{\"id\":{},\"original_path\":{},\"filename\":{},\"blake3\":{},\"size\":{},\"verdict\":{},\"matches\":{},\"detected_type\":{},\"quarantined_at\":{}}}",
            json_escape(&self.id),
            json_escape(&self.original_path),
            json_escape(&self.filename),
            json_escape(&self.blake3),
            self.size,
            json_escape(&self.verdict),
            json_str_array(&self.matches),
            json_escape(&self.detected_type),
            self.quarantined_at
        )
    }
}

/// Open and read a regular file without following symlinks (`O_NOFOLLOW` on Unix) so
/// shared directories like `/tmp` are immune to symlink-swap TOCTOU races.
fn read_regular_file_nofollow(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut f = opts.open(path)?;
    let md = f.metadata()?;
    if !md.file_type().is_file() {
        bail!("not a regular file");
    }
    if md.len() > max_bytes {
        bail!("file exceeds size limit");
    }
    let mut buf = Vec::with_capacity((md.len() as usize).min(1 << 20));
    std::io::Read::by_ref(&mut f).take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        bail!("file exceeded size limit while reading");
    }
    Ok(buf)
}

fn is_shared_temp_path(path: &Path) -> bool {
    #[cfg(unix)]
    {
        if path == Path::new("/tmp")
            || path == Path::new("/var/tmp")
            || path == Path::new("/private/tmp")
            || path == Path::new("/private/var/tmp")
            || path.starts_with("/tmp/")
            || path.starts_with("/var/tmp/")
            || path.starts_with("/private/tmp/")
            || path.starts_with("/private/var/tmp/")
        {
            return true;
        }
        if let Ok(md) = std::fs::symlink_metadata(path) {
            use std::os::unix::fs::PermissionsExt;
            if md.is_dir() && (md.permissions().mode() & 0o1000) != 0 {
                return true;
            }
        }
        false
    }
    #[cfg(not(unix))]
    {
        let tmp = std::env::temp_dir();
        path == tmp || path.starts_with(&tmp)
    }
}

#[cfg(target_os = "linux")]
fn find_bin_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn detect_desktop_notify_capable() -> bool {
    #[cfg(target_os = "linux")]
    {
        if find_bin_in_path("notify-send").is_none() && find_bin_in_path("gdbus").is_none() {
            return false;
        }
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
            return true;
        }
        if let Ok(rt) = std::env::var("XDG_RUNTIME_DIR")
            && !rt.trim().is_empty()
            && Path::new(&rt).join("bus").exists()
        {
            return true;
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        Path::new("/usr/bin/osascript").is_file()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

#[cfg(any(target_os = "linux", test))]
fn gvariant_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

fn sanitize_notification_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_chars));
    let mut count = 0usize;
    for ch in raw.chars() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' | '\t' => out.push(' '),
            c if c.is_control() => continue,
            c => out.push(c),
        }
        count += 1;
    }
    out
}

struct NotifSlot(Arc<AtomicUsize>);
impl Drop for NotifSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

fn send_agent_notification(st: &AgentState, path: &Path, res: &ScanResult, quarantined: bool) {
    if !st.notify_capable || !st.settings.read().unwrap().desktop_notifications {
        return;
    }
    if st
        .active_notifs
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_ACTIVE_NOTIFICATIONS).then_some(n + 1)
        })
        .is_err()
    {
        return;
    }
    let slot = NotifSlot(Arc::clone(&st.active_notifs));
    let title = if quarantined {
        "Scour — Threat quarantined"
    } else {
        "Scour — Threat detected"
    };
    let label = if res.matches.is_empty() {
        res.verdict.as_str()
    } else {
        res.matches[0].as_str()
    };
    let safe_title = sanitize_notification_text(title, 120);
    let safe_body = sanitize_notification_text(
        &format!("{label} in {}", path.to_string_lossy()),
        280,
    );
    std::thread::spawn(move || {
        let _guard = slot;
        #[cfg(target_os = "linux")]
        {
            let in_flatpak = Path::new("/.flatpak-info").exists();
            let desktop_id = if in_flatpak {
                "ch.digital4you.Scour"
            } else {
                "scour-desktop"
            };
            let icon_arg = format!("--icon={desktop_id}");
            let hint_arg = format!("string:desktop-entry:{desktop_id}");
            let has_notify_send = find_bin_in_path("notify-send").is_some();
            let has_gui = find_bin_in_path("scour-desktop").is_some();

            if has_notify_send {
                if quarantined && has_gui {
                    let out = Command::new("notify-send")
                        .args([
                            "--app-name=Scour",
                            &icon_arg,
                            "--urgency=critical",
                            "--hint",
                            &hint_arg,
                            "--action=open=Open Quarantine",
                            "--",
                            &safe_title,
                            &safe_body,
                        ])
                        .stdin(Stdio::null())
                        .stderr(Stdio::null())
                        .output();
                    if let Ok(o) = out
                        && o.status.success()
                    {
                        if String::from_utf8_lossy(&o.stdout).trim() == "open" {
                            let _ = Command::new("scour-desktop")
                                .args(["--tab", "quarantine"])
                                .stdin(Stdio::null())
                                .stdout(Stdio::null())
                                .stderr(Stdio::null())
                                .spawn();
                        }
                        return;
                    }
                }
                // Fallback for non-quarantine alerts, headless GUIs, or libnotify < 0.8 without --action
                if Command::new("notify-send")
                    .args([
                        "--app-name=Scour",
                        &icon_arg,
                        "--urgency=critical",
                        "--hint",
                        &hint_arg,
                        "--",
                        &safe_title,
                        &safe_body,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
                {
                    return;
                }
            }

            // Flatpak / minimal-runtime fallback via gdbus (preinstalled in org.freedesktop.Platform)
            if find_bin_in_path("gdbus").is_some() {
                let gv_icon = gvariant_quote(desktop_id);
                let gv_title = gvariant_quote(&safe_title);
                let gv_body = gvariant_quote(&safe_body);
                let gv_hints = format!("{{'urgency': <byte 2>, 'desktop-entry': <{gv_icon}>}}");
                let _ = Command::new("gdbus")
                    .args([
                        "call",
                        "--session",
                        "--dest",
                        "org.freedesktop.Notifications",
                        "--object-path",
                        "/org/freedesktop/Notifications",
                        "--method",
                        "org.freedesktop.Notifications.Notify",
                        "'Scour'",
                        "0",
                        &gv_icon,
                        &gv_title,
                        &gv_body,
                        "[]",
                        &gv_hints,
                        "0",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        #[cfg(target_os = "macos")]
        {
            let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
            let script = format!(
                "display notification \"{}\" with title \"{}\"",
                esc(&safe_body),
                esc(&safe_title)
            );
            let _ = Command::new("/usr/bin/osascript")
                .args(["-e", &script])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = quarantined;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (safe_title, safe_body, quarantined);
        }
    });
}

fn watch_path_resilient(watcher: &mut RecommendedWatcher, wp: &Path) -> Result<()> {
    if is_shared_temp_path(wp) {
        watcher
            .watch(wp, RecursiveMode::NonRecursive)
            .with_context(|| format!("watching {}", wp.display()))?;
        #[cfg(unix)]
        if let Ok(rd) = std::fs::read_dir(wp) {
            use std::os::unix::fs::MetadataExt;
            let my_uid = unsafe { libc::geteuid() };
            let mut sub_count = 0usize;
            for e in rd.flatten() {
                if sub_count >= MAX_TEMP_SUBDIR_WATCHES {
                    break;
                }
                let p = e.path();
                if let Ok(md) = std::fs::symlink_metadata(&p)
                    && md.file_type().is_dir()
                    && md.uid() == my_uid
                    && watcher.watch(&p, RecursiveMode::NonRecursive).is_ok()
                {
                    sub_count += 1;
                }
            }
        }
        return Ok(());
    }
    if let Err(err) = watcher.watch(wp, RecursiveMode::Recursive) {
        eprintln!(
            "scour agent: recursive watch failed on {} ({err:#}); falling back to non-recursive watch",
            wp.display()
        );
        watcher
            .watch(wp, RecursiveMode::NonRecursive)
            .with_context(|| format!("watching {}", wp.display()))?;
    }
    Ok(())
}

fn feed_status_to_json(items: &[update::FeedResult]) -> String {
    let mut out = String::from("[");
    for (i, f) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let ver_json = f
            .verification
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".into());
        let det_json = f
            .detail
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".into());
        out.push_str(&format!(
            "{{\"id\":{},\"status\":{},\"verified\":{},\"verification\":{},\"detail\":{}}}",
            json_escape(&f.id),
            json_escape(&f.state),
            f.verified,
            ver_json,
            det_json,
        ));
    }
    out.push(']');
    out
}

fn is_excluded(path: &Path, quarantine_dir: &Path, feeds_dir: &Path, excludes: &[String]) -> bool {
    if path.starts_with(quarantine_dir) || path.starts_with(feeds_dir) {
        return true;
    }
    let s = path.to_string_lossy();
    let lower = s.to_ascii_lowercase();
    if lower.ends_with(".crdownload")
        || lower.ends_with(".part")
        || lower.ends_with(".tmp")
        || lower.ends_with(".quar")
        || lower.ends_with(".scdb")
        || lower.ends_with(".swp")
        || lower.ends_with(".swx")
        || lower.ends_with(".lock")
        || lower.ends_with('~')
    {
        return true;
    }
    if let Some(fname) = path.file_name().and_then(|n| n.to_str())
        && (fname.starts_with(".~lock.") || fname.starts_with("scour-"))
    {
        return true;
    }
    for comp in path.components() {
        let c = comp.as_os_str().to_string_lossy();
        if matches!(c.as_ref(), ".git" | "node_modules" | "target" | "proc" | "sys" | "dev") {
            return true;
        }
    }
    for ex in excludes {
        if !ex.is_empty() && s.contains(ex.as_str()) {
            return true;
        }
    }
    false
}

fn send_urgent_notification(st: &AgentState, title: &str, body_text: &str) {
    if !st.notify_capable || !st.settings.read().unwrap().desktop_notifications {
        return;
    }
    if st
        .active_notifs
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < MAX_ACTIVE_NOTIFICATIONS).then_some(n + 1)
        })
        .is_err()
    {
        return;
    }
    let slot = NotifSlot(Arc::clone(&st.active_notifs));
    let safe_title = sanitize_notification_text(title, 120);
    let safe_body = sanitize_notification_text(body_text, 280);
    std::thread::spawn(move || {
        let _guard = slot;
        #[cfg(target_os = "linux")]
        {
            let in_flatpak = Path::new("/.flatpak-info").exists();
            let desktop_id = if in_flatpak { "ch.digital4you.Scour" } else { "scour-desktop" };
            let icon_arg = format!("--icon={desktop_id}");
            let hint_arg = format!("string:desktop-entry:{desktop_id}");
            if find_bin_in_path("notify-send").is_some()
                && Command::new("notify-send")
                    .args([
                        "--app-name=Scour",
                        &icon_arg,
                        "--urgency=critical",
                        "--hint",
                        &hint_arg,
                        "--",
                        &safe_title,
                        &safe_body,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            {
                return;
            }
            if find_bin_in_path("gdbus").is_some() {
                let gv_icon = gvariant_quote(desktop_id);
                let gv_title = gvariant_quote(&safe_title);
                let gv_body = gvariant_quote(&safe_body);
                let gv_hints = format!("{{'urgency': <byte 2>, 'desktop-entry': <{gv_icon}>}}");
                let _ = Command::new("gdbus")
                    .args([
                        "call",
                        "--session",
                        "--dest",
                        "org.freedesktop.Notifications",
                        "--object-path",
                        "/org/freedesktop/Notifications",
                        "--method",
                        "org.freedesktop.Notifications.Notify",
                        "'Scour'",
                        "0",
                        &gv_icon,
                        &gv_title,
                        &gv_body,
                        "[]",
                        &gv_hints,
                        "0",
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        #[cfg(target_os = "macos")]
        {
            let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
            let script = format!(
                "display notification \"{}\" with title \"{}\"",
                esc(&safe_body),
                esc(&safe_title)
            );
            let _ = Command::new("/usr/bin/osascript")
                .args(["-e", &script])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (safe_title, safe_body);
        }
    });
}

fn list_local_vaccines(feeds_dir: &Path) -> Vec<String> {
    let dir = feeds_dir.join("vaccines");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let ext = p.extension()?.to_str()?;
            if ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara") {
                Some(p.file_name()?.to_string_lossy().into_owned())
            } else {
                None
            }
        })
        .collect();
    names.sort();
    names
}

fn resolved_ml_path(cfg: &AgentConfig) -> Option<PathBuf> {
    cfg.ml_db_path.clone().or_else(|| {
        cfg.db_path
            .as_ref()
            .and_then(|d| d.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("ml.scml"))
    })
}

fn handle_canary_trip(st: &AgentState, trip: &crate::immune::TrapTrip, auto_q: bool, tm_enabled: bool) {
    st.threats_detected.fetch_add(1, Ordering::Relaxed);
    eprintln!(
        "scour agent: IMMUNE TRAP TRIPPED ({}) at {} [frozen PIDs: {:?}]",
        trip.kind.name(),
        trip.path.display(),
        trip.frozen_pids
    );
    st.hub.lock().unwrap().publish(trip.to_json());
    send_urgent_notification(
        st,
        "Scour — Ransomware/Infostealer Trap Tripped!",
        &format!(
            "{} tampered at {} (frozen PIDs: {:?})",
            trip.kind.name(),
            trip.path.display(),
            trip.frozen_pids
        ),
    );
    if auto_q && tm_enabled {
        let receipt = st.timemachine.lock().unwrap().rollback_endangered(true);
        if receipt.restored > 0 {
            let mut sup = st.suppressed.lock().unwrap();
            let until = Instant::now() + Duration::from_secs(15);
            for rp in &receipt.paths {
                sup.insert(PathBuf::from(rp), until);
            }
            drop(sup);
            let ev = format!(
                "{{\"type\":\"timemachine_rollback\",\"restored\":{},\"failed\":{},\"timestamp\":{}}}",
                receipt.restored,
                receipt.failed,
                now_unix()
            );
            st.hub.lock().unwrap().publish(ev);
        }
    }
}

fn scan_via_worker(st: &AgentState, path: &Path, strict: bool) -> Result<Option<ScanResult>> {
    Ok(scan_via_worker_with_bytes(st, path, strict)?.map(|(r, _)| r))
}

fn scan_via_worker_with_bytes(st: &AgentState, path: &Path, strict: bool) -> Result<Option<(ScanResult, Vec<u8>)>> {
    let smd = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if !smd.file_type().is_file() || smd.len() == 0 || smd.len() > MAX_WATCH_FILE_BYTES {
        return Ok(None);
    }
    #[cfg(unix)]
    if is_shared_temp_path(path) {
        use std::os::unix::fs::MetadataExt;
        let my_uid = unsafe { libc::geteuid() };
        if smd.uid() != my_uid {
            return Ok(None);
        }
    }
    let data = match read_regular_file_nofollow(path, MAX_WATCH_FILE_BYTES) {
        Ok(b) if !b.is_empty() => b,
        _ => return Ok(None),
    };
    let size = data.len() as u64;
    let file_blake3 = blake3::hash(&data).to_hex().to_string();
    let (ml_enabled, prompt_shield, url_check, is_trusted) = {
        let s = st.settings.read().unwrap();
        (
            s.ml_enabled,
            s.prompt_shield_enabled,
            s.url_check_enabled,
            s.trusted_hashes.iter().any(|h| h.eq_ignore_ascii_case(&file_blake3)),
        )
    };
    if is_trusted {
        st.files_scanned.fetch_add(1, Ordering::Relaxed);
        return Ok(Some((
            ScanResult {
                clean: true,
                verdict: "clean".into(),
                matches: Vec::new(),
                detected_type: "trusted".into(),
                blake3: file_blake3,
                size,
                ml_model: None,
                ml_score: None,
            },
            data,
        )));
    }
    let ml_param = if ml_enabled { "ml=alert" } else { "ml=off" };
    let mut qs = vec![ml_param];
    if strict {
        qs.push("policy=strict");
    }
    if prompt_shield {
        qs.push("alert_prompt_injection=1");
    }
    if url_check && strict {
        qs.push("alert_url=1");
    }
    let url = format!("{}/scan?{}", st.scanner_url.trim_end_matches('/'), qs.join("&"));
    let mut req = st.http.post(&url).header("Content-Type", "application/octet-stream");
    if let Some(k) = &st.scanner_api_key {
        req = req.header("X-API-Key", k);
    }
    let mut resp = req.send(&data[..]).with_context(|| format!("POST {url}"))?;
    let status = resp.status().as_u16();
    let body = resp.body_mut().read_to_string().unwrap_or_default();
    if !(200..300).contains(&status) {
        bail!("worker returned HTTP {status}: {body}");
    }
    let clean = json_get_bool(&body, "clean").unwrap_or(true);
    let verdict = json_get_str(&body, "verdict").unwrap_or_else(|| if clean { "clean" } else { "infected" }.into());
    let matches = json_get_str_array(&body, "matches").unwrap_or_default();
    let detected_type = json_get_str(&body, "detected_type").unwrap_or_else(|| "binary".into());
    let blake3 = json_get_str(&body, "blake3").unwrap_or_else(|| blake3::hash(&data).to_hex().to_string());
    let (ml_model, ml_score) = if let Some(pos) = body.find("\"ml\":{") {
        let sub = &body[pos..];
        (json_get_str(sub, "model"), json_get_f32(sub, "score"))
    } else {
        (None, None)
    };
    st.files_scanned.fetch_add(1, Ordering::Relaxed);
    if !clean {
        st.threats_detected.fetch_add(1, Ordering::Relaxed);
    }
    Ok(Some((
        ScanResult { clean, verdict, matches, detected_type, blake3, size, ml_model, ml_score },
        data,
    )))
}

fn handle_detected_file(st: &AgentState, path: &Path, res: &ScanResult, do_quarantine: bool, source: &str) {
    let mut quarantined_id: Option<String> = None;
    if do_quarantine {
        match st.vault.lock().unwrap().quarantine_file(path, res) {
            Ok(entry) => {
                quarantined_id = Some(entry.id.clone());
                eprintln!(
                    "scour agent: QUARANTINED {} -> {} ({:?})",
                    path.display(),
                    entry.id,
                    res.matches
                );
            }
            Err(e) => {
                eprintln!("scour agent: quarantine failed for {}: {e:#}", path.display());
            }
        }
    } else {
        eprintln!("scour agent: DETECTED {} ({:?})", path.display(), res.matches);
    }
    let qid_json = quarantined_id
        .as_deref()
        .map(json_escape)
        .unwrap_or_else(|| "null".into());
    let ml_fields = match (&res.ml_model, res.ml_score) {
        (Some(m), Some(sc)) => format!(",\"ml_model\":{},\"ml_score\":{sc:.4}", json_escape(m)),
        _ => String::new(),
    };
    let ev = format!(
        "{{\"type\":\"detection\",\"source\":{},\"path\":{},\"verdict\":{},\"matches\":{},\"detected_type\":{},\"blake3\":{},\"size\":{},\"quarantine_id\":{}{},\"timestamp\":{}}}",
        json_escape(source),
        json_escape(&path.to_string_lossy()),
        json_escape(&res.verdict),
        json_str_array(&res.matches),
        json_escape(&res.detected_type),
        json_escape(&res.blake3),
        res.size,
        qid_json,
        ml_fields,
        now_unix()
    );
    st.hub.lock().unwrap().publish(ev);
    st.audit.emit_detection(source, &path.to_string_lossy(), &res.blake3, res.size, &res.matches);
    send_agent_notification(st, path, res, quarantined_id.is_some());
}

struct WorkerHealth {
    healthy: bool,
    sandbox: String,
    db_version: String,
    signatures: u64,
    rule_count: u64,
    hash_count: u64,
    db_bytes: u64,
    ml_loaded: bool,
    ml_models: Vec<String>,
}

fn check_worker_health(st: &AgentState) -> WorkerHealth {
    let url = format!("{}/health", st.scanner_url.trim_end_matches('/'));
    match st.http.get(&url).call() {
        Ok(mut r) if r.status().as_u16() == 200 => {
            let body = r.body_mut().read_to_string().unwrap_or_default();
            let (ml_loaded, ml_models) = if let Some(pos) = body.find("\"ml_db\":{") {
                let sub = &body[pos..];
                (
                    json_get_bool(sub, "loaded").unwrap_or(false),
                    json_get_str_array(sub, "models").unwrap_or_default(),
                )
            } else {
                (false, Vec::new())
            };
            WorkerHealth {
                healthy: true,
                sandbox: json_get_str(&body, "sandbox").unwrap_or_else(|| "unknown".into()),
                db_version: json_get_str(&body, "db_version").unwrap_or_else(|| "0".into()),
                signatures: json_get_u64(&body, "signatures").unwrap_or(0),
                rule_count: json_get_u64(&body, "rule_count").unwrap_or(0),
                hash_count: json_get_u64(&body, "hash_count").unwrap_or(0),
                db_bytes: json_get_u64(&body, "db_bytes").unwrap_or(0),
                ml_loaded,
                ml_models,
            }
        }
        _ => WorkerHealth {
            healthy: false,
            sandbox: "unreachable".into(),
            db_version: "0".into(),
            signatures: 0,
            rule_count: 0,
            hash_count: 0,
            db_bytes: 0,
            ml_loaded: false,
            ml_models: Vec::new(),
        },
    }
}

struct WorkerGuard(Child);
impl Drop for WorkerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_local_worker(
    db: &Path,
    ml_db: Option<&Path>,
    url_db: Option<&Path>,
    delta_cache: bool,
    api_key: Option<&str>,
) -> Result<(WorkerGuard, String)> {
    // Pick an ephemeral loopback port cleanly
    let probe = TcpListener::bind("127.0.0.1:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);
    let addr = format!("127.0.0.1:{port}");
    let exe = std::env::current_exe().context("locating scour executable")?;
    let mut cmd = Command::new(exe);
    cmd.args(["serve", "--db"])
        .arg(db)
        .args(["--http", &addr, "--sandbox", "auto"])
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    if let Some(mp) = ml_db {
        cmd.arg("--ml-db").arg(mp).args(["--ml-policy", "report"]);
    }
    if let Some(up) = url_db
        && up.is_file()
    {
        cmd.arg("--url-db").arg(up).args(["--url-policy", "report"]);
    }
    if delta_cache {
        cmd.arg("--delta-cache");
    }
    if let Some(k) = api_key {
        cmd.args(["--api-key", k]);
    }
    let child = WorkerGuard(cmd.spawn().context("spawning sandboxed scour serve worker")?);
    let url = format!("http://{addr}");
    // Wait up to 5s for /health
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(2)))
        .http_status_as_error(false)
        .build()
        .into();
    let health_url = format!("{url}/health");
    for _ in 0..50 {
        if let Ok(r) = agent.get(&health_url).call() && r.status().as_u16() == 200 {
            return Ok((child, url));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("spawned scour serve worker on {url} did not become healthy in 5s")
}

fn send_http<W: Write>(stream: &mut W, status: u16, reason: &str, ctype: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

enum ControlStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl ControlStream {
    fn try_clone(&self) -> std::io::Result<Self> {
        match self {
            Self::Tcp(s) => Ok(Self::Tcp(s.try_clone()?)),
            #[cfg(unix)]
            Self::Unix(s) => Ok(Self::Unix(s.try_clone()?)),
        }
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_read_timeout(dur),
            #[cfg(unix)]
            Self::Unix(s) => s.set_read_timeout(dur),
        }
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.set_write_timeout(dur),
            #[cfg(unix)]
            Self::Unix(s) => s.set_write_timeout(dur),
        }
    }
}

impl Read for ControlStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for ControlStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
        }
    }
}

fn parse_unix_socket_path(listen_addr: &str) -> Option<PathBuf> {
    if let Some(p) = listen_addr.strip_prefix("unix://") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    } else if let Some(p) = listen_addr.strip_prefix("unix:") {
        if !p.is_empty() {
            return Some(PathBuf::from(p));
        }
    } else if listen_addr.starts_with('/') {
        return Some(PathBuf::from(listen_addr));
    }
    None
}

enum ControlListener {
    Tcp {
        listener: TcpListener,
        addr: String,
    },
    #[cfg(unix)]
    Unix {
        listener: std::os::unix::net::UnixListener,
        path: PathBuf,
    },
}

impl ControlListener {
    fn bind(listen_addr: &str) -> Result<Self> {
        if let Some(sock_path) = parse_unix_socket_path(listen_addr) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                use std::os::unix::net::{UnixListener, UnixStream};

                if let Some(parent) = sock_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    let existed = parent.exists();
                    std::fs::create_dir_all(parent).with_context(|| {
                        format!("creating socket directory {}", parent.display())
                    })?;
                    if !existed {
                        let _ = std::fs::set_permissions(
                            parent,
                            std::fs::Permissions::from_mode(0o700),
                        );
                    }
                }
                if sock_path.exists() {
                    if UnixStream::connect(&sock_path).is_ok() {
                        bail!(
                            "scour agent is already running on unix://{}",
                            sock_path.display()
                        );
                    }
                    let _ = std::fs::remove_file(&sock_path);
                }
                let listener = UnixListener::bind(&sock_path).with_context(|| {
                    format!("binding Unix control socket {}", sock_path.display())
                })?;
                let _ = std::fs::set_permissions(
                    &sock_path,
                    std::fs::Permissions::from_mode(0o600),
                );
                return Ok(Self::Unix {
                    listener,
                    path: sock_path,
                });
            }
            #[cfg(not(unix))]
            {
                let _ = sock_path;
                bail!("Unix domain socket listeners are only supported on Unix platforms");
            }
        }
        let listener = TcpListener::bind(listen_addr)
            .with_context(|| format!("binding agent control API on {listen_addr}"))?;
        Ok(Self::Tcp {
            listener,
            addr: listen_addr.to_string(),
        })
    }

    fn accept_stream(&self) -> std::io::Result<ControlStream> {
        match self {
            Self::Tcp { listener, .. } => listener.accept().map(|(s, _)| ControlStream::Tcp(s)),
            #[cfg(unix)]
            Self::Unix { listener, .. } => listener.accept().map(|(s, _)| ControlStream::Unix(s)),
        }
    }

    fn display_addr(&self) -> String {
        match self {
            Self::Tcp { addr, .. } => format!("http://{addr}"),
            #[cfg(unix)]
            Self::Unix { path, .. } => format!("unix://{}", path.display()),
        }
    }
}

impl Drop for ControlListener {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Self::Unix { path, .. } = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn trigger_background_update(st: &Arc<AgentState>) -> bool {
    if st.updating.swap(true, Ordering::SeqCst) {
        return false;
    }
    let st2 = st.clone();
    std::thread::spawn(move || {
        let (feeds, url_feeds, url_on, delta_on) = {
            let s = st2.settings.read().unwrap();
            (s.feeds.clone(), s.url_feeds.clone(), s.url_check_enabled, s.delta_cache_enabled)
        };
        let url_opts = if url_on
            && !url_feeds.is_empty()
            && let Some(up) = st2.url_db_path.clone()
        {
            Some(update::UrlUpdateOptions {
                feeds: url_feeds,
                out_db: up,
                allow_files: Vec::new(),
                mirrors: Vec::new(),
                phishtank_key: std::env::var("PHISHTANK_APP_KEY").ok(),
                phishtank_user: std::env::var("PHISHTANK_USER").ok(),
                reload_url: Some(format!("{}/url/reload", st2.scanner_url.trim_end_matches('/'))),
                popular_top: 10_000,
                stale_days: 14,
            })
        } else {
            None
        };
        let opts = UpdateOptions {
            feeds,
            feeds_dir: st2.cfg.feeds_dir.clone(),
            out_db: st2.cfg.db_path.clone(),
            ml_out: st2.cfg.ml_db_path.clone(),
            clamav_dir: st2.cfg.clamav_dir.clone(),
            clamav_mirror: None,
            run_freshclam: true,
            extra_inputs: Vec::new(),
            include_pua: false,
            include_indicators: false,
            ignore_sigs: Vec::new(),
            delta: delta_on,
            abusech_key: std::env::var("ABUSECH_AUTH_KEY").ok(),
            reload_url: Some(format!("{}/reload", st2.scanner_url.trim_end_matches('/'))),
            api_key: st2.scanner_api_key.clone(),
            url: url_opts,
            sim: None,
        };
        let ev = match update::run_update(&opts) {
            Ok(rep) => {
                *st2.feed_status.write().unwrap() = rep.feeds.clone();
                format!(
                    "{{\"type\":\"update_complete\",\"ok\":true,\"reloaded\":{},\"elapsed_ms\":{},\"timestamp\":{}}}",
                    rep.reloaded,
                    rep.elapsed_ms,
                    now_unix()
                )
            }
            Err(e) => format!(
                "{{\"type\":\"update_complete\",\"ok\":false,\"error\":{},\"timestamp\":{}}}",
                json_escape(&format!("{e:#}")),
                now_unix()
            ),
        };
        st2.hub.lock().unwrap().publish(ev);
        st2.updating.store(false, Ordering::SeqCst);
    });
    true
}

fn default_agent_config_path() -> PathBuf {
    if let Ok(p) = std::env::var("SCOUR_AGENT_CONFIG")
        && !p.trim().is_empty()
    {
        return PathBuf::from(p);
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg).join("scour/agent.json");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".config/scour/agent.json");
    }
    PathBuf::from("./scour-agent.json")
}

fn opt_str_json(o: &Option<String>) -> String {
    o.as_deref().map(json_escape).unwrap_or_else(|| "null".into())
}

fn config_view_json(set: &RuntimeSettings) -> String {
    let wp: Vec<String> = set.watch_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    format!(
        "{{\"auto_quarantine\":{},\"policy_strict\":{},\"desktop_notifications\":{},\"ml_enabled\":{},\"prompt_shield_enabled\":{},\"url_check_enabled\":{},\"immune_traps_enabled\":{},\"timemachine_enabled\":{},\"edr_enabled\":{},\"usb_autoscan_enabled\":{},\"auto_update_enabled\":{},\"update_interval_mins\":{},\"scheduled_scan_hours\":{},\"delta_cache_enabled\":{},\"watch_paused\":{},\"llm_url\":{},\"llm_model\":{},\"webhook_url\":{},\"audit_log_path\":{},\"syslog_addr\":{},\"watch_paths\":{},\"excludes\":{},\"trusted_hashes\":{},\"feeds\":{},\"url_feeds\":{},\"custom_vault_deny\":{}}}",
        set.auto_quarantine,
        set.policy_strict,
        set.desktop_notifications,
        set.ml_enabled,
        set.prompt_shield_enabled,
        set.url_check_enabled,
        set.immune_traps_enabled,
        set.timemachine_enabled,
        set.edr_enabled,
        set.usb_autoscan_enabled,
        set.auto_update_enabled,
        set.update_interval_mins,
        set.scheduled_scan_hours,
        set.delta_cache_enabled,
        set.watch_paused,
        opt_str_json(&set.llm_url),
        opt_str_json(&set.llm_model),
        opt_str_json(&set.webhook_url),
        opt_str_json(&set.audit_log_path),
        opt_str_json(&set.syslog_addr),
        json_str_array(&wp),
        json_str_array(&set.excludes),
        json_str_array(&set.trusted_hashes),
        json_str_array(&set.feeds),
        json_str_array(&set.url_feeds),
        json_str_array(&set.custom_vault_deny),
    )
}

fn save_persisted_config(st: &AgentState) {
    let set = st.settings.read().unwrap();
    let (net_mode, net_blocked, net_allowed) = st.net_policy.read().unwrap().clone();
    let mut blocked_v: Vec<String> = net_blocked.into_iter().collect();
    blocked_v.sort();
    let mut allowed_v: Vec<String> = net_allowed.into_iter().collect();
    allowed_v.sort();
    let mut cfg_json = config_view_json(&set);
    // Inject net_policy fields cleanly before closing `}`
    if cfg_json.ends_with('}') {
        cfg_json.pop();
        cfg_json.push_str(&format!(
            ",\"net_enforcement_mode\":{},\"net_blocked_apps\":{},\"net_allowed_apps\":{}}}",
            json_escape(&net_mode),
            json_str_array(&blocked_v),
            json_str_array(&allowed_v)
        ));
    }
    if let Some(parent) = st.config_file.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = st.config_file.with_extension("json.tmp");
    if std::fs::write(&tmp, cfg_json.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, &st.config_file);
    }
}

fn load_persisted_config(
    path: &Path,
    set: &mut RuntimeSettings,
    net_policy: &mut (String, std::collections::HashSet<String>, std::collections::HashSet<String>),
) {
    let Ok(body) = std::fs::read_to_string(path) else {
        return;
    };
    if let Some(v) = json_get_bool(&body, "auto_quarantine") { set.auto_quarantine = v; }
    if let Some(v) = json_get_bool(&body, "policy_strict") { set.policy_strict = v; }
    if let Some(v) = json_get_bool(&body, "desktop_notifications") { set.desktop_notifications = v; }
    if let Some(v) = json_get_bool(&body, "ml_enabled") { set.ml_enabled = v; }
    if let Some(v) = json_get_bool(&body, "prompt_shield_enabled") { set.prompt_shield_enabled = v; }
    if let Some(v) = json_get_bool(&body, "url_check_enabled") { set.url_check_enabled = v; }
    if let Some(v) = json_get_bool(&body, "immune_traps_enabled") { set.immune_traps_enabled = v; }
    if let Some(v) = json_get_bool(&body, "timemachine_enabled") { set.timemachine_enabled = v; }
    if let Some(v) = json_get_bool(&body, "edr_enabled") { set.edr_enabled = v; }
    if let Some(v) = json_get_bool(&body, "usb_autoscan_enabled") { set.usb_autoscan_enabled = v; }
    if let Some(v) = json_get_bool(&body, "auto_update_enabled") { set.auto_update_enabled = v; }
    if let Some(v) = json_get_u64(&body, "update_interval_mins") { set.update_interval_mins = v.clamp(15, 10_080); }
    if let Some(v) = json_get_u64(&body, "scheduled_scan_hours") { set.scheduled_scan_hours = v.min(720); }
    if let Some(v) = json_get_bool(&body, "delta_cache_enabled") { set.delta_cache_enabled = v; }
    if let Some(v) = json_get_bool(&body, "watch_paused") { set.watch_paused = v; }
    if let Some(u) = json_get_str(&body, "llm_url") { set.llm_url = (!u.trim().is_empty()).then_some(u); }
    if let Some(m) = json_get_str(&body, "llm_model") { set.llm_model = (!m.trim().is_empty()).then_some(m); }
    if let Some(u) = json_get_str(&body, "webhook_url") { set.webhook_url = (!u.trim().is_empty()).then_some(u); }
    if let Some(u) = json_get_str(&body, "audit_log_path") { set.audit_log_path = (!u.trim().is_empty()).then_some(u); }
    if let Some(u) = json_get_str(&body, "syslog_addr") { set.syslog_addr = (!u.trim().is_empty()).then_some(u); }
    if let Some(ex) = json_get_str_array(&body, "excludes") { set.excludes = ex; }
    if let Some(th) = json_get_str_array(&body, "trusted_hashes") { set.trusted_hashes = th; }
    if let Some(fd) = json_get_str_array(&body, "feeds") && !fd.is_empty() { set.feeds = fd; }
    if let Some(uf) = json_get_str_array(&body, "url_feeds") { set.url_feeds = uf; }
    if let Some(cd) = json_get_str_array(&body, "custom_vault_deny") { set.custom_vault_deny = cd; }
    if let Some(wp) = json_get_str_array(&body, "watch_paths") {
        let valid: Vec<PathBuf> = wp
            .into_iter()
            .map(|s| clean_canonical_path(Path::new(&s)))
            .filter(|p| p.exists())
            .collect();
        if !valid.is_empty() {
            set.watch_paths = valid;
        }
    }
    if let Some(m) = json_get_str(&body, "net_enforcement_mode")
        && (m == "monitor" || m == "enforce")
    {
        net_policy.0 = m;
    }
    if let Some(b) = json_get_str_array(&body, "net_blocked_apps") {
        net_policy.1 = b.into_iter().collect();
    }
    if let Some(a) = json_get_str_array(&body, "net_allowed_apps") {
        net_policy.2 = a.into_iter().collect();
    }
}

fn spawn_scan_job(st: &Arc<AgentState>, roots: Vec<PathBuf>, do_q: bool, strict: bool, label: String) -> String {
    let job_id = format!("scan-{}-{}", now_unix(), st.files_scanned.load(Ordering::Relaxed));
    let cancel = Arc::new(AtomicBool::new(false));
    st.active_scans.lock().unwrap().insert(job_id.clone(), cancel.clone());
    let jid = job_id.clone();
    let st2 = st.clone();
    std::thread::spawn(move || {
        let mut stack = roots;
        let mut scanned = 0u64;
        let mut found = 0u64;
        let mut cancelled = false;
        let excludes = st2.settings.read().unwrap().excludes.clone();
        while let Some(p) = stack.pop() {
            if cancel.load(Ordering::Relaxed) {
                cancelled = true;
                break;
            }
            if is_excluded(&p, &st2.cfg.quarantine_dir, &st2.cfg.feeds_dir, &excludes) {
                continue;
            }
            let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
            if md.is_dir() {
                if let Ok(rd) = std::fs::read_dir(&p) {
                    for e in rd.flatten() {
                        stack.push(e.path());
                    }
                }
            } else if md.is_file()
                && let Ok(Some(res)) = scan_via_worker(&st2, &p, strict) {
                    scanned += 1;
                    if !res.clean {
                        found += 1;
                        handle_detected_file(&st2, &p, &res, do_q, "on_demand");
                    }
                    if scanned % 20 == 0 || scanned == 1 {
                        let ev = format!(
                            "{{\"type\":\"scan_progress\",\"job_id\":{},\"scanned\":{},\"found\":{},\"current\":{},\"timestamp\":{}}}",
                            json_escape(&jid),
                            scanned,
                            found,
                            json_escape(&p.to_string_lossy()),
                            now_unix()
                        );
                        st2.hub.lock().unwrap().publish(ev);
                    }
                }
        }
        st2.active_scans.lock().unwrap().remove(&jid);
        let ev = format!(
            "{{\"type\":\"scan_complete\",\"job_id\":{},\"path\":{},\"scanned\":{},\"found\":{},\"cancelled\":{},\"timestamp\":{}}}",
            json_escape(&jid),
            json_escape(&label),
            scanned,
            found,
            cancelled,
            now_unix()
        );
        st2.hub.lock().unwrap().publish(ev);
    });
    job_id
}

fn clean_output_path(input: &Path) -> PathBuf {
    let parent = input.parent().unwrap_or_else(|| Path::new("."));
    let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("sanitized");
    if let Some(ext) = input.extension().and_then(|e| e.to_str()) {
        parent.join(format!("{stem}.clean.{ext}"))
    } else {
        parent.join(format!("{stem}.clean"))
    }
}

fn load_agent_url_db(st: &AgentState) -> Option<crate::url::db::UrlDb> {
    st.url_db_path
        .as_ref()
        .filter(|p| p.is_file())
        .and_then(|p| crate::url::db::UrlDb::open(p).ok())
}

fn current_removable_mounts() -> Vec<PathBuf> {
    let mut out = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let user = std::env::var("USER").unwrap_or_default();
        if !user.is_empty() {
            for base in [format!("/media/{user}"), format!("/run/media/{user}")] {
                if let Ok(rd) = std::fs::read_dir(&base) {
                    for ent in rd.flatten() {
                        if ent.path().is_dir() {
                            out.push(ent.path());
                        }
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(rd) = std::fs::read_dir("/Volumes") {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() && !p.is_symlink() {
                    out.push(p);
                }
            }
        }
    }
    out
}

fn check_auth(headers: &[(String, String)], expected: Option<&str>) -> bool {
    let Some(exp) = expected else { return true };
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("x-api-key") && v.trim() == exp {
            return true;
        }
        if k.eq_ignore_ascii_case("authorization")
            && let Some(tok) = v.trim().strip_prefix("Bearer ")
            && tok.trim() == exp
        {
            return true;
        }
    }
    false
}

#[optimize(size)]
fn handle_control_client(mut stream: ControlStream, st: Arc<AgentState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(cloned) = stream.try_clone() else { return };
    let mut reader = BufReader::new(cloned);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"bad request\"}");
        return;
    }
    let method = parts[0];
    let target = parts[1];
    let path = target.split('?').next().unwrap_or(target);

    let mut headers = Vec::new();
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let t = line.trim_end_matches(['\r', '\n']);
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vv = v.trim().to_string();
            if kl == "content-length" {
                content_len = vv.parse().unwrap_or(0).min(1 << 20);
            }
            headers.push((kl, vv));
        }
    }

    if path != "/agent/status" && !check_auth(&headers, st.cfg.api_key.as_deref()) {
        send_http(&mut stream, 401, "Unauthorized", "application/json", "{\"error\":\"unauthorized\"}");
        return;
    }

    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body_bytes).is_err() {
        send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"truncated body\"}");
        return;
    }
    let body = String::from_utf8_lossy(&body_bytes);

    match (method, path) {
        ("GET", "/agent/status") => {
            let wh = check_worker_health(&st);
            let set = st.settings.read().unwrap();
            let feeds_st = st.feed_status.read().unwrap();
            let qcount = st.vault.lock().unwrap().list().len();
            let traps_armed = st.immune.lock().unwrap().traps().len();
            let (tm_snaps, tm_endangered) = {
                let tm = st.timemachine.lock().unwrap();
                (tm.snapshot_count(), tm.endangered_count())
            };
            let edr_alerts = st.edr_findings.read().unwrap().len();
            let vaccines_count = list_local_vaccines(&st.cfg.feeds_dir).len();
            let ai_soc_configured = set.llm_url.as_deref().is_some_and(|u| !u.trim().is_empty())
                || crate::soc::warm_server_status().0;
            let wp: Vec<String> = set.watch_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
            let desktop_notifs = st.notify_capable && set.desktop_notifications;
            let netgraph_mode = st.net_policy.read().unwrap().0.clone();
            let url_db_loaded = st.url_db_path.as_ref().is_some_and(|p| p.is_file());
            let json = format!(
                "{{\"status\":\"ok\",\"version\":{},\"uptime_s\":{},\"scanner_url\":{},\"scanner_healthy\":{},\"sandbox\":{},\"db_version\":{},\"signatures\":{},\"rule_count\":{},\"hash_count\":{},\"db_bytes\":{},\"watching\":{},\"auto_quarantine\":{},\"policy_strict\":{},\"files_scanned\":{},\"threats_detected\":{},\"quarantine_count\":{},\"updating\":{},\"desktop_notifications\":{},\"ml_enabled\":{},\"ml_loaded\":{},\"ml_models\":{},\"prompt_shield_enabled\":{},\"url_check_enabled\":{},\"url_db_loaded\":{},\"usb_autoscan_enabled\":{},\"auto_update_enabled\":{},\"update_interval_mins\":{},\"scheduled_scan_hours\":{},\"watch_paused\":{},\"trusted_hashes_count\":{},\"netgraph_mode\":{},\"persistence_added_count\":{},\"sensor_connected\":{},\"immune_traps_enabled\":{},\"traps_armed\":{},\"timemachine_enabled\":{},\"timemachine_snapshots\":{},\"timemachine_endangered\":{},\"edr_enabled\":{},\"edr_alerts\":{},\"vaccines_count\":{},\"ai_soc_configured\":{},\"feed_status\":{}}}",
                json_escape(env!("CARGO_PKG_VERSION")),
                st.started.elapsed().as_secs(),
                json_escape(&st.scanner_url),
                wh.healthy,
                json_escape(&wh.sandbox),
                json_escape(&wh.db_version),
                wh.signatures,
                wh.rule_count,
                wh.hash_count,
                wh.db_bytes,
                json_str_array(&wp),
                set.auto_quarantine,
                set.policy_strict,
                st.files_scanned.load(Ordering::Relaxed),
                st.threats_detected.load(Ordering::Relaxed),
                qcount,
                st.updating.load(Ordering::Relaxed),
                desktop_notifs,
                set.ml_enabled,
                wh.ml_loaded,
                json_str_array(&wh.ml_models),
                set.prompt_shield_enabled,
                set.url_check_enabled,
                url_db_loaded,
                set.usb_autoscan_enabled,
                set.auto_update_enabled,
                set.update_interval_mins,
                set.scheduled_scan_hours,
                set.watch_paused,
                set.trusted_hashes.len(),
                json_escape(&netgraph_mode),
                st.persistence_added.load(Ordering::Relaxed),
                st.sensor_connected.load(Ordering::Relaxed),
                set.immune_traps_enabled,
                traps_armed,
                set.timemachine_enabled,
                tm_snaps,
                tm_endangered,
                set.edr_enabled,
                edr_alerts,
                vaccines_count,
                ai_soc_configured,
                feed_status_to_json(&feeds_st),
            );
            send_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("GET", "/agent/events") => {
            let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n";
            if stream.write_all(hdr.as_bytes()).is_err() || stream.flush().is_err() {
                return;
            }
            let rx = st.hub.lock().unwrap().subscribe();
            loop {
                match rx.recv_timeout(Duration::from_secs(15)) {
                    Ok(msg) => {
                        let chunk = format!("data: {msg}\n\n");
                        if stream.write_all(chunk.as_bytes()).is_err() || stream.flush().is_err() {
                            return;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if stream.write_all(b": heartbeat\n\n").is_err() || stream.flush().is_err() {
                            return;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
            }
        }
        ("GET", "/agent/events/recent") => {
            let hub = st.hub.lock().unwrap();
            let mut out = String::from("[");
            for (i, ev) in hub.recent.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(ev);
            }
            out.push(']');
            send_http(&mut stream, 200, "OK", "application/json", &out);
        }
        ("GET", "/agent/quarantine") => {
            let vault = st.vault.lock().unwrap();
            let mut out = String::from("[");
            for (i, e) in vault.list().iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&e.to_json());
            }
            out.push(']');
            send_http(&mut stream, 200, "OK", "application/json", &out);
        }
        ("POST", p) if p.strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/restore-trust")).is_some() => {
            let id = p.strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/restore-trust")).unwrap_or("");
            let hash_opt = st.vault.lock().unwrap().list().iter().find(|e| e.id == id).map(|e| e.blake3.clone());
            match st.vault.lock().unwrap().restore(id) {
                Ok(dest) => {
                    st.suppressed.lock().unwrap().insert(dest.clone(), Instant::now() + Duration::from_secs(15));
                    if let Some(h) = hash_opt {
                        let mut set = st.settings.write().unwrap();
                        if !set.trusted_hashes.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
                            set.trusted_hashes.push(h.clone());
                        }
                        drop(set);
                        save_persisted_config(&st);
                    }
                    let ev = format!(
                        "{{\"type\":\"restored\",\"id\":{},\"path\":{},\"trusted\":true,\"timestamp\":{}}}",
                        json_escape(id),
                        json_escape(&dest.to_string_lossy()),
                        now_unix()
                    );
                    st.hub.lock().unwrap().publish(ev);
                    let resp = format!("{{\"restored\":true,\"trusted\":true,\"path\":{}}}", json_escape(&dest.to_string_lossy()));
                    send_http(&mut stream, 200, "OK", "application/json", &resp);
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 404, "Not Found", "application/json", &resp);
                }
            }
        }
        ("POST", p) if p.strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/disarm-restore")).is_some() => {
            let id = p.strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/disarm-restore")).unwrap_or("");
            let payload_res = st.vault.lock().unwrap().read_payload(id);
            match payload_res {
                Ok((entry, bytes)) => {
                    let opts = crate::cdr::CdrOptions {
                        strict: json_get_bool(&body, "strict").unwrap_or(false),
                        strip_prompts: true,
                    };
                    match crate::cdr::sanitize(&bytes, &opts) {
                        Ok(cdr) => {
                            let orig = PathBuf::from(&entry.original_path);
                            let dest = clean_output_path(&orig);
                            if let Some(par) = dest.parent() {
                                let _ = std::fs::create_dir_all(par);
                            }
                            if let Err(e) = std::fs::write(&dest, &cdr.sanitized) {
                                let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                                send_http(&mut stream, 500, "Internal Server Error", "application/json", &resp);
                                return;
                            }
                            st.suppressed.lock().unwrap().insert(dest.clone(), Instant::now() + Duration::from_secs(15));
                            let orig_b3 = blake3::hash(&bytes).to_hex().to_string();
                            let san_b3 = blake3::hash(&cdr.sanitized).to_hex().to_string();
                            let cdr_j = cdr.summary_json(&orig_b3, &san_b3);
                            let resp = format!(
                                "{{\"ok\":true,\"restored_clean_path\":{},\"cdr\":{cdr_j}}}",
                                json_escape(&dest.display().to_string())
                            );
                            send_http(&mut stream, 200, "OK", "application/json", &resp);
                        }
                        Err(e) => {
                            let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                            send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                        }
                    }
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 404, "Not Found", "application/json", &resp);
                }
            }
        }
        ("GET", p) if p.strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/inspect")).is_some() => {
            let id = p.strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/inspect")).unwrap_or("");
            match st.vault.lock().unwrap().read_payload(id) {
                Ok((entry, bytes)) => {
                    let sha256: String = {
                        use sha2::Digest;
                        sha2::Sha256::digest(&bytes)
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect()
                    };
                    let sim_hashes = crate::sim::Hashes::compute(&bytes);
                    let prompt = crate::prompt_shield::analyze(&bytes);
                    let cnn_j = crate::ml::embedded_byte_cnn()
                        .map(|m| m.evaluate(&bytes).to_json())
                        .unwrap_or_else(|| "null".into());
                    let ml_j = resolved_ml_path(&st.cfg)
                        .filter(|p| p.is_file())
                        .and_then(|p| crate::ml::MlBundle::load_file(&p).ok())
                        .and_then(|b| crate::ml::evaluate_file(&b, &bytes, None))
                        .or_else(|| crate::ml::evaluate_embedded_script(&bytes))
                        .map(|r| r.json())
                        .unwrap_or_else(|| "null".into());
                    let cdr_supported = crate::cdr::sanitize(&bytes, &crate::cdr::CdrOptions::default()).is_ok();
                    let resp = format!(
                        "{{\"entry\":{},\"sha256\":{},\"hashes\":{},\"byte_cnn\":{cnn_j},\"ml\":{ml_j},\"prompt_shield\":{},\"cdr_supported\":{cdr_supported}}}",
                        entry.to_json(),
                        json_escape(&sha256),
                        sim_hashes.json(),
                        prompt.json(),
                    );
                    send_http(&mut stream, 200, "OK", "application/json", &resp);
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 404, "Not Found", "application/json", &resp);
                }
            }
        }
        ("POST", p) if p.strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/restore")).is_some() => {
            let id = p.strip_prefix("/agent/quarantine/").and_then(|s| s.strip_suffix("/restore")).unwrap_or("");
            match st.vault.lock().unwrap().restore(id) {
                Ok(dest) => {
                    st.suppressed.lock().unwrap().insert(dest.clone(), Instant::now() + Duration::from_secs(15));
                    let ev = format!(
                        "{{\"type\":\"restored\",\"id\":{},\"path\":{},\"timestamp\":{}}}",
                        json_escape(id),
                        json_escape(&dest.to_string_lossy()),
                        now_unix()
                    );
                    st.hub.lock().unwrap().publish(ev);
                    let resp = format!("{{\"restored\":true,\"path\":{}}}", json_escape(&dest.to_string_lossy()));
                    send_http(&mut stream, 200, "OK", "application/json", &resp);
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 404, "Not Found", "application/json", &resp);
                }
            }
        }
        ("DELETE", p) if p.strip_prefix("/agent/quarantine/").is_some() => {
            let id = p.strip_prefix("/agent/quarantine/").unwrap_or("");
            match st.vault.lock().unwrap().delete(id) {
                Ok(true) => send_http(&mut stream, 200, "OK", "application/json", "{\"deleted\":true}"),
                Ok(false) => send_http(&mut stream, 404, "Not Found", "application/json", "{\"error\":\"not found\"}"),
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 500, "Internal Server Error", "application/json", &resp);
                }
            }
        }
        ("POST", p) if p.strip_prefix("/agent/scan/").and_then(|s| s.strip_suffix("/cancel")).is_some() => {
            let job_id = p.strip_prefix("/agent/scan/").and_then(|s| s.strip_suffix("/cancel")).unwrap_or("");
            let cancelled = if let Some(flag) = st.active_scans.lock().unwrap().get(job_id) {
                flag.store(true, Ordering::Relaxed);
                true
            } else {
                false
            };
            let resp = format!("{{\"cancelled\":{cancelled},\"job_id\":{}}}", json_escape(job_id));
            send_http(&mut stream, 200, "OK", "application/json", &resp);
        }
        ("POST", "/agent/pause") => {
            let paused = json_get_bool(&body, "paused").unwrap_or_else(|| !st.settings.read().unwrap().watch_paused);
            st.settings.write().unwrap().watch_paused = paused;
            save_persisted_config(&st);
            let ev = format!("{{\"type\":\"watch_state\",\"paused\":{paused},\"timestamp\":{}}}", now_unix());
            st.hub.lock().unwrap().publish(ev);
            send_http(&mut stream, 200, "OK", "application/json", &format!("{{\"ok\":true,\"watch_paused\":{paused}}}"));
        }
        ("POST", "/agent/scan-path") => {
            let do_q = json_get_bool(&body, "quarantine").unwrap_or_else(|| st.settings.read().unwrap().auto_quarantine);
            let strict = json_get_bool(&body, "strict").unwrap_or_else(|| st.settings.read().unwrap().policy_strict);
            let (roots, label) = if let Some(preset) = json_get_str(&body, "preset") {
                match preset.as_str() {
                    "quick" => {
                        let wp = st.settings.read().unwrap().watch_paths.clone();
                        (wp, "Quick Scan (watched & persistence folders)".into())
                    }
                    "home" => {
                        let h = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
                        (vec![h.clone()], format!("Home Scan ({})", h.display()))
                    }
                    other => {
                        send_http(&mut stream, 400, "Bad Request", "application/json", &format!("{{\"error\":{}}}", json_escape(&format!("unknown preset {other}"))));
                        return;
                    }
                }
            } else if let Some(scan_path_s) = json_get_str(&body, "path") {
                let scan_path = PathBuf::from(&scan_path_s);
                if !scan_path.exists() {
                    send_http(&mut stream, 404, "Not Found", "application/json", "{\"error\":\"path does not exist\"}");
                    return;
                }
                (vec![scan_path], scan_path_s)
            } else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"missing path or preset\"}");
                return;
            };
            let jid_ret = spawn_scan_job(&st, roots, do_q, strict, label);
            let resp = format!("{{\"started\":true,\"job_id\":{}}}", json_escape(&jid_ret));
            send_http(&mut stream, 202, "Accepted", "application/json", &resp);
        }
        ("POST", "/agent/update") => {
            if !trigger_background_update(&st) {
                send_http(&mut stream, 409, "Conflict", "application/json", "{\"error\":\"update already running\"}");
                return;
            }
            send_http(&mut stream, 202, "Accepted", "application/json", "{\"started\":true}");
        }
        ("GET", "/agent/config") => {
            let set = st.settings.read().unwrap();
            send_http(&mut stream, 200, "OK", "application/json", &config_view_json(&set));
        }
        ("PATCH", "/agent/config") => {
            let mut set = st.settings.write().unwrap();
            if let Some(v) = json_get_bool(&body, "auto_quarantine") { set.auto_quarantine = v; }
            if let Some(v) = json_get_bool(&body, "policy_strict") { set.policy_strict = v; }
            if let Some(v) = json_get_bool(&body, "desktop_notifications") { set.desktop_notifications = v; }
            if let Some(v) = json_get_bool(&body, "ml_enabled") { set.ml_enabled = v; }
            if let Some(v) = json_get_bool(&body, "prompt_shield_enabled") { set.prompt_shield_enabled = v; }
            if let Some(v) = json_get_bool(&body, "url_check_enabled") { set.url_check_enabled = v; }
            if let Some(v) = json_get_bool(&body, "immune_traps_enabled") { set.immune_traps_enabled = v; }
            if let Some(v) = json_get_bool(&body, "timemachine_enabled") {
                set.timemachine_enabled = v;
                st.timemachine.lock().unwrap().enabled = v;
            }
            if let Some(v) = json_get_bool(&body, "edr_enabled") { set.edr_enabled = v; }
            if let Some(v) = json_get_bool(&body, "usb_autoscan_enabled") { set.usb_autoscan_enabled = v; }
            if let Some(v) = json_get_bool(&body, "auto_update_enabled") { set.auto_update_enabled = v; }
            if let Some(v) = json_get_u64(&body, "update_interval_mins") { set.update_interval_mins = v.clamp(15, 10_080); }
            if let Some(v) = json_get_u64(&body, "scheduled_scan_hours") { set.scheduled_scan_hours = v.min(720); }
            if let Some(v) = json_get_bool(&body, "delta_cache_enabled") { set.delta_cache_enabled = v; }
            if let Some(v) = json_get_bool(&body, "watch_paused") { set.watch_paused = v; }
            if let Some(u) = json_get_str(&body, "llm_url") { set.llm_url = (!u.trim().is_empty()).then_some(u); }
            if let Some(m) = json_get_str(&body, "llm_model") { set.llm_model = (!m.trim().is_empty()).then_some(m); }
            if let Some(u) = json_get_str(&body, "webhook_url") { set.webhook_url = (!u.trim().is_empty()).then_some(u); }
            if let Some(u) = json_get_str(&body, "audit_log_path") { set.audit_log_path = (!u.trim().is_empty()).then_some(u); }
            if let Some(u) = json_get_str(&body, "syslog_addr") { set.syslog_addr = (!u.trim().is_empty()).then_some(u); }
            if let Some(ex) = json_get_str_array(&body, "excludes") { set.excludes = ex; }
            if let Some(th) = json_get_str_array(&body, "trusted_hashes") { set.trusted_hashes = th; }
            if let Some(fd) = json_get_str_array(&body, "feeds") { set.feeds = fd; }
            if let Some(uf) = json_get_str_array(&body, "url_feeds") { set.url_feeds = uf; }
            if let Some(cd) = json_get_str_array(&body, "custom_vault_deny") { set.custom_vault_deny = cd; }
            if let Some(raw_paths) = json_get_str_array(&body, "watch_paths") {
                let mut next: Vec<PathBuf> = Vec::new();
                for rp in raw_paths {
                    let p = clean_canonical_path(Path::new(&rp));
                    if p.exists() && !next.contains(&p) {
                        next.push(p);
                    }
                }
                if let Ok(mut wg) = st.watcher.lock()
                    && let Some(w) = wg.as_mut()
                {
                    for old in &set.watch_paths {
                        if !next.contains(old) {
                            let _ = w.unwatch(old);
                        }
                    }
                    for added in &next {
                        if !set.watch_paths.contains(added) {
                            if let Err(e) = watch_path_resilient(w, added) {
                                eprintln!("scour agent: watch error on {}: {e:#}", added.display());
                            } else {
                                eprintln!("scour agent: watching {}", added.display());
                            }
                        }
                    }
                }
                set.watch_paths = next;
            }
            st.audit.update_config(crate::audit::AuditConfig {
                jsonl_path: set.audit_log_path.as_ref().map(PathBuf::from),
                webhook_url: set.webhook_url.clone(),
                syslog_addr: set.syslog_addr.clone(),
            });
            let json = config_view_json(&set);
            drop(set);
            save_persisted_config(&st);
            send_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("GET", "/agent/immune") => {
            let traps_j = st.immune.lock().unwrap().status_json();
            let tm_j = st.timemachine.lock().unwrap().status_json();
            let edr_j = {
                let f = st.edr_findings.read().unwrap();
                format!("[{}]", f.iter().map(|x| x.to_json()).collect::<Vec<_>>().join(","))
            };
            let vaccines = list_local_vaccines(&st.cfg.feeds_dir);
            let posture_j = st
                .last_posture
                .read()
                .unwrap()
                .as_ref()
                .map(|p| p.to_json())
                .unwrap_or_else(|| "null".into());
            let json = format!(
                "{{\"traps\":{traps_j},\"timemachine\":{tm_j},\"edr_findings\":{edr_j},\"vaccines_count\":{},\"vaccines\":{},\"last_posture\":{posture_j}}}",
                vaccines.len(),
                json_str_array(&vaccines),
            );
            send_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("POST", "/agent/immune/arm") => {
            let wp = st.settings.read().unwrap().watch_paths.clone();
            let res = st.immune.lock().unwrap().reset_traps(&wp, &st.honey_dir);
            match res {
                Ok(_) => {
                    let json = st.immune.lock().unwrap().status_json();
                    send_http(&mut stream, 200, "OK", "application/json", &json);
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 500, "Internal Server Error", "application/json", &resp);
                }
            }
        }
        ("POST", "/agent/immune/verify") => {
            let freeze = json_get_bool(&body, "freeze").unwrap_or(false);
            let trips = st.immune.lock().unwrap().verify_all(freeze);
            let trips_j = format!("[{}]", trips.iter().map(|t| t.to_json()).collect::<Vec<_>>().join(","));
            let json = format!("{{\"ok\":{},\"trips\":{trips_j}}}", trips.is_empty());
            send_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("POST", "/agent/rollback") => {
            let include_mod = json_get_bool(&body, "include_modified").unwrap_or(true);
            let receipt = st.timemachine.lock().unwrap().rollback_endangered(include_mod);
            if receipt.restored > 0 {
                let mut sup = st.suppressed.lock().unwrap();
                let until = Instant::now() + Duration::from_secs(15);
                for rp in &receipt.paths {
                    sup.insert(PathBuf::from(rp), until);
                }
            }
            let ev = format!(
                "{{\"type\":\"timemachine_rollback\",\"restored\":{},\"failed\":{},\"timestamp\":{}}}",
                receipt.restored,
                receipt.failed,
                now_unix()
            );
            st.hub.lock().unwrap().publish(ev);
            send_http(&mut stream, 200, "OK", "application/json", &receipt.to_json());
        }
        ("GET", "/agent/edr/processes") => {
            let findings = crate::edr::scan_process_tree(false);
            *st.edr_findings.write().unwrap() = findings.clone();
            let json = format!("[{}]", findings.iter().map(|f| f.to_json()).collect::<Vec<_>>().join(","));
            send_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("POST", "/agent/edr/process") => {
            let Some(pid) = json_get_u64(&body, "pid") else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"missing pid\"}");
                return;
            };
            let action = json_get_str(&body, "action").unwrap_or_else(|| "freeze".into());
            match crate::edr::control_process(pid as u32, &action) {
                Ok(msg) => {
                    let ev = format!(
                        "{{\"type\":\"edr_action\",\"pid\":{pid},\"action\":{},\"result\":{},\"timestamp\":{}}}",
                        json_escape(&action),
                        json_escape(&msg),
                        now_unix()
                    );
                    st.hub.lock().unwrap().publish(ev);
                    let resp = format!(
                        "{{\"ok\":true,\"pid\":{pid},\"action\":{},\"result\":{}}}",
                        json_escape(&action),
                        json_escape(&msg)
                    );
                    send_http(&mut stream, 200, "OK", "application/json", &resp);
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                }
            }
        }
        ("POST", "/agent/edr/memscan") => {
            let Some(pid) = json_get_u64(&body, "pid") else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"missing pid\"}");
                return;
            };
            let Some(db_path) = &st.cfg.db_path else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"no local db configured for memscan\"}");
                return;
            };
            match crate::db::Db::open(db_path) {
                Ok(db) => {
                    let ml_bundle = resolved_ml_path(&st.cfg)
                        .filter(|p| p.is_file())
                        .and_then(|p| crate::ml::MlBundle::load_file(&p).ok());
                    match crate::edr::scan_process_memory(pid as u32, &db, ml_bundle.as_ref()) {
                        Ok(hits) => {
                            let arr = hits.iter().map(|h| h.to_json()).collect::<Vec<_>>().join(",");
                            let resp = format!("{{\"pid\":{pid},\"hits\":[{arr}]}}");
                            send_http(&mut stream, 200, "OK", "application/json", &resp);
                        }
                        Err(e) => {
                            let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                            send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                        }
                    }
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 500, "Internal Server Error", "application/json", &resp);
                }
            }
        }
        ("POST", "/agent/detonate") => {
            let timeout_ms = json_get_u64(&body, "timeout_ms").unwrap_or(500).clamp(50, 5000);
            let mut temp_file: Option<PathBuf> = None;
            let target_path = if let Some(qid) = json_get_str(&body, "quarantine_id") {
                match st.vault.lock().unwrap().read_payload(&qid) {
                    Ok((entry, payload)) => {
                        let tmp = st.cfg.quarantine_dir.join(format!(".det-{}-{}", now_unix(), entry.filename.replace('/', "_")));
                        if let Err(e) = std::fs::write(&tmp, &payload) {
                            let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                            send_http(&mut stream, 500, "Internal Server Error", "application/json", &resp);
                            return;
                        }
                        temp_file = Some(tmp.clone());
                        tmp
                    }
                    Err(e) => {
                        let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                        send_http(&mut stream, 404, "Not Found", "application/json", &resp);
                        return;
                    }
                }
            } else if let Some(p) = json_get_str(&body, "path") {
                PathBuf::from(p)
            } else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"missing path or quarantine_id\"}");
                return;
            };
            let db = st.cfg.db_path.as_ref().and_then(|p| crate::db::Db::open(p).ok());
            let ml_bundle = resolved_ml_path(&st.cfg)
                .filter(|p| p.is_file())
                .and_then(|p| crate::ml::MlBundle::load_file(&p).ok());
            let ml_ref = ml_bundle.as_ref().or_else(|| crate::ml::embedded_script_bundle());
            let res = crate::detonate::detonate_file(&target_path, timeout_ms, db.as_ref(), ml_ref);
            if let Some(tf) = temp_file {
                let _ = std::fs::remove_file(tf);
            }
            match res {
                Ok(rep) => {
                    let ev = format!(
                        "{{\"type\":\"detonation\",\"path\":{},\"verdict\":{},\"score\":{},\"timestamp\":{}}}",
                        json_escape(&rep.path),
                        json_escape(&rep.verdict),
                        rep.score,
                        now_unix()
                    );
                    st.hub.lock().unwrap().publish(ev);
                    send_http(&mut stream, 200, "OK", "application/json", &rep.to_json());
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                }
            }
        }
        ("GET", "/agent/posture") => {
            let json = st
                .last_posture
                .read()
                .unwrap()
                .as_ref()
                .map(|p| p.to_json())
                .unwrap_or_else(|| "null".into());
            send_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("POST", "/agent/posture/audit") => {
            let offline = json_get_bool(&body, "offline").unwrap_or(false);
            let rep = crate::posture::audit_posture(!offline);
            let json = rep.to_json();
            *st.last_posture.write().unwrap() = Some(rep);
            send_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("POST", "/agent/vaccine") => {
            let verify = json_get_bool(&body, "verify").unwrap_or(true);
            let reason_override = json_get_str(&body, "reason");
            let payload_res: Result<(Vec<u8>, String)> = if let Some(qid) = json_get_str(&body, "quarantine_id") {
                st.vault.lock().unwrap().read_payload(&qid).map(|(e, b)| {
                    let r = reason_override.unwrap_or_else(|| {
                        if e.matches.is_empty() { e.verdict } else { e.matches.join(", ") }
                    });
                    (b, r)
                })
            } else if let Some(p) = json_get_str(&body, "path") {
                read_regular_file_nofollow(Path::new(&p), MAX_WATCH_FILE_BYTES)
                    .map(|b| (b, reason_override.unwrap_or_else(|| format!("Manual vaccination of {p}"))))
            } else {
                Err(anyhow::anyhow!("missing quarantine_id or path"))
            };
            match payload_res {
                Ok((bytes, reason)) => {
                    let vaccines_dir = st.cfg.feeds_dir.join("vaccines");
                    match crate::vaccine::synthesize_vaccine(&bytes, &reason, Some(&vaccines_dir), verify) {
                        Ok(art) => {
                            let ev = format!(
                                "{{\"type\":\"vaccine_created\",\"rule_name\":{},\"verified_zero_fp\":{},\"clean_corpus_checked\":{},\"timestamp\":{}}}",
                                json_escape(&art.rule_name),
                                art.verified_zero_fp,
                                art.clean_corpus_checked,
                                now_unix()
                            );
                            st.hub.lock().unwrap().publish(ev);
                            if art.verified_zero_fp {
                                // Schedule async DB recompile+reload so the new vaccine goes live
                                trigger_background_update(&st);
                            }
                            send_http(&mut stream, 200, "OK", "application/json", &art.to_json());
                        }
                        Err(e) => {
                            let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                            send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                        }
                    }
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                }
            }
        }
        ("POST", "/agent/soc") => {
            let (cfg_url, cfg_model) = {
                let s = st.settings.read().unwrap();
                (s.llm_url.clone(), s.llm_model.clone())
            };
            let llm_url = json_get_str(&body, "llm_url").or(cfg_url);
            let llm_model = json_get_str(&body, "llm_model").or(cfg_model);
            let req_res: Result<crate::soc::SocRequest> = if let Some(qid) = json_get_str(&body, "quarantine_id") {
                st.vault.lock().unwrap().read_payload(&qid).map(|(entry, bytes)| {
                    let snippet = extract_text_snippet(&bytes);
                    let ml_summary = crate::ml::evaluate_embedded_script(&bytes)
                        .map(|r| format!("{} score={:.3} [{}]", r.indicator, r.score, r.signals_summary()));
                    crate::soc::SocRequest {
                        path: entry.original_path,
                        detected_type: entry.detected_type,
                        matches: entry.matches,
                        ml_summary,
                        snippet,
                        llm_url,
                        llm_model,
                    }
                })
            } else if let Some(p) = json_get_str(&body, "path") {
                read_regular_file_nofollow(Path::new(&p), 4 << 20).map(|bytes| {
                    let kind = crate::filetype::detect(&bytes);
                    let detected_type = crate::filetype::detected_label(&bytes, kind).to_string();
                    let snippet = extract_text_snippet(&bytes);
                    let ml_summary = crate::ml::evaluate_embedded_script(&bytes)
                        .map(|r| format!("{} score={:.3} [{}]", r.indicator, r.score, r.signals_summary()));
                    crate::soc::SocRequest {
                        path: p,
                        detected_type,
                        matches: json_get_str_array(&body, "matches").unwrap_or_default(),
                        ml_summary,
                        snippet,
                        llm_url,
                        llm_model,
                    }
                })
            } else {
                Err(anyhow::anyhow!("missing quarantine_id or path"))
            };
            match req_res {
                Ok(req) => {
                    let dossier = crate::soc::analyze_incident(&req);
                    send_http(&mut stream, 200, "OK", "application/json", &dossier.to_json());
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                }
            }
        }
        ("GET", "/agent/shield") => {
            let custom = st.settings.read().unwrap().custom_vault_deny.clone();
            let inv = crate::shield::list_shield_apps_with_custom(&custom);
            send_http(&mut stream, 200, "OK", "application/json", &inv.to_json());
        }
        ("POST", "/agent/shield") => {
            let app = json_get_str(&body, "app").unwrap_or_default();
            let enable = json_get_bool(&body, "enable").unwrap_or(true);
            let custom = st.settings.read().unwrap().custom_vault_deny.clone();
            match crate::shield::set_app_shield_with_deny(&app, enable, None, &custom) {
                Ok(status) => {
                    let resp = format!(
                        "{{\"ok\":true,\"id\":{},\"name\":{},\"desktop_id\":{},\"shielded\":{}}}",
                        json_escape(&status.id),
                        json_escape(&status.name),
                        json_escape(&status.desktop_id),
                        status.shielded
                    );
                    send_http(&mut stream, 200, "OK", "application/json", &resp);
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                }
            }
        }
        ("GET", "/agent/netgraph") => {
            let (mode, blocked, allowed) = st.net_policy.read().unwrap().clone();
            let udb = load_agent_url_db(&st);
            let snap = crate::net_graph::snapshot_attack_graph_with_url_db(
                &mode,
                &blocked,
                &allowed,
                udb.as_ref(),
            );
            send_http(&mut stream, 200, "OK", "application/json", &snap.to_json());
        }
        ("POST", "/agent/netgraph/policy") => {
            let mut pol = st.net_policy.write().unwrap();
            if let Some(m) = json_get_str(&body, "enforcement_mode")
                && (m == "monitor" || m == "enforce") {
                    pol.0 = m;
                }
            if let (Some(app), Some(action)) = (json_get_str(&body, "app"), json_get_str(&body, "action")) {
                let key = app.to_ascii_lowercase();
                pol.1.remove(&key);
                pol.2.remove(&key);
                if action == "block" {
                    pol.1.insert(key);
                } else if action == "allow" {
                    pol.2.insert(key);
                }
            }
            let mode = pol.0.clone();
            let blocked_n = pol.1.len();
            let allowed_n = pol.2.len();
            drop(pol);
            save_persisted_config(&st);
            let resp = format!(
                "{{\"ok\":true,\"enforcement_mode\":{},\"blocked_apps\":{blocked_n},\"allowed_apps\":{allowed_n}}}",
                json_escape(&mode)
            );
            send_http(&mut stream, 200, "OK", "application/json", &resp);
        }
        ("GET", "/agent/ai-models") => {
            send_http(&mut stream, 200, "OK", "application/json", &crate::soc::list_ai_models_json());
        }
        ("POST", "/agent/ai-models") => {
            let action = json_get_str(&body, "action").unwrap_or_else(|| "download".into());
            let id = json_get_str(&body, "id").unwrap_or_else(|| "lfm2.5-1.2b".into());
            if action == "start-server" {
                match crate::soc::start_warm_llama_server(Some(&id)) {
                    Ok(ep) => {
                        let resp = format!("{{\"ok\":true,\"endpoint\":{}}}", json_escape(&ep));
                        send_http(&mut stream, 200, "OK", "application/json", &resp);
                    }
                    Err(e) => {
                        let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                        send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                    }
                }
            } else if action == "stop-server" {
                let stopped = crate::soc::stop_warm_llama_server();
                send_http(&mut stream, 200, "OK", "application/json", &format!("{{\"ok\":true,\"stopped\":{stopped}}}"));
            } else if action == "remove" {
                match crate::soc::remove_ai_model(&id) {
                    Ok(removed) => {
                        let resp = format!("{{\"ok\":true,\"id\":{},\"removed\":{removed}}}", json_escape(&id));
                        send_http(&mut stream, 200, "OK", "application/json", &resp);
                    }
                    Err(e) => {
                        let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                        send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                    }
                }
            } else {
                let id_clone = id.clone();
                let st_bg = Arc::clone(&st);
                std::thread::spawn(move || {
                    match crate::soc::download_ai_model(&id_clone) {
                        Ok(path) => {
                            let ev = format!(
                                "{{\"type\":\"ai_model_ready\",\"id\":{},\"path\":{}}}",
                                json_escape(&id_clone),
                                json_escape(&path.display().to_string())
                            );
                            st_bg.hub.lock().unwrap().publish(ev);
                        }
                        Err(e) => {
                            let ev = format!(
                                "{{\"type\":\"ai_model_error\",\"id\":{},\"error\":{}}}",
                                json_escape(&id_clone),
                                json_escape(&format!("{e:#}"))
                            );
                            st_bg.hub.lock().unwrap().publish(ev);
                        }
                    }
                });
                let resp = format!("{{\"ok\":true,\"started\":true,\"id\":{}}}", json_escape(&id));
                send_http(&mut stream, 202, "Accepted", "application/json", &resp);
            }
        }
        ("POST", "/agent/sanitize") => {
            let Some(in_path_s) = json_get_str(&body, "path") else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"missing path\"}");
                return;
            };
            let in_path = PathBuf::from(&in_path_s);
            let out_path = json_get_str(&body, "out_path")
                .map(PathBuf::from)
                .unwrap_or_else(|| clean_output_path(&in_path));
            let opts = crate::cdr::CdrOptions {
                strict: json_get_bool(&body, "strict").unwrap_or(false),
                strip_prompts: json_get_bool(&body, "strip_prompts").unwrap_or(true),
            };
            match read_regular_file_nofollow(&in_path, 32 << 20).and_then(|bytes| {
                let orig_b3 = blake3::hash(&bytes).to_hex().to_string();
                let res = crate::cdr::sanitize(&bytes, &opts)?;
                let san_b3 = blake3::hash(&res.sanitized).to_hex().to_string();
                std::fs::write(&out_path, &res.sanitized)?;
                Ok((res, orig_b3, san_b3))
            }) {
                Ok((res, orig_b3, san_b3)) => {
                    st.suppressed.lock().unwrap().insert(out_path.clone(), Instant::now() + Duration::from_secs(15));
                    let summary = res.summary_json(&orig_b3, &san_b3);
                    let resp = format!(
                        "{{\"ok\":true,\"input_path\":{},\"output_path\":{},\"cdr\":{summary}}}",
                        json_escape(&in_path.display().to_string()),
                        json_escape(&out_path.display().to_string())
                    );
                    send_http(&mut stream, 200, "OK", "application/json", &resp);
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                }
            }
        }
        ("POST", "/agent/url-check") => {
            let Some(raw_url) = json_get_str(&body, "url") else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"missing url\"}");
                return;
            };
            let trimmed = raw_url.trim();
            if trimmed.is_empty() || trimmed.len() > 8192 {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"invalid url length\"}");
                return;
            }
            if let Some(udb) = load_agent_url_db(&st) {
                let rep = crate::url::lookup_with(&udb, trimmed.as_bytes(), true);
                let out = format!("{{\"url_db_loaded\":true,\"result\":{}}}", rep.json(true));
                send_http(&mut stream, 200, "OK", "application/json", &out);
            } else {
                // Offline heuristic + SafeLinks/Proofpoint unwrapper even before URL feeds download!
                let idx = crate::url::heur::Index::new(crate::url::build::Psl::embedded(), &[]);
                let mut queue: std::collections::VecDeque<(usize, Vec<u8>, Option<String>)> =
                    std::collections::VecDeque::new();
                queue.push_back((0, trimmed.as_bytes().to_vec(), None));
                let mut max_score = 0u32;
                let mut levels_j = Vec::new();
                while let Some((depth, raw, via)) = queue.pop_front() {
                    if levels_j.len() >= 12 {
                        break;
                    }
                    let canon = crate::url::canon::canonicalize(&raw).ok();
                    let (score, sigs_j, canon_str) = if let Some(ref c) = canon {
                        if depth < 4 {
                            for inner in crate::url::unwrap::extract(&raw, &c.host) {
                                queue.push_back((depth + 1, inner.url, Some(inner.via.to_string())));
                            }
                        }
                        let a = crate::url::heur::assess(&idx, &raw, c, None, via.as_deref());
                        if a.score > max_score {
                            max_score = a.score;
                        }
                        let sj: Vec<String> = a
                            .signals
                            .iter()
                            .map(|s| {
                                format!(
                                    "{{\"id\":{},\"weight\":{},\"detail\":{}}}",
                                    json_escape(s.sig.id()),
                                    s.weight,
                                    json_escape(&s.detail)
                                )
                            })
                            .collect();
                        (a.score, sj.join(","), Some(c.url()))
                    } else {
                        (0, String::new(), None)
                    };
                    let via_j = via.as_deref().map(json_escape).unwrap_or_else(|| "null".into());
                    let canon_j = canon_str.as_deref().map(json_escape).unwrap_or_else(|| "null".into());
                    levels_j.push(format!(
                        "{{\"depth\":{},\"input\":{},\"canonical\":{canon_j},\"via\":{via_j},\"score\":{score},\"signals\":[{sigs_j}],\"hits\":[]}}",
                        depth,
                        json_escape(&String::from_utf8_lossy(&raw)),
                    ));
                }
                let susp = max_score >= crate::url::heur::THRESHOLD;
                let resp = format!(
                    "{{\"url_db_loaded\":false,\"result\":{{\"input\":{},\"status\":\"not_listed\",\"suspicious\":{susp},\"score\":{max_score},\"levels\":[{}]}}}}",
                    json_escape(trimmed),
                    levels_j.join(",")
                );
                send_http(&mut stream, 200, "OK", "application/json", &resp);
            }
        }
        ("POST", "/agent/prompt-check") => {
            let bytes_res: Result<Vec<u8>> = if let Some(p) = json_get_str(&body, "path") {
                read_regular_file_nofollow(Path::new(&p), 8 << 20)
            } else if let Some(t) = json_get_str(&body, "text") {
                Ok(t.into_bytes())
            } else {
                Err(anyhow::anyhow!("missing path or text"))
            };
            match bytes_res {
                Ok(bytes) => {
                    let rep = crate::prompt_shield::analyze(&bytes);
                    send_http(&mut stream, 200, "OK", "application/json", &rep.json());
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                }
            }
        }
        ("GET", "/agent/persistence") => {
            let rep = crate::posture::audit_persistence_with_baseline(&st.baseline_file);
            st.persistence_added.store(rep.added_since_baseline.len(), Ordering::Relaxed);
            send_http(&mut stream, 200, "OK", "application/json", &rep.to_json());
        }
        ("POST", "/agent/persistence/baseline") => {
            match crate::posture::save_persistence_baseline(&st.baseline_file) {
                Ok(rep) => {
                    st.persistence_added.store(0, Ordering::Relaxed);
                    send_http(&mut stream, 200, "OK", "application/json", &rep.to_json());
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 500, "Internal Server Error", "application/json", &resp);
                }
            }
        }
        ("POST", "/agent/posture/apply-dropin") => {
            let Some(svc) = json_get_str(&body, "service") else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"missing service\"}");
                return;
            };
            let allow_net = json_get_bool(&body, "allow_network").unwrap_or(false);
            match crate::posture::apply_systemd_dropin(&svc, allow_net) {
                Ok(path) => {
                    let resp = format!("{{\"ok\":true,\"path\":{}}}", json_escape(&path.display().to_string()));
                    send_http(&mut stream, 200, "OK", "application/json", &resp);
                }
                Err(e) => {
                    let resp = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                    send_http(&mut stream, 400, "Bad Request", "application/json", &resp);
                }
            }
        }
        ("POST", "/agent/posture/lockfiles") => {
            let Some(p) = json_get_str(&body, "path") else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"missing path\"}");
                return;
            };
            let offline = json_get_bool(&body, "offline").unwrap_or(false);
            let rep = crate::posture::scan_lockfiles(Path::new(&p), !offline);
            send_http(&mut stream, 200, "OK", "application/json", &rep.to_json());
        }
        ("POST", "/agent/report") => {
            let fmt = json_get_str(&body, "format").unwrap_or_else(|| "markdown".into());
            let qid = json_get_str(&body, "quarantine_id");
            let wh = check_worker_health(&st);
            let q_entries = st.vault.lock().unwrap().list().to_vec();
            let edr_f = st.edr_findings.read().unwrap().clone();
            let pers = crate::posture::audit_persistence_with_baseline(&st.baseline_file);
            let report_text = if fmt.eq_ignore_ascii_case("json") {
                format!(
                    "{{\"generated_at\":{},\"version\":{},\"signatures\":{},\"files_scanned\":{},\"threats_detected\":{},\"quarantine_count\":{},\"edr_findings\":{},\"persistence_total\":{},\"persistence_added\":{}}}",
                    now_unix(),
                    json_escape(env!("CARGO_PKG_VERSION")),
                    wh.signatures,
                    st.files_scanned.load(Ordering::Relaxed),
                    st.threats_detected.load(Ordering::Relaxed),
                    q_entries.len(),
                    edr_f.len(),
                    pers.entries.len(),
                    pers.added_since_baseline.len(),
                )
            } else {
                let mut md = format!(
                    "# Scour Security Incident & Posture Report\n\n\
                     - **Engine:** scour v{}\n\
                     - **Signatures:** {} ({})\n\
                     - **Files Scanned:** {} | **Threats Detected:** {} | **Quarantined:** {}\n\
                     - **EDR Findings:** {} | **Persistence Entries:** {} (+{} since baseline)\n\n",
                    env!("CARGO_PKG_VERSION"),
                    wh.signatures,
                    wh.sandbox,
                    st.files_scanned.load(Ordering::Relaxed),
                    st.threats_detected.load(Ordering::Relaxed),
                    q_entries.len(),
                    edr_f.len(),
                    pers.entries.len(),
                    pers.added_since_baseline.len(),
                );
                if let Some(ref target_id) = qid {
                    if let Some(e) = q_entries.iter().find(|x| &x.id == target_id) {
                        md.push_str(&format!(
                            "## Quarantined Artifact: {}\n\
                             - **Original Path:** `{}`\n\
                             - **Type:** {} | **Size:** {} bytes\n\
                             - **BLAKE3:** `{}`\n\
                             - **Matches:** {}\n\n",
                            e.filename, e.original_path, e.detected_type, e.size, e.blake3, e.matches.join(", ")
                        ));
                    }
                } else if !q_entries.is_empty() {
                    md.push_str("## Quarantine Vault\n");
                    for e in &q_entries {
                        md.push_str(&format!("- `{}` ({}) — {}\n", e.filename, e.blake3, e.matches.join(", ")));
                    }
                    md.push('\n');
                }
                if !edr_f.is_empty() {
                    md.push_str("## Active EDR Process Findings\n");
                    for f in &edr_f {
                        md.push_str(&format!("- PID {} `{}` (score {}): {}\n", f.pid, f.comm, f.score, f.signals.join(", ")));
                    }
                    md.push('\n');
                }
                md
            };
            let out_resp = format!(
                "{{\"ok\":true,\"format\":{},\"content\":{}}}",
                json_escape(&fmt),
                json_escape(&report_text)
            );
            send_http(&mut stream, 200, "OK", "application/json", &out_resp);
        }
        _ => send_http(&mut stream, 404, "Not Found", "application/json", "{\"error\":\"not found\"}"),
    }
}

fn extract_text_snippet(data: &[u8]) -> Option<String> {
    let head = &data[..data.len().min(3072)];
    let printable = head
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b))
        .count();
    if !head.is_empty() && printable * 100 / head.len() >= 75 {
        Some(String::from_utf8_lossy(head).into_owned())
    } else {
        None
    }
}

fn clean_canonical_path(p: &Path) -> PathBuf {
    let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    #[cfg(windows)]
    {
        let s = c.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") && rest.len() >= 2 && rest.as_bytes()[1] == b':' {
            return PathBuf::from(rest);
        }
    }
    c
}

/// Fuzz the hand-rolled JSON extractors and SCQR XOR stream cipher on arbitrary inputs.
pub fn fuzz_agent_parsers(data: &[u8]) {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = json_get_str(s, "path");
        let _ = json_get_str(s, "id");
        let _ = json_get_bool(s, "auto_quarantine");
        let _ = json_get_bool(s, "quarantine");
        let _ = json_get_u64(s, "size");
        let _ = json_get_u64(s, "signatures");
        let _ = json_get_str_array(s, "watch_paths");
        let _ = json_get_str_array(s, "feeds");
        let _ = json_get_str_array(s, "matches");
    }
    let split = data.len().min(32);
    let id = String::from_utf8_lossy(&data[..split]);
    let payload = &data[split..];
    let mut buf = payload.to_vec();
    xor_mask_in_place(&id, &mut buf);
    xor_mask_in_place(&id, &mut buf);
    debug_assert_eq!(buf.as_slice(), payload);
}

#[optimize(size)]
pub fn run_agent(cfg: AgentConfig) -> Result<()> {
    // Bind control API FIRST so duplicate instances fail cleanly before spawning child workers
    let listener = ControlListener::bind(&cfg.listen_addr)?;

    let config_file = default_agent_config_path();
    let baseline_file = cfg
        .quarantine_dir
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("persistence-baseline.tsv");
    let url_db_path = cfg.db_path.as_ref().map(|db| {
        db.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("urls.scurl")
    });

    // Build initial settings & overlay persisted ~/.config/scour/agent.json before spawning worker!
    let mut settings = RuntimeSettings {
        auto_quarantine: cfg.auto_quarantine,
        policy_strict: cfg.policy_strict,
        desktop_notifications: cfg.desktop_notifications,
        ml_enabled: cfg.ml_enabled,
        prompt_shield_enabled: true,
        url_check_enabled: true,
        immune_traps_enabled: true,
        timemachine_enabled: true,
        edr_enabled: true,
        usb_autoscan_enabled: true,
        auto_update_enabled: true,
        update_interval_mins: 360,
        scheduled_scan_hours: 0,
        delta_cache_enabled: false,
        watch_paused: false,
        llm_url: std::env::var("SCOUR_AI_URL").ok().filter(|s| !s.trim().is_empty()),
        llm_model: std::env::var("SCOUR_AI_MODEL").ok().filter(|s| !s.trim().is_empty()),
        webhook_url: std::env::var("SCOUR_WEBHOOK_URL").ok().filter(|s| !s.trim().is_empty()),
        audit_log_path: std::env::var("SCOUR_AUDIT_LOG").ok().filter(|s| !s.trim().is_empty()),
        syslog_addr: std::env::var("SCOUR_SYSLOG_ADDR").ok().filter(|s| !s.trim().is_empty()),
        watch_paths: cfg.watch_paths.clone(),
        excludes: cfg.excludes.clone(),
        trusted_hashes: Vec::new(),
        feeds: cfg.feeds.clone(),
        url_feeds: vec!["cert-pl".into(), "feodo".into()],
        custom_vault_deny: Vec::new(),
    };
    let mut init_net_policy = (
        "monitor".to_string(),
        std::collections::HashSet::new(),
        std::collections::HashSet::new(),
    );
    load_persisted_config(&config_file, &mut settings, &mut init_net_policy);

    let mut _child_worker: Option<WorkerGuard> = None;
    let mut bootstrapped_empty_db = false;
    let scanner_url = if let Some(url) = &cfg.scanner_url {
        url.clone()
    } else if let Some(db) = &cfg.db_path {
        if !db.exists() {
            eprintln!(
                "scour agent: {} not found; creating starter DB and scheduling initial feed download",
                db.display()
            );
            crate::compile::write_empty_db(db)?;
            bootstrapped_empty_db = true;
        }
        let resolved_ml = cfg.ml_db_path.clone().or_else(|| {
            db.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.join("ml.scml"))
        });
        let (child, url) = spawn_local_worker(
            db,
            resolved_ml.as_deref(),
            url_db_path.as_deref(),
            settings.delta_cache_enabled,
            cfg.scanner_api_key.as_deref(),
        )?;
        eprintln!("scour agent: spawned sandboxed worker at {url}");
        _child_worker = Some(child);
        url
    } else {
        bail!("scour agent requires either --scanner-url URL or --db FILE.scdb");
    };

    let vault = QuarantineVault::open(cfg.quarantine_dir.clone())?;
    let http: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(60)))
        .http_status_as_error(false)
        .build()
        .into();

    let (ev_tx, ev_rx) = mpsc::channel::<PathBuf>();
    let tx = ev_tx.clone();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(ev) = res {
            let relevant = matches!(
                ev.kind,
                EventKind::Create(_) | EventKind::Modify(_)
            );
            if relevant {
                for p in ev.paths {
                    let _ = tx.send(p);
                }
            }
        }
    })
    .context("initializing filesystem watcher")?;

    let mut active_watch_paths: Vec<PathBuf> = Vec::new();
    for raw_wp in &settings.watch_paths {
        let wp = clean_canonical_path(raw_wp);
        if active_watch_paths.contains(&wp) {
            continue;
        }
        if !wp.is_dir() {
            eprintln!("scour agent: skipping non-existent watch path {}", wp.display());
            continue;
        }
        match watch_path_resilient(&mut watcher, &wp) {
            Ok(()) => {
                eprintln!("scour agent: watching {}", wp.display());
                active_watch_paths.push(wp);
            }
            Err(e) => {
                eprintln!("scour agent: warning: could not watch {}: {e:#}", wp.display());
            }
        }
    }
    settings.watch_paths = active_watch_paths.clone();

    // Layer 3: Arm Active Immune Traps (Ransomware Canaries + Honey-Credentials)
    let honey_dir = cfg.quarantine_dir.join(".honey");
    let mut immune_mgr = crate::immune::ImmuneTrapManager::new();
    match immune_mgr.arm_defaults(&active_watch_paths, &honey_dir) {
        Ok(n) => {
            eprintln!("scour agent: armed {n} active immune traps (canaries + honey-credentials)");
            let _ = watch_path_resilient(&mut watcher, &honey_dir);
        }
        Err(e) => {
            eprintln!("scour agent: warning: could not arm immune traps: {e:#}");
        }
    }

    // Layer 4: Initialize Ransomware Time-Machine bounded shadow ring buffer
    let tm_dir = cfg.quarantine_dir.join(".timemachine");
    let mut tm = crate::timemachine::TimeMachine::open(tm_dir)?;
    tm.enabled = settings.timemachine_enabled;
    let seeded = tm.seed_directories(&active_watch_paths, 128);
    if seeded > 0 {
        eprintln!("scour agent: Time-Machine seeded {seeded} clean document snapshots");
    }

    let audit = crate::audit::AuditSink::start(crate::audit::AuditConfig {
        jsonl_path: settings.audit_log_path.as_ref().map(PathBuf::from),
        webhook_url: settings.webhook_url.clone(),
        syslog_addr: settings.syslog_addr.clone(),
    });
    let initial_feed_status = update::load_feed_status_file(&cfg.feeds_dir);
    let notify_capable = detect_desktop_notify_capable();
    let initial_pers_added = crate::posture::audit_persistence_with_baseline(&baseline_file)
        .added_since_baseline
        .len();

    let st = Arc::new(AgentState {
        scanner_api_key: cfg.scanner_api_key.clone(),
        cfg,
        scanner_url,
        url_db_path,
        config_file,
        baseline_file,
        settings: RwLock::new(settings),
        feed_status: RwLock::new(initial_feed_status),
        watcher: Mutex::new(Some(watcher)),
        vault: Mutex::new(vault),
        immune: Mutex::new(immune_mgr),
        timemachine: Mutex::new(tm),
        edr_findings: RwLock::new(Vec::new()),
        last_posture: RwLock::new(None),
        net_policy: RwLock::new(init_net_policy),
        active_scans: Mutex::new(HashMap::new()),
        audit,
        honey_dir,
        hub: Mutex::new(EventHub::new()),
        suppressed: Mutex::new(HashMap::new()),
        files_scanned: AtomicU64::new(0),
        threats_detected: AtomicU64::new(0),
        persistence_added: AtomicUsize::new(initial_pers_added),
        sensor_connected: AtomicBool::new(false),
        updating: AtomicBool::new(false),
        notify_capable,
        active_notifs: Arc::new(AtomicUsize::new(0)),
        started: Instant::now(),
        http,
    });

    // Layer 2, 3 & 8 Background Thread: Behavioral EDR + Active Outbound Enforcement + Canaries
    {
        let st = st.clone();
        std::thread::spawn(move || {
            let mut seen_edr_pids: HashMap<u32, u32> = HashMap::new();
            let mut enforced_pids: std::collections::HashSet<u32> = std::collections::HashSet::new();
            loop {
                std::thread::sleep(Duration::from_secs(5));
                let (edr_on, traps_on, auto_q, tm_on) = {
                    let s = st.settings.read().unwrap();
                    (s.edr_enabled, s.immune_traps_enabled, s.auto_quarantine, s.timemachine_enabled)
                };
                if edr_on {
                    let findings = crate::edr::scan_process_tree(false);
                    for f in &findings {
                        let prev = seen_edr_pids.get(&f.pid).copied().unwrap_or(0);
                        if f.score > prev {
                            seen_edr_pids.insert(f.pid, f.score);
                            let ev = format!(
                                "{{\"type\":\"edr_alert\",\"pid\":{},\"comm\":{},\"score\":{},\"signals\":{},\"timestamp\":{}}}",
                                f.pid,
                                json_escape(&f.comm),
                                f.score,
                                json_str_array(&f.signals),
                                now_unix()
                            );
                            st.hub.lock().unwrap().publish(ev);
                            if f.score >= 70 {
                                send_urgent_notification(
                                    &st,
                                    "Scour EDR — Suspicious Process Activity",
                                    &format!("PID {} ({}) score {}: {}", f.pid, f.comm, f.score, f.signals.join("; ")),
                                );
                            }
                        }
                    }
                    seen_edr_pids.retain(|pid, _| findings.iter().any(|f| f.pid == *pid));
                    *st.edr_findings.write().unwrap() = findings;
                }
                // Active Outbound Guard Enforcement when mode == "enforce"
                let (net_mode, net_blocked, net_allowed) = st.net_policy.read().unwrap().clone();
                if net_mode == "enforce" {
                    let udb = load_agent_url_db(&st);
                    let snap = crate::net_graph::snapshot_attack_graph_with_url_db(
                        &net_mode,
                        &net_blocked,
                        &net_allowed,
                        udb.as_ref(),
                    );
                    let targets = snap.enforcement_targets();
                    let active_tids: std::collections::HashSet<u32> = targets.iter().map(|c| c.pid).collect();
                    for conn in targets {
                        if enforced_pids.insert(conn.pid) {
                            let res = crate::edr::control_process(conn.pid, "freeze");
                            let reason = conn
                                .threat_feed
                                .as_deref()
                                .map(|f| format!("C2 threat feed ({f}) -> {}:{}", conn.remote_addr, conn.remote_port))
                                .unwrap_or_else(|| format!("Blocked app policy -> {}:{}", conn.remote_addr, conn.remote_port));
                            let ev = format!(
                                "{{\"type\":\"netgraph_enforced\",\"pid\":{},\"comm\":{},\"remote\":{},\"frozen\":{},\"reason\":{},\"timestamp\":{}}}",
                                conn.pid,
                                json_escape(&conn.comm),
                                json_escape(&format!("{}:{}", conn.remote_addr, conn.remote_port)),
                                res.is_ok(),
                                json_escape(&reason),
                                now_unix()
                            );
                            st.hub.lock().unwrap().publish(ev);
                            st.audit.emit_detection(
                                "netgraph_enforce",
                                &format!("{} (PID {}) -> {}:{}", conn.comm, conn.pid, conn.remote_addr, conn.remote_port),
                                "",
                                0,
                                std::slice::from_ref(&reason),
                            );
                            send_urgent_notification(
                                &st,
                                "Scour Outbound Guard — Process Frozen",
                                &format!("PID {} ({}) frozen: {reason}", conn.pid, conn.comm),
                            );
                        }
                    }
                    enforced_pids.retain(|pid| active_tids.contains(pid));
                } else {
                    enforced_pids.clear();
                }

                if traps_on {
                    let trips = st.immune.lock().unwrap().verify_all(true);
                    for trip in &trips {
                        handle_canary_trip(&st, trip, auto_q, tm_on);
                    }
                }
            }
        });
    }

    // Kernel Sensor Subscriber Thread (Linux optional `/run/scour-sensor/sensor.sock`)
    #[cfg(target_os = "linux")]
    {
        let st = st.clone();
        std::thread::spawn(move || {
            use std::os::unix::net::UnixStream;
            let sock_path = std::env::var("SCOUR_SENSOR_SOCKET")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from("/run/scour-sensor/sensor.sock"));
            loop {
                if let Ok(stream) = UnixStream::connect(&sock_path) {
                    st.sensor_connected.store(true, Ordering::Relaxed);
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let t = line.trim();
                        if !t.is_empty() {
                            st.hub.lock().unwrap().publish(t.to_string());
                            if t.contains("\"sensor_exec_alert\"") {
                                send_urgent_notification(
                                    &st,
                                    "Scour Kernel Sensor — Execution Intercepted",
                                    t,
                                );
                            }
                        }
                        line.clear();
                    }
                    st.sensor_connected.store(false, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_secs(10));
            }
        });
    }

    // Periodic Auto-Updater + Scheduled Quick Scan + USB Removable Media Auto-Scan Thread
    {
        let st = st.clone();
        std::thread::spawn(move || {
            let mut last_update = Instant::now();
            let mut last_sched_scan = Instant::now();
            let mut last_pers_check = Instant::now();
            let mut known_mounts: std::collections::HashSet<PathBuf> =
                current_removable_mounts().into_iter().collect();
            loop {
                std::thread::sleep(Duration::from_secs(5));
                let (auto_up, up_mins, sched_hrs, usb_on, auto_q, strict, wp) = {
                    let s = st.settings.read().unwrap();
                    (
                        s.auto_update_enabled,
                        s.update_interval_mins,
                        s.scheduled_scan_hours,
                        s.usb_autoscan_enabled,
                        s.auto_quarantine,
                        s.policy_strict,
                        s.watch_paths.clone(),
                    )
                };
                if auto_up && up_mins > 0 && last_update.elapsed() >= Duration::from_secs(up_mins * 60) {
                    last_update = Instant::now();
                    trigger_background_update(&st);
                }
                if sched_hrs > 0 && last_sched_scan.elapsed() >= Duration::from_secs(sched_hrs * 3600) {
                    last_sched_scan = Instant::now();
                    if !wp.is_empty() {
                        spawn_scan_job(&st, wp, auto_q, strict, "Scheduled Quick Scan".into());
                    }
                }
                if last_pers_check.elapsed() >= Duration::from_secs(300) {
                    last_pers_check = Instant::now();
                    let rep = crate::posture::audit_persistence_with_baseline(&st.baseline_file);
                    let prev = st.persistence_added.swap(rep.added_since_baseline.len(), Ordering::Relaxed);
                    if rep.added_since_baseline.len() > prev {
                        send_urgent_notification(
                            &st,
                            "Scour — New Persistence Entry Detected",
                            &format!("{} new startup/persistence entry detected since baseline", rep.added_since_baseline.len()),
                        );
                    }
                }
                if usb_on {
                    let now_mounts: std::collections::HashSet<PathBuf> =
                        current_removable_mounts().into_iter().collect();
                    for m in now_mounts.difference(&known_mounts) {
                        let ev = format!(
                            "{{\"type\":\"usb_mounted\",\"path\":{},\"timestamp\":{}}}",
                            json_escape(&m.display().to_string()),
                            now_unix()
                        );
                        st.hub.lock().unwrap().publish(ev);
                        send_urgent_notification(
                            &st,
                            "Scour — Scanning Removable Media",
                            &format!("Auto-scanning newly mounted volume {}", m.display()),
                        );
                        spawn_scan_job(
                            &st,
                            vec![m.clone()],
                            auto_q,
                            strict,
                            format!("USB: {}", m.display()),
                        );
                    }
                    known_mounts = now_mounts;
                }
            }
        });
    }

    // Debounced scan consumer for real-time watch events
    {
        let st = st.clone();
        std::thread::spawn(move || {
            let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
            loop {
                match ev_rx.recv_timeout(Duration::from_millis(150)) {
                    Ok(p) => {
                        let (traps_on, auto_q, tm_on, paused) = {
                            let s = st.settings.read().unwrap();
                            (s.immune_traps_enabled, s.auto_quarantine, s.timemachine_enabled, s.watch_paused)
                        };
                        if traps_on {
                            let (is_trap, trip) = {
                                let mgr = st.immune.lock().unwrap();
                                (mgr.is_trap_path(&p), mgr.check_event_path(&p, true))
                            };
                            if let Some(t) = trip {
                                handle_canary_trip(&st, &t, auto_q, tm_on);
                                continue;
                            }
                            if is_trap {
                                continue;
                            }
                        }
                        if paused {
                            continue;
                        }
                        if pending.len() < MAX_PENDING_WATCH_EVENTS || pending.contains_key(&p) {
                            let delay_ms = if is_shared_temp_path(&p) { 500 } else { 250 };
                            pending.insert(p, Instant::now() + Duration::from_millis(delay_ms));
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => return,
                }
                let now = Instant::now();
                let ready: Vec<PathBuf> = pending
                    .iter()
                    .filter(|(_, due)| now >= **due)
                    .map(|(p, _)| p.clone())
                    .collect();
                for p in ready {
                    pending.remove(&p);
                    {
                        let mut sup = st.suppressed.lock().unwrap();
                        sup.retain(|_, until| now < *until);
                        if sup.contains_key(&p) {
                            continue;
                        }
                    }
                    let (auto_q, strict, excludes, tm_on, paused) = {
                        let s = st.settings.read().unwrap();
                        (s.auto_quarantine, s.policy_strict, s.excludes.clone(), s.timemachine_enabled, s.watch_paused)
                    };
                    if paused || is_excluded(&p, &st.cfg.quarantine_dir, &st.cfg.feeds_dir, &excludes) {
                        continue;
                    }
                    match scan_via_worker_with_bytes(&st, &p, strict) {
                        Ok(Some((res, _))) if !res.clean => {
                            handle_detected_file(&st, &p, &res, auto_q, "realtime");
                        }
                        Ok(Some((res, bytes))) if res.clean && tm_on => {
                            let burst = st.timemachine.lock().unwrap().observe_file(&p, &bytes);
                            if let Some(alert) = burst {
                                st.threats_detected.fetch_add(1, Ordering::Relaxed);
                                st.hub.lock().unwrap().publish(alert.to_json());
                                send_urgent_notification(
                                    &st,
                                    "Scour Time-Machine — Mass Encryption Detected!",
                                    &format!("{} files encrypted in {}s — initiating recovery", alert.affected_paths.len(), alert.window_secs),
                                );
                                if auto_q {
                                    let receipt = st.timemachine.lock().unwrap().rollback_endangered(false);
                                    if receipt.restored > 0 {
                                        let mut sup = st.suppressed.lock().unwrap();
                                        let until = Instant::now() + Duration::from_secs(15);
                                        for rp in &receipt.paths {
                                            sup.insert(PathBuf::from(rp), until);
                                        }
                                        drop(sup);
                                        let ev = format!(
                                            "{{\"type\":\"timemachine_rollback\",\"restored\":{},\"failed\":{},\"timestamp\":{}}}",
                                            receipt.restored,
                                            receipt.failed,
                                            now_unix()
                                        );
                                        st.hub.lock().unwrap().publish(ev);
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("scour agent: scan error on {}: {e:#}", p.display());
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    if bootstrapped_empty_db && !st.settings.read().unwrap().feeds.is_empty() {
        eprintln!("scour agent: starting initial background signature feed download...");
        trigger_background_update(&st);
    }

    eprintln!("scour agent: control API listening on {}", listener.display_addr());

    loop {
        match listener.accept_stream() {
            Ok(stream) => {
                let st = st.clone();
                std::thread::spawn(move || handle_control_client(stream, st));
            }
            Err(e) => {
                eprintln!("scour agent: accept error: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_unix_socket_variants() {
        assert_eq!(
            parse_unix_socket_path("unix:///run/user/1000/scour/agent.sock"),
            Some(PathBuf::from("/run/user/1000/scour/agent.sock"))
        );
        assert_eq!(
            parse_unix_socket_path("unix:/tmp/scour.sock"),
            Some(PathBuf::from("/tmp/scour.sock"))
        );
        assert_eq!(
            parse_unix_socket_path("/tmp/scour.sock"),
            Some(PathBuf::from("/tmp/scour.sock"))
        );
        assert_eq!(parse_unix_socket_path("127.0.0.1:8081"), None);
    }

    #[test]
    fn empty_db_bootstrap_is_valid() {
        let dir = std::env::temp_dir().join(format!("scour_empty_db_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db_path = dir.join("nested").join("sigs.scdb");
        crate::compile::write_empty_db(&db_path).expect("write empty db");
        let db = crate::db::Db::open(&db_path).expect("open empty db");
        assert_eq!(db.signature_stats().total, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn unix_listener_perms_stale_recovery_and_duplicate_rejection() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixStream;

        let dir = std::env::temp_dir().join(format!("scour_uds_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sock = dir.join("sub").join("agent.sock");
        let addr = format!("unix://{}", sock.display());

        // 1. Fresh bind creates 0700 parent dir and 0600 socket
        let l1 = ControlListener::bind(&addr).expect("bind fresh UDS");
        let dir_mode = std::fs::metadata(sock.parent().unwrap()).unwrap().permissions().mode() & 0o777;
        let sock_mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(sock_mode, 0o600);

        // 2. Duplicate bind while live listener exists is rejected cleanly
        let err = ControlListener::bind(&addr).err().expect("duplicate bind must fail");
        assert!(err.to_string().contains("already running"), "unexpected error: {err}");

        // 3. Drop removes socket; simulate a stale socket file and verify recovery
        drop(l1);
        assert!(!sock.exists());
        std::fs::write(&sock, b"").unwrap();
        let l2 = ControlListener::bind(&addr).expect("stale socket recovery");
        assert!(UnixStream::connect(&sock).is_ok());
        drop(l2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn notification_sanitization_and_feed_status_json() {
        assert_eq!(
            sanitize_notification_text("<b>Eicar</b> & \n/tmp/a\x07b", 64),
            "&lt;b&gt;Eicar&lt;/b&gt; &amp;  /tmp/ab"
        );
        assert_eq!(gvariant_quote("a'b\\c"), "'a\\'b\\\\c'");
        let items = vec![
            update::FeedResult::ok("yara-forge", "ok", 1, 100, true, Some("sha256")),
            update::FeedResult::missing_dep("clamav", "skipped", "freshclam missing"),
        ];
        let json = feed_status_to_json(&items);
        assert!(json.contains("\"id\":\"yara-forge\""));
        assert!(json.contains("\"verified\":true"));
        assert!(json.contains("\"verification\":\"sha256\""));
        assert!(json.contains("\"status\":\"missing_dependency\""));
        assert!(json.contains("\"detail\":\"freshclam missing\""));
    }

    #[cfg(unix)]
    #[test]
    fn nofollow_rejects_symlinks_in_shared_temp() {
        use std::os::unix::fs::symlink;
        let dir = std::env::temp_dir().join(format!("scour_nofollow_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real.txt");
        let link = dir.join("evil.lnk");
        std::fs::write(&target, b"hello").unwrap();
        symlink(&target, &link).unwrap();

        assert_eq!(read_regular_file_nofollow(&target, 1024).unwrap(), b"hello");
        assert!(read_regular_file_nofollow(&link, 1024).is_err());
        assert!(is_shared_temp_path(Path::new("/tmp/scour_nofollow_probe")));
        assert!(is_shared_temp_path(Path::new("/var/tmp/scour_nofollow_probe")));
        assert!(is_shared_temp_path(Path::new("/private/tmp/scour_nofollow_probe")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
