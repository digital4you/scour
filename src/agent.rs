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
    watch_paths: Vec<PathBuf>,
    excludes: Vec<String>,
    feeds: Vec<String>,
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
    settings: RwLock<RuntimeSettings>,
    feed_status: RwLock<Vec<update::FeedResult>>,
    watcher: Mutex<Option<RecommendedWatcher>>,
    vault: Mutex<QuarantineVault>,
    hub: Mutex<EventHub>,
    suppressed: Mutex<HashMap<PathBuf, Instant>>,
    files_scanned: AtomicU64,
    threats_detected: AtomicU64,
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
            || path.starts_with("/tmp/")
            || path.starts_with("/var/tmp/")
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
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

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
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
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
        #[cfg(not(target_os = "linux"))]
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

fn scan_via_worker(st: &AgentState, path: &Path, strict: bool) -> Result<Option<ScanResult>> {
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
    let ml_enabled = st.settings.read().unwrap().ml_enabled;
    let ml_param = if ml_enabled { "ml=alert" } else { "ml=off" };
    let url = if strict {
        format!("{}/scan?policy=strict&{ml_param}", st.scanner_url.trim_end_matches('/'))
    } else {
        format!("{}/scan?{ml_param}", st.scanner_url.trim_end_matches('/'))
    };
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
    Ok(Some(ScanResult { clean, verdict, matches, detected_type, blake3, size, ml_model, ml_score }))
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

fn spawn_local_worker(db: &Path, ml_db: Option<&Path>, api_key: Option<&str>) -> Result<(WorkerGuard, String)> {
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
        let feeds = st2.settings.read().unwrap().feeds.clone();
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
            delta: false,
            abusech_key: None,
            reload_url: Some(format!("{}/reload", st2.scanner_url.trim_end_matches('/'))),
            api_key: st2.scanner_api_key.clone(),
            url: None,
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

fn handle_control_client(mut stream: ControlStream, st: Arc<AgentState>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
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
            let wp: Vec<String> = set.watch_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
            let desktop_notifs = st.notify_capable && set.desktop_notifications;
            let json = format!(
                "{{\"status\":\"ok\",\"version\":{},\"uptime_s\":{},\"scanner_url\":{},\"scanner_healthy\":{},\"sandbox\":{},\"db_version\":{},\"signatures\":{},\"rule_count\":{},\"hash_count\":{},\"db_bytes\":{},\"watching\":{},\"auto_quarantine\":{},\"policy_strict\":{},\"files_scanned\":{},\"threats_detected\":{},\"quarantine_count\":{},\"updating\":{},\"desktop_notifications\":{},\"ml_enabled\":{},\"ml_loaded\":{},\"ml_models\":{},\"feed_status\":{}}}",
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
        ("POST", "/agent/scan-path") => {
            let Some(scan_path_s) = json_get_str(&body, "path") else {
                send_http(&mut stream, 400, "Bad Request", "application/json", "{\"error\":\"missing path\"}");
                return;
            };
            let scan_path = PathBuf::from(&scan_path_s);
            if !scan_path.exists() {
                send_http(&mut stream, 404, "Not Found", "application/json", "{\"error\":\"path does not exist\"}");
                return;
            }
            let do_q = json_get_bool(&body, "quarantine").unwrap_or_else(|| st.settings.read().unwrap().auto_quarantine);
            let strict = json_get_bool(&body, "strict").unwrap_or_else(|| st.settings.read().unwrap().policy_strict);
            let job_id = format!("scan-{}", now_unix());
            let jid_ret = job_id.clone();
            let st2 = st.clone();
            std::thread::spawn(move || {
                let mut stack = vec![scan_path.clone()];
                let mut scanned = 0u64;
                let mut found = 0u64;
                let excludes = st2.settings.read().unwrap().excludes.clone();
                while let Some(p) = stack.pop() {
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
                    } else if md.is_file() {
                        if let Ok(Some(res)) = scan_via_worker(&st2, &p, strict) {
                            scanned += 1;
                            if !res.clean {
                                found += 1;
                                handle_detected_file(&st2, &p, &res, do_q, "on_demand");
                            }
                            if scanned % 25 == 0 {
                                let ev = format!(
                                    "{{\"type\":\"scan_progress\",\"job_id\":{},\"scanned\":{},\"found\":{},\"current\":{},\"timestamp\":{}}}",
                                    json_escape(&job_id),
                                    scanned,
                                    found,
                                    json_escape(&p.to_string_lossy()),
                                    now_unix()
                                );
                                st2.hub.lock().unwrap().publish(ev);
                            }
                        }
                    }
                }
                let ev = format!(
                    "{{\"type\":\"scan_complete\",\"job_id\":{},\"path\":{},\"scanned\":{},\"found\":{},\"timestamp\":{}}}",
                    json_escape(&job_id),
                    json_escape(&scan_path.to_string_lossy()),
                    scanned,
                    found,
                    now_unix()
                );
                st2.hub.lock().unwrap().publish(ev);
            });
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
            let wp: Vec<String> = set.watch_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
            let json = format!(
                "{{\"auto_quarantine\":{},\"policy_strict\":{},\"desktop_notifications\":{},\"ml_enabled\":{},\"watch_paths\":{},\"excludes\":{},\"feeds\":{}}}",
                set.auto_quarantine,
                set.policy_strict,
                set.desktop_notifications,
                set.ml_enabled,
                json_str_array(&wp),
                json_str_array(&set.excludes),
                json_str_array(&set.feeds)
            );
            send_http(&mut stream, 200, "OK", "application/json", &json);
        }
        ("PATCH", "/agent/config") => {
            let mut set = st.settings.write().unwrap();
            if let Some(v) = json_get_bool(&body, "auto_quarantine") {
                set.auto_quarantine = v;
            }
            if let Some(v) = json_get_bool(&body, "policy_strict") {
                set.policy_strict = v;
            }
            if let Some(v) = json_get_bool(&body, "desktop_notifications") {
                set.desktop_notifications = v;
            }
            if let Some(v) = json_get_bool(&body, "ml_enabled") {
                set.ml_enabled = v;
            }
            if let Some(ex) = json_get_str_array(&body, "excludes") {
                set.excludes = ex;
            }
            if let Some(fd) = json_get_str_array(&body, "feeds") {
                set.feeds = fd;
            }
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
            let wp: Vec<String> = set.watch_paths.iter().map(|p| p.to_string_lossy().into_owned()).collect();
            let json = format!(
                "{{\"auto_quarantine\":{},\"policy_strict\":{},\"desktop_notifications\":{},\"ml_enabled\":{},\"watch_paths\":{},\"excludes\":{},\"feeds\":{}}}",
                set.auto_quarantine,
                set.policy_strict,
                set.desktop_notifications,
                set.ml_enabled,
                json_str_array(&wp),
                json_str_array(&set.excludes),
                json_str_array(&set.feeds)
            );
            send_http(&mut stream, 200, "OK", "application/json", &json);
        }
        _ => send_http(&mut stream, 404, "Not Found", "application/json", "{\"error\":\"not found\"}"),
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

pub fn run_agent(cfg: AgentConfig) -> Result<()> {
    // Bind control API FIRST so duplicate instances fail cleanly before spawning child workers
    let listener = ControlListener::bind(&cfg.listen_addr)?;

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
        let (child, url) = spawn_local_worker(db, resolved_ml.as_deref(), cfg.scanner_api_key.as_deref())?;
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

    // Always initialize filesystem watcher so watch_paths can be added/removed live via PATCH /agent/config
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
    for raw_wp in &cfg.watch_paths {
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

    let settings = RuntimeSettings {
        auto_quarantine: cfg.auto_quarantine,
        policy_strict: cfg.policy_strict,
        desktop_notifications: cfg.desktop_notifications,
        ml_enabled: cfg.ml_enabled,
        watch_paths: active_watch_paths,
        excludes: cfg.excludes.clone(),
        feeds: cfg.feeds.clone(),
    };
    let initial_feed_status = update::load_feed_status_file(&cfg.feeds_dir);
    let notify_capable = detect_desktop_notify_capable();

    let st = Arc::new(AgentState {
        scanner_api_key: cfg.scanner_api_key.clone(),
        cfg,
        scanner_url,
        settings: RwLock::new(settings),
        feed_status: RwLock::new(initial_feed_status),
        watcher: Mutex::new(Some(watcher)),
        vault: Mutex::new(vault),
        hub: Mutex::new(EventHub::new()),
        suppressed: Mutex::new(HashMap::new()),
        files_scanned: AtomicU64::new(0),
        threats_detected: AtomicU64::new(0),
        updating: AtomicBool::new(false),
        notify_capable,
        active_notifs: Arc::new(AtomicUsize::new(0)),
        started: Instant::now(),
        http,
    });

    // Debounced scan consumer for real-time watch events
    {
        let st = st.clone();
        std::thread::spawn(move || {
            let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
            loop {
                match ev_rx.recv_timeout(Duration::from_millis(150)) {
                    Ok(p) => {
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
                    // Check restored-file suppression window
                    {
                        let mut sup = st.suppressed.lock().unwrap();
                        sup.retain(|_, until| now < *until);
                        if sup.contains_key(&p) {
                            continue;
                        }
                    }
                    let (auto_q, strict, excludes) = {
                        let s = st.settings.read().unwrap();
                        (s.auto_quarantine, s.policy_strict, s.excludes.clone())
                    };
                    if is_excluded(&p, &st.cfg.quarantine_dir, &st.cfg.feeds_dir, &excludes) {
                        continue;
                    }
                    match scan_via_worker(&st, &p, strict) {
                        Ok(Some(res)) if !res.clean => {
                            handle_detected_file(&st, &p, &res, auto_q, "realtime");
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
        assert!(is_shared_temp_path(&dir));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
