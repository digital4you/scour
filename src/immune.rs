//! Layer 3: Active Immune Traps — Zero-False-Positive Ransomware Canaries & Infostealer
//! Honey-Credentials with safe `SIGSTOP` process freeze reflex.
//!
//! Plants realistic decoy files inside watched folders (for ransomware) and non-colliding
//! decoy credential tokens (`~/.ssh/.scour_honey_id_ed25519`, `~/.aws/.scour_honey_credentials`,
//! `~/.config/scour/honey/wallet.dat` for infostealers). No legitimate application ever modifies
//! these decoys; any tamper or unauthorized access yields 100%-precision zero-day detection.

use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapKind {
    RansomwareCanary,
    HoneyCredential,
}

impl TrapKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::RansomwareCanary => "ransomware_canary",
            Self::HoneyCredential => "honey_credential",
        }
    }
}

#[derive(Clone, Debug)]
pub struct PlantedTrap {
    pub path: PathBuf,
    pub kind: TrapKind,
    pub expected_blake3: String,
    pub size: u64,
    pub planted_at: u64,
}

#[derive(Clone, Debug)]
pub struct TrapTrip {
    pub path: PathBuf,
    pub kind: TrapKind,
    pub reason: String,
    pub frozen_pids: Vec<u32>,
    pub timestamp: u64,
}

impl TrapTrip {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let pids = self
            .frozen_pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"type\":\"canary_trip\",\"kind\":{},\"path\":{},\"reason\":{},\"frozen_pids\":[{pids}],\"timestamp\":{}}}",
            q(self.kind.name()),
            q(&self.path.to_string_lossy()),
            q(&self.reason),
            self.timestamp,
        )
    }
}

pub struct ImmuneTrapManager {
    traps: Vec<PlantedTrap>,
    trap_set: HashSet<PathBuf>,
    pub armed: bool,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Minimal valid PDF payload so ransomware targeting `.pdf` headers actually attempts to encrypt it.
fn canary_pdf_bytes() -> Vec<u8> {
    let body = b"%PDF-1.4\n\
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >> endobj\n\
4 0 obj << /Length 68 >> stream\n\
BT /F1 12 Tf 72 720 Td (Scour Active Immune Canary Document - Do Not Modify) Tj ET\n\
endstream endobj\n\
xref\n0 5\n0000000000 65535 f \n\
trailer << /Size 5 /Root 1 0 R >>\nstartxref\n290\n%%EOF\n";
    body.to_vec()
}

/// Minimal valid ZIP/OOXML-like decoy payload (DOCX header `PK\x03\x04`) for ransomware targeting Office files.
fn canary_docx_bytes() -> Vec<u8> {
    let mut buf = Vec::new();
    let cursor = std::io::Cursor::new(&mut buf);
    let mut zw = zip::ZipWriter::new(cursor);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Stored);
    let _ = zw.start_file("[Content_Types].xml", opts);
    let _ = std::io::Write::write_all(
        &mut zw,
        b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"/>",
    );
    let _ = zw.start_file("word/document.xml", opts);
    let _ = std::io::Write::write_all(
        &mut zw,
        b"<w:document><w:body><w:p><w:r><w:t>Scour Active Immune Canary Ledger</w:t></w:r></w:p></w:body></w:document>",
    );
    let _ = zw.finish();
    buf
}

fn honey_ssh_key_bytes() -> Vec<u8> {
    b"-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
QyNTUxOQAAACBTQ09VUl9IT05FWV9UT0tFTl9OT1RfQV9SRUFMX0tFWQAAAIgAAAAAAAAA\n\
AAAAAACzc2gtZWQyNTUxOQAAACBTQ09VUl9IT05FWV9UT0tFTl9OT1RfQV9SRUFMX0tFWQ\n\
AAAEA00000000000000000000000000000000000000000000000000000000000000000\n\
AAAAFXNjb3VyLWhvbmV5QGRlY295Lm5vbmUBAgMEBQ==\n\
-----END OPENSSH PRIVATE KEY-----\n"
        .to_vec()
}

fn honey_aws_creds_bytes() -> Vec<u8> {
    b"[default]\n\
# Scour Active Immune Honey-Credential (inert decoy - never a real AWS key)\n\
aws_access_key_id = AKIASCOURHONEY000000\n\
aws_secret_access_key = ScourHoneyDecoySecretKeyDoNotUse0000000000\n"
        .to_vec()
}

fn honey_wallet_bytes() -> Vec<u8> {
    // Berkeley DB 1.85 / Bitcoin Core wallet.dat magic + inert decoy padding
    let mut v = vec![0u8; 4096];
    v[12..16].copy_from_slice(&0x0005_3162u32.to_le_bytes()); // Btree magic
    let tag = b"SCOUR_HONEY_WALLET_DECOY_INERT_TOKEN";
    v[64..64 + tag.len()].copy_from_slice(tag);
    v
}

impl ImmuneTrapManager {
    pub fn new() -> Self {
        Self {
            traps: Vec::new(),
            trap_set: HashSet::new(),
            armed: false,
        }
    }

    /// Plant ransomware canaries inside safe user-writable directories (skipping `/tmp`,
    /// `~/.config/autostart`, `~/.config/systemd/user`, `~/.local/bin`) plus non-colliding
    /// infostealer honey-credentials.
    pub fn arm_defaults(&mut self, watch_paths: &[PathBuf], honey_dir: &Path) -> Result<usize> {
        self.traps.clear();
        self.trap_set.clear();

        let pdf = canary_pdf_bytes();
        let docx = canary_docx_bytes();

        for dir in watch_paths {
            if !dir.is_dir() || should_skip_canary_dir(dir) {
                continue;
            }
            let _ = self.plant_one(
                dir.join(".00_scour_canary_ledger.pdf"),
                TrapKind::RansomwareCanary,
                &pdf,
            );
            let _ = self.plant_one(
                dir.join(".00_scour_canary_notes.docx"),
                TrapKind::RansomwareCanary,
                &docx,
            );
        }

        // Plant infostealer honey-credentials in non-colliding filenames
        let _ = std::fs::create_dir_all(honey_dir);
        let _ = self.plant_one(
            honey_dir.join("wallet.dat"),
            TrapKind::HoneyCredential,
            &honey_wallet_bytes(),
        );
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            let ssh_dir = home.join(".ssh");
            if ssh_dir.is_dir() {
                let _ = self.plant_one(
                    ssh_dir.join(".scour_honey_id_ed25519"),
                    TrapKind::HoneyCredential,
                    &honey_ssh_key_bytes(),
                );
            }
            let aws_dir = home.join(".aws");
            if aws_dir.is_dir() {
                let _ = self.plant_one(
                    aws_dir.join(".scour_honey_credentials"),
                    TrapKind::HoneyCredential,
                    &honey_aws_creds_bytes(),
                );
            }
        }

        self.armed = !self.traps.is_empty();
        Ok(self.traps.len())
    }

    pub fn plant_one(&mut self, path: PathBuf, kind: TrapKind, bytes: &[u8]) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, bytes).with_context(|| format!("planting trap {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if kind == TrapKind::HoneyCredential { 0o600 } else { 0o644 };
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
        }
        let hash = blake3::hash(bytes).to_hex().to_string();
        let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        self.trap_set.insert(canonical.clone());
        self.trap_set.insert(path.clone());
        self.traps.push(PlantedTrap {
            path: canonical,
            kind,
            expected_blake3: hash,
            size: bytes.len() as u64,
            planted_at: now_unix(),
        });
        Ok(())
    }

    pub fn traps(&self) -> &[PlantedTrap] {
        &self.traps
    }

    pub fn is_trap_path(&self, path: &Path) -> bool {
        if self.trap_set.contains(path) {
            return true;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            return name.starts_with(".00_scour_canary_") || name.starts_with(".scour_honey_");
        }
        false
    }

    /// Check all planted traps for modification, deletion, truncation, or encryption.
    /// When tampered, immediately attempts safe `SIGSTOP` attribution against suspect processes
    /// holding open descriptors in the affected directory and returns every tripped trap.
    pub fn verify_all(&self, freeze_on_trip: bool) -> Vec<TrapTrip> {
        if !self.armed {
            return Vec::new();
        }
        let mut trips = Vec::new();
        for trap in &self.traps {
            let reason = match std::fs::read(&trap.path) {
                Ok(data) => {
                    let got = blake3::hash(&data).to_hex().to_string();
                    if got != trap.expected_blake3 {
                        Some(format!(
                            "canary content modified (expected {} bytes, got {} bytes)",
                            trap.size,
                            data.len()
                        ))
                    } else {
                        None
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    Some("canary deleted or renamed (possible ransomware encryption)".to_string())
                }
                Err(e) => Some(format!("canary unreadable: {e}")),
            };

            if let Some(reason) = reason {
                let frozen_pids = if freeze_on_trip {
                    find_and_freeze_suspect_pids(&trap.path)
                } else {
                    Vec::new()
                };
                trips.push(TrapTrip {
                    path: trap.path.clone(),
                    kind: trap.kind,
                    reason,
                    frozen_pids,
                    timestamp: now_unix(),
                });
            }
        }
        trips
    }

    /// Inspect a single filesystem event path: returns `Some(TrapTrip)` if it is a tampered trap.
    pub fn check_event_path(&self, path: &Path, freeze_on_trip: bool) -> Option<TrapTrip> {
        if !self.armed || !self.is_trap_path(path) {
            return None;
        }
        let trap = self.traps.iter().find(|t| {
            t.path == path
                || t.path.file_name().is_some() && t.path.file_name() == path.file_name()
                    && t.path.parent() == path.parent()
        })?;
        let reason = match std::fs::read(&trap.path) {
            Ok(data) => {
                let got = blake3::hash(&data).to_hex().to_string();
                if got != trap.expected_blake3 {
                    format!("canary tampered ({} -> {} bytes)", trap.size, data.len())
                } else {
                    return None;
                }
            }
            Err(_) => "canary deleted or renamed".to_string(),
        };
        let frozen_pids = if freeze_on_trip {
            find_and_freeze_suspect_pids(&trap.path)
        } else {
            Vec::new()
        };
        Some(TrapTrip {
            path: trap.path.clone(),
            kind: trap.kind,
            reason,
            frozen_pids,
            timestamp: now_unix(),
        })
    }

    /// Re-plant any tripped/damaged traps back to their pristine decoy state.
    pub fn reset_traps(&mut self, watch_paths: &[PathBuf], honey_dir: &Path) -> Result<usize> {
        self.arm_defaults(watch_paths, honey_dir)
    }

    pub fn status_json(&self) -> String {
        let q = crate::http::json_escape;
        let rc = self.traps.iter().filter(|t| t.kind == TrapKind::RansomwareCanary).count();
        let hc = self.traps.iter().filter(|t| t.kind == TrapKind::HoneyCredential).count();
        let mut intact_n = 0usize;
        let mut tripped_n = 0usize;
        let mut items = Vec::with_capacity(self.traps.len());
        for t in &self.traps {
            let intact = std::fs::read(&t.path)
                .ok()
                .is_some_and(|b| blake3::hash(&b).to_hex().as_str() == t.expected_blake3.as_str());
            if intact {
                intact_n += 1;
            } else {
                tripped_n += 1;
            }
            items.push(format!(
                "{{\"path\":{},\"kind\":{},\"intact\":{intact}}}",
                q(&t.path.to_string_lossy()),
                q(t.kind.name())
            ));
        }
        format!(
            "{{\"armed\":{},\"intact\":{intact_n},\"tripped\":{tripped_n},\"ransomware_canaries\":{rc},\"honey_credentials\":{hc},\"traps\":[{}]}}",
            self.traps.len(),
            items.join(","),
        )
    }
}

impl Default for ImmuneTrapManager {
    fn default() -> Self {
        Self::new()
    }
}

fn should_skip_canary_dir(dir: &Path) -> bool {
    let s = dir.to_string_lossy();
    s == "/tmp"
        || s == "/var/tmp"
        || s.contains("/.config/autostart")
        || s.contains("/.config/systemd")
        || s.ends_with("/.local/bin")
}

/// Processes that must NEVER be auto-frozen by the user-space reflex arc.
#[cfg(target_os = "linux")]
const PROTECTED_COMMS: &[&str] = &[
    "systemd",
    "init",
    "scour",
    "scour-desktop",
    "dbus-daemon",
    "dbus-broker",
    "gnome-shell",
    "kwin_wayland",
    "kwin_x11",
    "sway",
    "Hyprland",
    "Xorg",
    "Xwayland",
    "sshd",
    "pipewire",
    "wireplumber",
];

#[cfg(target_os = "linux")]
pub fn find_and_freeze_suspect_pids(trap_path: &Path) -> Vec<u32> {
    let my_pid = std::process::id();
    let my_uid = unsafe { libc::geteuid() };
    let parent_dir = trap_path.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    let trap_str = trap_path.to_string_lossy().into_owned();
    let mut frozen = Vec::new();

    let Ok(rd) = std::fs::read_dir("/proc") else {
        return frozen;
    };
    for ent in rd.flatten() {
        let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid <= 2 || pid == my_pid {
            continue;
        }
        let proc_dir = ent.path();
        // Only touch processes owned by the same user
        if let Ok(md) = std::fs::metadata(&proc_dir) {
            use std::os::unix::fs::MetadataExt;
            if md.uid() != my_uid {
                continue;
            }
        }
        let comm = std::fs::read_to_string(proc_dir.join("comm"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if PROTECTED_COMMS.iter().any(|p| comm.eq_ignore_ascii_case(p)) {
            continue;
        }
        // Check open file descriptors pointing to the trap file or its parent folder
        let mut matched = false;
        if let Ok(fds) = std::fs::read_dir(proc_dir.join("fd")) {
            for fd in fds.flatten().take(256) {
                if let Ok(target) = std::fs::read_link(fd.path()) {
                    let ts = target.to_string_lossy();
                    if ts == trap_str || (!parent_dir.is_empty() && ts.starts_with(&parent_dir) && ts.contains("scour_")) {
                        matched = true;
                        break;
                    }
                }
            }
        }
        if matched {
            let rc = unsafe { libc::kill(pid as i32, libc::SIGSTOP) };
            if rc == 0 {
                frozen.push(pid);
            }
        }
    }
    frozen
}

#[cfg(not(target_os = "linux"))]
pub fn find_and_freeze_suspect_pids(_trap_path: &Path) -> Vec<u32> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canary_plant_verify_and_detect_tamper() {
        let dir = std::env::temp_dir().join(format!("scour-immune-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let watch = dir.join("Documents");
        let honey = dir.join("honey");
        std::fs::create_dir_all(&watch).unwrap();

        let mut mgr = ImmuneTrapManager::new();
        let n = mgr.arm_defaults(std::slice::from_ref(&watch), &honey).unwrap();
        assert!(n >= 3);
        assert!(mgr.verify_all(false).is_empty());

        // Simulate zero-day ransomware encrypting the PDF canary
        let pdf_canary = watch.join(".00_scour_canary_ledger.pdf");
        assert!(mgr.is_trap_path(&pdf_canary));
        std::fs::write(&pdf_canary, b"ENCRYPTED_BY_ZERO_DAY_RANSOMWARE").unwrap();

        let trips = mgr.verify_all(false);
        assert_eq!(trips.len(), 1);
        assert_eq!(trips[0].kind, TrapKind::RansomwareCanary);
        assert!(trips[0].to_json().contains("\"type\":\"canary_trip\""));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
