//! Layer 4: Ransomware Time-Machine — Bounded Pre-Write Shadow Ring Buffer & Atomic Rollback.
//!
//! Works on any Linux filesystem (ext4, xfs, btrfs, zfs) without root or kernel modules:
//!   - Snapshots clean user documents/code into a BLAKE3-deduplicated immutable ring buffer
//!     (capped at 128 MiB / 512 files, max 4 MiB per file).
//!   - Detects sudden high-entropy mass-overwrite bursts (>= 4 distinct files jumping by
//!     >= +1.2 bits to >= 7.2 bits entropy within 10 seconds, or appended ransomware extensions).
//!   - Preserves the clean pre-attack snapshot (never overwriting a clean baseline with high-
//!     entropy encrypted bytes) so `rollback_recent()` restores every affected file atomically.

use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FILE_BYTES: usize = 4 << 20;
const MAX_VAULT_BYTES: u64 = 128 << 20;
const MAX_SNAPSHOTS: usize = 512;
const BURST_WINDOW_SECS: u64 = 10;
const BURST_THRESHOLD_FILES: usize = 4;

const PROTECTED_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf",
    "txt", "md", "csv", "json", "yaml", "yml", "toml", "xml", "sql", "db", "sqlite",
    "rs", "py", "js", "ts", "tsx", "jsx", "go", "c", "cpp", "h", "hpp", "java", "kt", "sh",
    "jpg", "jpeg", "png", "webp", "svg", "gif", "kdbx", "gpg", "pem", "key", "env",
];

const RANSOM_EXTS: &[&str] = &[
    ".locked", ".encrypted", ".enc", ".crypt", ".crypted", ".cry", ".ransom",
    ".lockbit", ".blackcat", ".alphv", ".akira", ".play", ".clop", ".wannacry",
];

#[derive(Clone, Debug)]
pub struct ShadowEntry {
    pub original_path: PathBuf,
    pub blake3: String,
    pub size: u64,
    pub entropy: f32,
    pub captured_at: u64,
    /// Set to true if a suspicious high-entropy overwrite was observed after this clean baseline.
    pub endangered: bool,
}

#[derive(Clone, Debug)]
pub struct BurstAlert {
    pub affected_paths: Vec<PathBuf>,
    pub window_secs: u64,
    pub timestamp: u64,
}

impl BurstAlert {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let paths = self
            .affected_paths
            .iter()
            .map(|p| q(&p.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"type\":\"ransomware_burst\",\"affected_count\":{},\"window_secs\":{},\"affected_paths\":[{paths}],\"timestamp\":{}}}",
            self.affected_paths.len(),
            self.window_secs,
            self.timestamp,
        )
    }
}

#[derive(Clone, Debug)]
pub struct RollbackReceipt {
    pub restored: usize,
    pub failed: usize,
    pub paths: Vec<String>,
}

impl RollbackReceipt {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let ps = self.paths.iter().map(|p| q(p)).collect::<Vec<_>>().join(",");
        format!(
            "{{\"restored\":{},\"failed\":{},\"paths\":[{ps}]}}",
            self.restored, self.failed
        )
    }
}

pub struct TimeMachine {
    dir: PathBuf,
    entries: HashMap<PathBuf, ShadowEntry>,
    order: VecDeque<PathBuf>,
    total_bytes: u64,
    /// Recent `(timestamp, path)` high-entropy overwrite spikes for mass-encryption detection.
    recent_spikes: VecDeque<(u64, PathBuf)>,
    pub enabled: bool,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_protected_path(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    PROTECTED_EXTS.contains(&lower.as_str())
}

fn looks_like_ransom_ext(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    RANSOM_EXTS.iter().any(|e| s.ends_with(e))
}

impl TimeMachine {
    pub fn open(dir: PathBuf) -> Result<Self> {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("creating Time-Machine dir {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            dir,
            entries: HashMap::new(),
            order: VecDeque::new(),
            total_bytes: 0,
            recent_spikes: VecDeque::new(),
            enabled: true,
        })
    }

    /// Seed initial clean baselines for up to `max_seed` protected files in watched user folders.
    pub fn seed_directories(&mut self, watch_paths: &[PathBuf], max_seed: usize) -> usize {
        if !self.enabled {
            return 0;
        }
        let mut seeded = 0usize;
        for dir in watch_paths {
            let s = dir.to_string_lossy();
            if s == "/tmp" || s == "/var/tmp" || !dir.is_dir() {
                continue;
            }
            let Ok(rd) = std::fs::read_dir(dir) else {
                continue;
            };
            for ent in rd.flatten() {
                if seeded >= max_seed {
                    return seeded;
                }
                let p = ent.path();
                if p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".00_scour_canary_") || n.starts_with(".scour_honey_"))
                {
                    continue;
                }
                if !p.is_file() || !is_protected_path(&p) {
                    continue;
                }
                if let Ok(md) = ent.metadata()
                    && md.len() > 0
                    && md.len() <= MAX_FILE_BYTES as u64
                {
                    if let Ok(data) = std::fs::read(&p) {
                        if self.observe_file(&p, &data).is_none() {
                            seeded += 1;
                        }
                    }
                }
            }
        }
        seeded
    }

    /// Observe a file write/scan event.
    /// - If clean & no suspicious entropy jump, updates/creates a shadow baseline copy.
    /// - If an existing clean baseline suddenly jumps by `>= +1.2` bits to `>= 7.2` bits (or gains
    ///   a ransomware extension), PRESERVES the clean baseline, marks it endangered, and returns
    ///   `Some(BurstAlert)` if a mass-encryption burst threshold is crossed!
    pub fn observe_file(&mut self, path: &Path, data: &[u8]) -> Option<BurstAlert> {
        if !self.enabled || data.is_empty() || data.len() > MAX_FILE_BYTES {
            return None;
        }
        let now = now_unix();
        let ent = crate::containers::shannon_entropy(data);
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());

        // Check for suspicious encryption of a previously snapshotted clean file OR appended ransom extension
        let mut is_spike = looks_like_ransom_ext(&canon);
        let mut refresh_blob: Option<(String, u64)> = None;
        if let Some(prev) = self.entries.get_mut(&canon) {
            let jump = ent - prev.entropy;
            if ent >= 7.2 && jump >= 1.2 {
                prev.endangered = true;
                is_spike = true;
            } else if !prev.endangered && is_protected_path(&canon) {
                // Legitimate normal edit: refresh snapshot
                let hash = blake3::hash(data).to_hex().to_string();
                if hash != prev.blake3 {
                    let old_size = prev.size;
                    prev.blake3 = hash.clone();
                    prev.size = data.len() as u64;
                    prev.entropy = ent;
                    prev.captured_at = now;
                    refresh_blob = Some((hash, old_size));
                }
            }
        } else if is_protected_path(&canon) && !is_spike {
            // First time seeing this clean document: snapshot it!
            let hash = blake3::hash(data).to_hex().to_string();
            if self.store_blob(&hash, data).is_ok() {
                self.entries.insert(
                    canon.clone(),
                    ShadowEntry {
                        original_path: canon.clone(),
                        blake3: hash,
                        size: data.len() as u64,
                        entropy: ent,
                        captured_at: now,
                        endangered: false,
                    },
                );
                self.order.push_back(canon.clone());
                self.total_bytes = self.total_bytes.saturating_add(data.len() as u64);
                self.evict_if_needed();
            }
            return None;
        }
        if let Some((hash, old_size)) = refresh_blob {
            let _ = self.store_blob(&hash, data);
            self.total_bytes = self.total_bytes.saturating_sub(old_size).saturating_add(data.len() as u64);
            return None;
        }

        if is_spike {
            // Prune spikes older than BURST_WINDOW_SECS
            while let Some((ts, _)) = self.recent_spikes.front() {
                if now.saturating_sub(*ts) > BURST_WINDOW_SECS {
                    self.recent_spikes.pop_front();
                } else {
                    break;
                }
            }
            if !self.recent_spikes.iter().any(|(_, p)| p == &canon) {
                self.recent_spikes.push_back((now, canon));
            }
            if self.recent_spikes.len() >= BURST_THRESHOLD_FILES {
                let affected_paths: Vec<PathBuf> =
                    self.recent_spikes.iter().map(|(_, p)| p.clone()).collect();
                self.recent_spikes.clear();
                return Some(BurstAlert {
                    affected_paths,
                    window_secs: BURST_WINDOW_SECS,
                    timestamp: now,
                });
            }
        }

        None
    }

    /// Restore all endangered files (or all snapshotted files if `restore_all_missing` is true and
    /// any file on disk was deleted or modified away from its clean snapshot).
    pub fn rollback_endangered(&mut self, include_missing_or_modified: bool) -> RollbackReceipt {
        let mut restored = 0usize;
        let mut failed = 0usize;
        let mut paths = Vec::new();

        let dir = self.dir.clone();
        for entry in self.entries.values_mut() {
            let should_restore = entry.endangered
                || (include_missing_or_modified
                    && match std::fs::read(&entry.original_path) {
                        Ok(cur) => blake3::hash(&cur).to_hex().as_str() != entry.blake3.as_str(),
                        Err(_) => true,
                    });
            if !should_restore {
                continue;
            }
            let blob_path = dir.join(format!("{}.snap", entry.blake3));
            match std::fs::read(&blob_path) {
                Ok(clean_bytes) => {
                    let tmp = entry.original_path.with_extension("scour_restore.tmp");
                    if std::fs::write(&tmp, &clean_bytes).is_ok()
                        && std::fs::rename(&tmp, &entry.original_path).is_ok()
                    {
                        entry.endangered = false;
                        restored += 1;
                        paths.push(entry.original_path.to_string_lossy().into_owned());
                    } else {
                        let _ = std::fs::remove_file(&tmp);
                        failed += 1;
                    }
                }
                Err(_) => failed += 1,
            }
        }

        RollbackReceipt {
            restored,
            failed,
            paths,
        }
    }

    pub fn snapshot_count(&self) -> usize {
        self.entries.len()
    }

    pub fn endangered_count(&self) -> usize {
        self.entries.values().filter(|e| e.endangered).count()
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub fn status_json(&self) -> String {
        format!(
            "{{\"enabled\":{},\"snapshots\":{},\"endangered\":{},\"vault_bytes\":{}}}",
            self.enabled,
            self.snapshot_count(),
            self.endangered_count(),
            self.total_bytes
        )
    }

    fn blob_path(&self, blake3: &str) -> PathBuf {
        self.dir.join(format!("{blake3}.snap"))
    }

    fn store_blob(&self, blake3: &str, data: &[u8]) -> Result<()> {
        let p = self.blob_path(blake3);
        if p.exists() {
            return Ok(());
        }
        let tmp = p.with_extension("snap.tmp");
        std::fs::write(&tmp, data)?;
        std::fs::rename(&tmp, &p)?;
        Ok(())
    }

    fn evict_if_needed(&mut self) {
        while (self.entries.len() > MAX_SNAPSHOTS || self.total_bytes > MAX_VAULT_BYTES)
            && let Some(oldest) = self.order.pop_front()
        {
            if let Some(e) = self.entries.get(&oldest)
                && e.endangered
            {
                // Never evict an endangered file awaiting rollback!
                self.order.push_back(oldest);
                break;
            }
            if let Some(removed) = self.entries.remove(&oldest) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.size);
                // Only unlink blob if no other entry shares the same content hash
                if !self.entries.values().any(|x| x.blake3 == removed.blake3) {
                    let _ = std::fs::remove_file(self.blob_path(&removed.blake3));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timemachine_detects_ransomware_burst_and_rolls_back_atomically() {
        let dir = std::env::temp_dir().join(format!("scour-tm-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let docs = dir.join("docs");
        let vault = dir.join("vault");
        std::fs::create_dir_all(&docs).unwrap();

        let mut tm = TimeMachine::open(vault).unwrap();

        // Create 5 clean low-entropy documents and snapshot them
        let mut files = Vec::new();
        for i in 0..5 {
            let p = docs.join(format!("report_{i}.txt"));
            let clean = format!("Quarterly financial report #{i}: all figures verified and clean.\n").repeat(20);
            std::fs::write(&p, clean.as_bytes()).unwrap();
            assert!(tm.observe_file(&p, clean.as_bytes()).is_none());
            files.push((p, clean));
        }
        assert_eq!(tm.snapshot_count(), 5);

        // Simulate zero-day ransomware overwriting 4 files with high-entropy random ciphertext
        let mut burst = None;
        let mut state = 0x1234_5678_9abc_def0u64;
        for (p, _) in &files[..4] {
            let mut enc = vec![0u8; 4096];
            for b in &mut enc {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state & 0xff) as u8;
            }
            std::fs::write(p, &enc).unwrap();
            if let Some(alert) = tm.observe_file(p, &enc) {
                burst = Some(alert);
            }
        }
        let alert = burst.expect("mass-encryption burst should trigger on 4th file");
        assert_eq!(alert.affected_paths.len(), 4);
        assert_eq!(tm.endangered_count(), 4);

        // Roll back! Every single file must match its exact original clean bytes
        let receipt = tm.rollback_endangered(false);
        assert_eq!(receipt.restored, 4);
        assert_eq!(receipt.failed, 0);
        for (p, clean) in &files[..4] {
            assert_eq!(std::fs::read_to_string(p).unwrap(), *clean);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
