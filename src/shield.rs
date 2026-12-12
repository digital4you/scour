//! Proactive Zero-Day "Vault Shield" — Unprivileged Linux Kernel Landlock App Isolation.
//!
//! Protects high-risk desktop apps (browsers, PDF viewers, media players, chat apps, build tools)
//! against unknown 0-day RCEs with **zero root privileges and zero runtime CPU overhead**:
//!
//! Because Linux Landlock is allow-list based, `scour shield` enumerates top-level entries of `/`
//! and `$HOME` (plus `$HOME/.config` and `$HOME/.local`), granting normal access to everything
//! the app needs (Wayland/X11/audio/GPU sockets, caches, Downloads, app configs) while physically
//! omitting **Credential Vault** paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, keyrings,
//! password managers, cloud/git credentials) and **Persistence** paths (`~/.config/autostart`,
//! `~/.config/systemd`, `~/.local/bin`, shell rc files). Any attempt to read credentials or plant
//! persistence returns kernel `EACCES` even under arbitrary code execution.

use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Credential vault entries directly under `$HOME` blocked from BOTH read and write.
pub const HOME_VAULT_DENY: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".password-store",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".docker",
    ".azure",
    ".vault-token",
];

/// Persistence files/dirs directly under `$HOME` blocked from write (read-only allowed where needed).
pub const HOME_PERSIST_RO: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
];

/// Vault & persistence subdirs under `$HOME/.config` omitted from Landlock allow-list.
pub const CONFIG_VAULT_DENY: &[&str] = &[
    "autostart",
    "systemd",
    "gh",
    "gcloud",
    "op",
    "Bitwarden",
    "1Password",
    "KeePassXC",
    "keepassxc",
    "sops",
    "helm",
];

/// Vault & persistence subdirs under `$HOME/.local` omitted from Landlock allow-list.
pub const LOCAL_VAULT_DENY: &[&str] = &[
    "bin",
];

/// Vault subdirs under `$HOME/.local/share` omitted from Landlock allow-list.
pub const LOCAL_SHARE_VAULT_DENY: &[&str] = &[
    "keyrings",
    "kwalletd",
];

/// Known desktop apps offered for one-click Vault Shield protection in `scour-desktop`.
pub const KNOWN_SHIELD_APPS: &[(&str, &str, &str, &[&str])] = &[
    ("firefox", "Firefox", "Web browser", &["firefox.desktop", "firefox_firefox.desktop", "org.mozilla.firefox.desktop"]),
    ("chromium", "Chromium / Chrome", "Web browser", &["chromium.desktop", "chromium-browser.desktop", "google-chrome.desktop"]),
    ("brave", "Brave Browser", "Web browser", &["brave-browser.desktop"]),
    ("evince", "Document Viewer (Evince)", "PDF reader", &["org.gnome.Evince.desktop", "evince.desktop", "org.gnome.Papers.desktop"]),
    ("okular", "Okular", "PDF reader", &["org.kde.okular.desktop"]),
    ("vlc", "VLC Media Player", "Media player", &["vlc.desktop"]),
    ("mpv", "mpv Media Player", "Media player", &["mpv.desktop"]),
    ("discord", "Discord", "Chat client", &["discord.desktop", "com.discordapp.Discord.desktop"]),
    ("slack", "Slack", "Chat client", &["slack.desktop", "com.slack.Slack.desktop"]),
    ("telegram", "Telegram Desktop", "Chat client", &["org.telegram.desktop.desktop", "telegramdesktop.desktop"]),
    ("thunderbird", "Thunderbird", "Email client", &["thunderbird.desktop", "org.mozilla.Thunderbird.desktop"]),
    ("libreoffice", "LibreOffice Writer", "Office suite", &["libreoffice-writer.desktop", "libreoffice-startcenter.desktop"]),
];

const SHIELD_MARKER: &str = "X-Scour-Vault-Shield=true";

#[derive(Clone, Debug)]
pub struct ShieldAppStatus {
    pub id: String,
    pub name: String,
    pub category: String,
    pub desktop_id: String,
    pub exec_preview: String,
    pub shielded: bool,
}

#[derive(Clone, Debug)]
pub struct ShieldInventory {
    pub landlock_abi: i32,
    pub supported: bool,
    pub vault_rules: usize,
    pub apps: Vec<ShieldAppStatus>,
}

impl ShieldInventory {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let items: Vec<String> = self
            .apps
            .iter()
            .map(|a| {
                format!(
                    "{{\"id\":{},\"name\":{},\"category\":{},\"desktop_id\":{},\"exec\":{},\"shielded\":{}}}",
                    q(&a.id),
                    q(&a.name),
                    q(&a.category),
                    q(&a.desktop_id),
                    q(&a.exec_preview),
                    a.shielded
                )
            })
            .collect();
        format!(
            "{{\"landlock_abi\":{},\"supported\":{},\"vault_rules\":{},\"apps\":[{}]}}",
            self.landlock_abi,
            self.supported,
            self.vault_rules,
            items.join(",")
        )
    }
}

/// Probe the running Linux kernel's Landlock ABI version (`0` if unsupported/non-Linux).
pub fn landlock_abi() -> i32 {
    #[cfg(target_os = "linux")]
    {
        const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
        let v = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<u8>(),
                0usize,
                LANDLOCK_CREATE_RULESET_VERSION,
            )
        } as i32;
        if v > 0 { v } else { 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Build complement allow-lists for the Landlock Vault Shield (allows normal OS & `$HOME`
/// usage while omitting every Vault & Persistence entry).
pub fn compute_vault_allowlists(home: &Path, extra_deny: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let mut ro_exec = Vec::new();
    let mut ro_data = Vec::new();
    let mut rw_paths = Vec::new();

    // Top-level system paths
    for p in ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt", "/snap"] {
        let pb = PathBuf::from(p);
        if pb.exists() {
            ro_exec.push(pb);
        }
    }
    for p in ["/etc", "/sys", "/proc"] {
        let pb = PathBuf::from(p);
        if pb.exists() {
            ro_data.push(pb);
        }
    }
    for p in ["/tmp", "/var/tmp", "/dev", "/run"] {
        let pb = PathBuf::from(p);
        if pb.exists() && !home.starts_with(&pb) {
            rw_paths.push(pb);
        }
    }

    let deny_home: HashSet<&str> = HOME_VAULT_DENY.iter().copied().collect();
    let ro_home: HashSet<&str> = HOME_PERSIST_RO.iter().copied().collect();
    let deny_cfg: HashSet<&str> = CONFIG_VAULT_DENY.iter().copied().collect();
    let deny_local: HashSet<&str> = LOCAL_VAULT_DENY.iter().copied().collect();
    let deny_local_share: HashSet<&str> = LOCAL_SHARE_VAULT_DENY.iter().copied().collect();
    let extra_set: HashSet<PathBuf> = extra_deny.iter().cloned().collect();

    // Enumerate `$HOME` top-level entries excluding vault & persistence
    if let Ok(entries) = std::fs::read_dir(home) {
        for entry in entries.flatten() {
            let p = entry.path();
            if extra_set.contains(&p) {
                continue;
            }
            let Some(name) = p.file_name().and_then(|n| n.to_str()) else { continue };
            if deny_home.contains(name) {
                continue;
            }
            if ro_home.contains(name) {
                ro_data.push(p);
                continue;
            }
            if name == ".config" {
                if let Ok(sub) = std::fs::read_dir(&p) {
                    for se in sub.flatten() {
                        let sp = se.path();
                        if extra_set.contains(&sp) {
                            continue;
                        }
                        if let Some(sn) = sp.file_name().and_then(|n| n.to_str()) {
                            if !deny_cfg.contains(sn) {
                                rw_paths.push(sp);
                            }
                        }
                    }
                }
                continue;
            }
            if name == ".local" {
                if let Ok(sub) = std::fs::read_dir(&p) {
                    for se in sub.flatten() {
                        let sp = se.path();
                        if extra_set.contains(&sp) {
                            continue;
                        }
                        let Some(sn) = sp.file_name().and_then(|n| n.to_str()) else { continue };
                        if deny_local.contains(sn) {
                            continue;
                        }
                        if sn == "share" {
                            if let Ok(sh) = std::fs::read_dir(&sp) {
                                for she in sh.flatten() {
                                    let shp = she.path();
                                    if extra_set.contains(&shp) {
                                        continue;
                                    }
                                    if let Some(shn) = shp.file_name().and_then(|n| n.to_str()) {
                                        if !deny_local_share.contains(shn) {
                                            rw_paths.push(shp);
                                        }
                                    }
                                }
                            }
                        } else {
                            rw_paths.push(sp);
                        }
                    }
                }
                continue;
            }
            rw_paths.push(p);
        }
    }

    (ro_exec, ro_data, rw_paths)
}

/// Apply Vault Shield Landlock policy to the current process and `execvp(cmd)`.
#[cfg(target_os = "linux")]
pub fn shield_and_exec(
    profile: &str,
    extra_deny: &[PathBuf],
    block_net: bool,
    cmd: &[String],
) -> Result<()> {
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    if cmd.is_empty() {
        bail!("scour shield requires a command after `--`");
    }
    let prof = profile.to_ascii_lowercase();
    if prof != "vault" && prof != "browser" && prof != "viewer" && prof != "dev" && prof != "strict" {
        return crate::posture::confine_and_exec(&prof, cmd);
    }
    if prof == "strict" {
        return crate::posture::confine_and_exec("strict", cmd);
    }

    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let (ro_exec_own, ro_data_own, rw_own) = compute_vault_allowlists(&home, extra_deny);
    let ro_exec: Vec<&Path> = ro_exec_own.iter().map(|p| p.as_path()).collect();
    let ro_data: Vec<&Path> = ro_data_own.iter().map(|p| p.as_path()).collect();
    let rw: Vec<&Path> = rw_own.iter().map(|p| p.as_path()).collect();

    let net_block = block_net || prof == "viewer";
    let sb = crate::sandbox::apply_confined(&ro_exec, &ro_data, &rw, net_block)?;
    if std::env::var_os("SCOUR_SHIELD_QUIET").is_none() {
        eprintln!(
            "scour shield: profile={prof} landlock=v{} vault_protected=true no-net={} exec={}",
            sb.abi, sb.net_restricted, cmd[0]
        );
    }
    let err = Command::new(&cmd[0]).args(&cmd[1..]).exec();
    Err(err).with_context(|| format!("exec {}", cmd[0]))
}

#[cfg(not(target_os = "linux"))]
pub fn shield_and_exec(
    _profile: &str,
    _extra_deny: &[PathBuf],
    _block_net: bool,
    _cmd: &[String],
) -> Result<()> {
    bail!("scour shield requires Linux Landlock")
}

/// Discover installed desktop applications eligible for one-click Vault Shield `.desktop` wrapping.
pub fn list_shield_apps() -> ShieldInventory {
    let abi = landlock_abi();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let user_apps_dir = home.as_ref().map(|h| h.join(".local/share/applications"));
    let sys_dirs = [
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ];

    let mut apps = Vec::new();
    for &(id, name, category, desktop_candidates) in KNOWN_SHIELD_APPS {
        let mut found: Option<(String, PathBuf)> = None;
        for cand in desktop_candidates {
            for dir in &sys_dirs {
                let p = dir.join(cand);
                if p.is_file() {
                    found = Some(((*cand).to_string(), p));
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        let Some((desktop_id, sys_path)) = found else { continue };
        let user_override = user_apps_dir.as_ref().map(|d| d.join(&desktop_id));
        let shielded = user_override
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .is_some_and(|s| s.contains(SHIELD_MARKER));
        let exec_preview = std::fs::read_to_string(&sys_path)
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("Exec=")).map(|l| l[5..].trim().to_string()))
            .unwrap_or_default();
        apps.push(ShieldAppStatus {
            id: id.to_string(),
            name: name.to_string(),
            category: category.to_string(),
            desktop_id,
            exec_preview,
            shielded,
        });
    }

    ShieldInventory {
        landlock_abi: abi,
        supported: abi > 0,
        vault_rules: HOME_VAULT_DENY.len() + CONFIG_VAULT_DENY.len() + LOCAL_VAULT_DENY.len() + LOCAL_SHARE_VAULT_DENY.len(),
        apps,
    }
}

/// Enable or disable Vault Shield `.desktop` override for a discovered app (`id` or `desktop_id`).
pub fn set_app_shield(app_id: &str, enable: bool, scour_bin: Option<&Path>) -> Result<ShieldAppStatus> {
    let inv = list_shield_apps();
    let Some(app) = inv
        .apps
        .into_iter()
        .find(|a| a.id.eq_ignore_ascii_case(app_id) || a.desktop_id.eq_ignore_ascii_case(app_id))
    else {
        bail!("app {app_id:?} not found in installed desktop applications");
    };

    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("HOME environment variable not set"))?;
    let user_dir = home.join(".local/share/applications");
    let user_file = user_dir.join(&app.desktop_id);

    if !enable {
        if user_file.is_file() {
            let content = std::fs::read_to_string(&user_file).unwrap_or_default();
            if content.contains(SHIELD_MARKER) {
                std::fs::remove_file(&user_file)
                    .with_context(|| format!("removing {}", user_file.display()))?;
            }
        }
        return Ok(ShieldAppStatus { shielded: false, ..app });
    }

    let sys_dirs = [
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ];
    let sys_file = sys_dirs
        .iter()
        .map(|d| d.join(&app.desktop_id))
        .find(|p| p.is_file())
        .ok_or_else(|| anyhow::anyhow!("system desktop file {} missing", app.desktop_id))?;
    let original = std::fs::read_to_string(&sys_file)?;

    let scour_exe = scour_bin
        .map(|p| p.display().to_string())
        .or_else(|| std::env::current_exe().ok().map(|p| p.display().to_string()))
        .unwrap_or_else(|| "scour".to_string());
    let profile = if app.category == "PDF reader" || app.category == "Media player" {
        "viewer"
    } else {
        "vault"
    };

    let mut out = String::with_capacity(original.len() + 128);
    let mut in_main = false;
    let mut marked = false;
    for line in original.lines() {
        let trim = line.trim();
        if trim.starts_with('[') {
            in_main = trim == "[Desktop Entry]";
        }
        if in_main && let Some(cmd) = line.strip_prefix("Exec=") {
            let cmd_trim = cmd.trim();
            if !cmd_trim.contains("scour shield") {
                out.push_str(&format!("Exec={scour_exe} shield --profile {profile} -- {cmd_trim}\n"));
            } else {
                out.push_str(line);
                out.push('\n');
            }
            if !marked {
                out.push_str(SHIELD_MARKER);
                out.push('\n');
                marked = true;
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !marked {
        out.push_str(SHIELD_MARKER);
        out.push('\n');
    }

    std::fs::create_dir_all(&user_dir)?;
    std::fs::write(&user_file, out)?;
    Ok(ShieldAppStatus { shielded: true, ..app })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_allowlists_omit_credentials_and_persistence() {
        let tmp = std::env::temp_dir().join(format!("scour-shield-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join(".ssh")).unwrap();
        std::fs::create_dir_all(tmp.join(".aws")).unwrap();
        std::fs::create_dir_all(tmp.join("Downloads")).unwrap();
        std::fs::create_dir_all(tmp.join(".config/autostart")).unwrap();
        std::fs::create_dir_all(tmp.join(".config/firefox")).unwrap();
        std::fs::create_dir_all(tmp.join(".local/bin")).unwrap();
        std::fs::create_dir_all(tmp.join(".local/share/keyrings")).unwrap();
        std::fs::create_dir_all(tmp.join(".local/share/icons")).unwrap();
        std::fs::write(tmp.join(".bashrc"), "export PATH=$PATH").unwrap();

        let (_ro_exec, ro_data, rw) = compute_vault_allowlists(&tmp, &[]);
        assert!(rw.contains(&tmp.join("Downloads")));
        assert!(rw.contains(&tmp.join(".config/firefox")));
        assert!(rw.contains(&tmp.join(".local/share/icons")));
        assert!(ro_data.contains(&tmp.join(".bashrc")));
        assert!(!rw.contains(&tmp.join(".bashrc")));
        assert!(!rw.contains(&tmp.join(".ssh")));
        assert!(!rw.contains(&tmp.join(".aws")));
        assert!(!rw.contains(&tmp.join(".config/autostart")));
        assert!(!rw.contains(&tmp.join(".local/bin")));
        assert!(!rw.contains(&tmp.join(".local/share/keyrings")));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
