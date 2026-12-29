//! Proactive Zero-Day "Vault Shield" — Unprivileged Kernel App Isolation (Linux Landlock + macOS Seatbelt).
//!
//! Protects desktop apps AND developer/AI-agent workflows against unknown 0-day RCEs and
//! supply-chain credential theft with zero root privileges and zero runtime CPU overhead:
//! - **Linux Landlock**: allow-lists normal OS & `$HOME` usage while physically omitting
//!   26+ Credential Vault & Persistence paths (plus user-configured custom vault paths) and
//!   optional `dev-agent` profile for `npm`/`pip`/`cargo`/AI coding tools. Discovers all
//!   installed `.desktop` apps across system, Snap, and Flatpak directories.
//! - **macOS Seatbelt**: generates and executes `sandbox-exec -f` SBPL profiles blocking
//!   `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/Library/Keychains`, `~/Library/LaunchAgents`, and
//!   custom deny folders, plus `/Applications/*.app` discovery.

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

/// Additional browser credential/profile dirs denied under `dev-agent` profile.
pub const DEV_AGENT_BROWSER_DENY: &[&str] = &[
    ".mozilla",
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/vivaldi",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Firefox",
    "Library/Safari",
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

/// Priority desktop apps shown at the top of Vault Shield in `scour-desktop`.
pub const KNOWN_SHIELD_APPS: &[(&str, &str, &str, &[&str])] = &[
    ("firefox", "Firefox", "Web browser", &["firefox.desktop", "firefox_firefox.desktop", "org.mozilla.firefox.desktop"]),
    ("chromium", "Chromium / Chrome", "Web browser", &["chromium.desktop", "chromium-browser.desktop", "google-chrome.desktop", "com.google.Chrome.desktop"]),
    ("brave", "Brave Browser", "Web browser", &["brave-browser.desktop", "com.brave.Browser.desktop"]),
    ("evince", "Document Viewer (Evince)", "PDF reader", &["org.gnome.Evince.desktop", "evince.desktop", "org.gnome.Papers.desktop"]),
    ("okular", "Okular", "PDF reader", &["org.kde.okular.desktop"]),
    ("vlc", "VLC Media Player", "Media player", &["vlc.desktop", "org.videolan.VLC.desktop"]),
    ("mpv", "mpv Media Player", "Media player", &["mpv.desktop", "io.mpv.Mpv.desktop"]),
    ("discord", "Discord", "Chat client", &["discord.desktop", "com.discordapp.Discord.desktop"]),
    ("slack", "Slack", "Chat client", &["slack.desktop", "com.slack.Slack.desktop"]),
    ("telegram", "Telegram Desktop", "Chat client", &["org.telegram.desktop.desktop", "telegramdesktop.desktop"]),
    ("thunderbird", "Thunderbird", "Email client", &["thunderbird.desktop", "org.mozilla.Thunderbird.desktop"]),
    ("libreoffice", "LibreOffice Writer", "Office suite", &["libreoffice-writer.desktop", "libreoffice-startcenter.desktop", "org.libreoffice.LibreOffice.writer.desktop"]),
    ("vscode", "Visual Studio Code", "Developer IDE", &["code.desktop", "com.visualstudio.code.desktop"]),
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
    pub source: String, // "system" | "flatpak" | "snap" | "macos"
}

#[derive(Clone, Debug)]
pub struct ShieldInventory {
    pub landlock_abi: i32,
    pub backend: String,
    pub supported: bool,
    pub vault_rules: usize,
    pub custom_deny: Vec<String>,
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
                    "{{\"id\":{},\"name\":{},\"category\":{},\"desktop_id\":{},\"exec\":{},\"shielded\":{},\"source\":{}}}",
                    q(&a.id),
                    q(&a.name),
                    q(&a.category),
                    q(&a.desktop_id),
                    q(&a.exec_preview),
                    a.shielded,
                    q(&a.source),
                )
            })
            .collect();
        let custom = self.custom_deny.iter().map(|s| q(s)).collect::<Vec<_>>().join(",");
        format!(
            "{{\"landlock_abi\":{},\"backend\":{},\"supported\":{},\"vault_rules\":{},\"custom_deny\":[{custom}],\"apps\":[{}]}}",
            self.landlock_abi,
            q(&self.backend),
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
/// usage while omitting every Vault & Persistence entry + optional custom/dev-agent denials).
pub fn compute_vault_allowlists(home: &Path, extra_deny: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>) {
    let mut ro_exec = Vec::new();
    let mut ro_data = Vec::new();
    let mut rw_paths = Vec::new();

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
    let extra_set: HashSet<PathBuf> = extra_deny
        .iter()
        .map(|p| expand_tilde(p, home))
        .collect();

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

fn expand_tilde(p: &Path, home: &Path) -> PathBuf {
    if let Some(s) = p.to_str() {
        if let Some(rest) = s.strip_prefix("~/") {
            return home.join(rest);
        }
    }
    p.to_path_buf()
}

/// Apply Vault Shield isolation (`vault` | `browser` | `viewer` | `dev-agent` | `strict`) and exec `cmd`.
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
    if !matches!(prof.as_str(), "vault" | "browser" | "viewer" | "dev" | "dev-agent" | "strict") {
        return crate::posture::confine_and_exec(&prof, cmd);
    }
    if prof == "strict" {
        return crate::posture::confine_and_exec("strict", cmd);
    }

    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let mut denies = extra_deny.to_vec();
    if prof == "dev-agent" || prof == "dev" {
        // Protect browser cookies & saved passwords from untrusted npm/pip/cargo/AI coding agents
        for rel in DEV_AGENT_BROWSER_DENY {
            denies.push(home.join(rel));
        }
    }
    let (ro_exec_own, ro_data_own, rw_own) = compute_vault_allowlists(&home, &denies);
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

#[cfg(target_os = "macos")]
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
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let prof = profile.to_ascii_lowercase();
    let mut denies: Vec<PathBuf> = extra_deny.iter().map(|p| expand_tilde(p, &home)).collect();
    if prof == "dev-agent" || prof == "dev" {
        for rel in DEV_AGENT_BROWSER_DENY {
            denies.push(home.join(rel));
        }
    }
    let net_block = block_net || prof == "viewer" || prof == "strict";
    let sbpl = crate::sandbox::generate_macos_sbpl(&home, &denies, net_block);
    let sb_path = std::env::temp_dir().join(format!("scour-shield-{}.sb", std::process::id()));
    std::fs::write(&sb_path, sbpl)?;
    let err = Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(&sb_path)
        .args(cmd)
        .exec();
    Err(err).with_context(|| format!("sandbox-exec {}", cmd[0]))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn shield_and_exec(
    _profile: &str,
    _extra_deny: &[PathBuf],
    _block_net: bool,
    _cmd: &[String],
) -> Result<()> {
    bail!("scour shield requires Linux Landlock or macOS Seatbelt")
}

#[cfg(not(target_os = "macos"))]
fn desktop_search_dirs(home: Option<&PathBuf>) -> Vec<(PathBuf, &'static str)> {
    let mut dirs = vec![
        (PathBuf::from("/usr/share/applications"), "system"),
        (PathBuf::from("/usr/local/share/applications"), "system"),
        (PathBuf::from("/var/lib/snapd/desktop/applications"), "snap"),
        (PathBuf::from("/var/lib/flatpak/exports/share/applications"), "flatpak"),
    ];
    if let Some(h) = home {
        dirs.push((h.join(".local/share/flatpak/exports/share/applications"), "flatpak"));
    }
    dirs
}

/// Discover installed desktop applications eligible for one-click Vault Shield protection.
pub fn list_shield_apps() -> ShieldInventory {
    list_shield_apps_with_custom(&[])
}

pub fn list_shield_apps_with_custom(custom_deny: &[String]) -> ShieldInventory {
    let base_rules = HOME_VAULT_DENY.len()
        + CONFIG_VAULT_DENY.len()
        + LOCAL_VAULT_DENY.len()
        + LOCAL_SHARE_VAULT_DENY.len()
        + custom_deny.len();

    #[cfg(target_os = "macos")]
    {
        let mut apps = Vec::new();
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let shield_dir = home.as_ref().map(|h| h.join("Library/Application Support/scour/shielded"));
        let mut roots = vec![PathBuf::from("/Applications")];
        if let Some(h) = &home {
            roots.push(h.join("Applications"));
        }
        for root in roots {
            if let Ok(rd) = std::fs::read_dir(&root) {
                for ent in rd.flatten().take(48) {
                    let p = ent.path();
                    if p.extension().and_then(|e| e.to_str()) == Some("app") {
                        let name = p.file_stem().and_then(|s| s.to_str()).unwrap_or("App").to_string();
                        let id = name.to_ascii_lowercase().replace(' ', "-");
                        let shielded = shield_dir
                            .as_ref()
                            .is_some_and(|d| d.join(format!("{id}.command")).is_file());
                        apps.push(ShieldAppStatus {
                            id,
                            name: name.clone(),
                            category: "macOS App".into(),
                            desktop_id: p.display().to_string(),
                            exec_preview: format!("open -a \"{}\"", p.display()),
                            shielded,
                            source: "macos".into(),
                        });
                    }
                }
            }
        }
        apps.sort_by(|a, b| a.name.cmp(&b.name));
        return ShieldInventory {
            landlock_abi: 0,
            backend: "macos-seatbelt".into(),
            supported: Path::new("/usr/bin/sandbox-exec").exists(),
            vault_rules: base_rules,
            custom_deny: custom_deny.to_vec(),
            apps,
        };
    }

    #[cfg(not(target_os = "macos"))]
    {
        let abi = landlock_abi();
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let user_apps_dir = home.as_ref().map(|h| h.join(".local/share/applications"));
        let sys_dirs = desktop_search_dirs(home.as_ref());

        let mut apps = Vec::new();
        let mut seen_desktop_ids: HashSet<String> = HashSet::new();

        // 1. Priority known high-risk desktop apps first
        for &(id, name, category, desktop_candidates) in KNOWN_SHIELD_APPS {
            let mut found: Option<(String, PathBuf, &'static str)> = None;
            for cand in desktop_candidates {
                for (dir, src) in &sys_dirs {
                    let p = dir.join(cand);
                    if p.is_file() {
                        found = Some(((*cand).to_string(), p, *src));
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            let Some((desktop_id, sys_path, source)) = found else { continue };
            seen_desktop_ids.insert(desktop_id.clone());
            let user_override = user_apps_dir.as_ref().map(|d| d.join(&desktop_id));
            let shielded = user_override
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .is_some_and(|s| s.contains(SHIELD_MARKER));
            let exec_preview = extract_desktop_field(&sys_path, "Exec=").unwrap_or_default();
            apps.push(ShieldAppStatus {
                id: id.to_string(),
                name: name.to_string(),
                category: category.to_string(),
                desktop_id,
                exec_preview,
                shielded,
                source: source.into(),
            });
        }

        // 2. Discover additional installed GUI apps (including Flatpak & Snap!) up to 64 total
        for (dir, source) in &sys_dirs {
            let Ok(rd) = std::fs::read_dir(dir) else { continue };
            for ent in rd.flatten() {
                if apps.len() >= 64 {
                    break;
                }
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) != Some("desktop") {
                    continue;
                }
                let Some(fname) = p.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()) else {
                    continue;
                };
                if seen_desktop_ids.contains(&fname) || fname.contains("scour") {
                    continue;
                }
                let Ok(txt) = std::fs::read_to_string(&p) else { continue };
                if txt.contains("NoDisplay=true") || txt.contains("Hidden=true") || !txt.contains("Exec=") {
                    continue;
                }
                let Some(name) = extract_field_from_str(&txt, "Name=") else { continue };
                let exec_preview = extract_field_from_str(&txt, "Exec=").unwrap_or_default();
                let category = infer_category(&txt);
                let user_override = user_apps_dir.as_ref().map(|d| d.join(&fname));
                let shielded = user_override
                    .as_ref()
                    .and_then(|up| std::fs::read_to_string(up).ok())
                    .is_some_and(|s| s.contains(SHIELD_MARKER));
                seen_desktop_ids.insert(fname.clone());
                let id = fname.trim_end_matches(".desktop").to_string();
                apps.push(ShieldAppStatus {
                    id,
                    name,
                    category,
                    desktop_id: fname,
                    exec_preview,
                    shielded,
                    source: (*source).into(),
                });
            }
        }

        ShieldInventory {
            landlock_abi: abi,
            backend: if abi > 0 { format!("landlock-v{abi}") } else { "unavailable".into() },
            supported: abi > 0,
            vault_rules: base_rules,
            custom_deny: custom_deny.to_vec(),
            apps,
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn extract_desktop_field(path: &Path, prefix: &str) -> Option<String> {
    let txt = std::fs::read_to_string(path).ok()?;
    extract_field_from_str(&txt, prefix)
}

#[cfg(not(target_os = "macos"))]
fn extract_field_from_str(txt: &str, prefix: &str) -> Option<String> {
    let mut in_main = false;
    for line in txt.lines() {
        let trim = line.trim();
        if trim.starts_with('[') {
            in_main = trim == "[Desktop Entry]";
            continue;
        }
        if in_main
            && let Some(val) = line.strip_prefix(prefix)
        {
            let v = val.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

#[cfg(not(target_os = "macos"))]
fn infer_category(txt: &str) -> String {
    let cats = extract_field_from_str(txt, "Categories=").unwrap_or_default();
    let cl = cats.to_ascii_lowercase();
    if cl.contains("webbrowser") {
        "Web browser".into()
    } else if cl.contains("office") || cl.contains("viewer") {
        "Document / Office".into()
    } else if cl.contains("audiovideo") || cl.contains("player") {
        "Media".into()
    } else if cl.contains("development") || cl.contains("ide") {
        "Development".into()
    } else if cl.contains("network") || cl.contains("chat") {
        "Network / Chat".into()
    } else {
        "Desktop App".into()
    }
}

/// Enable or disable Vault Shield `.desktop` override for any discovered app (`id` or `desktop_id`).
pub fn set_app_shield(app_id: &str, enable: bool, scour_bin: Option<&Path>) -> Result<ShieldAppStatus> {
    set_app_shield_with_deny(app_id, enable, scour_bin, &[])
}

pub fn set_app_shield_with_deny(
    app_id: &str,
    enable: bool,
    scour_bin: Option<&Path>,
    custom_deny: &[String],
) -> Result<ShieldAppStatus> {
    let inv = list_shield_apps_with_custom(custom_deny);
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

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        let shield_dir = home.join("Library/Application Support/scour/shielded");
        let wrapper = shield_dir.join(format!("{}.command", app.id));
        if !enable {
            if wrapper.is_file() {
                let _ = std::fs::remove_file(&wrapper);
            }
            return Ok(ShieldAppStatus { shielded: false, ..app });
        }
        std::fs::create_dir_all(&shield_dir)?;
        let scour_exe = scour_bin
            .map(|p| p.display().to_string())
            .or_else(|| std::env::current_exe().ok().map(|p| p.display().to_string()))
            .unwrap_or_else(|| "scour".to_string());
        let mut deny_flags = String::new();
        for d in custom_deny {
            let safe = d.trim();
            if !safe.is_empty() && !safe.contains('\n') && !safe.contains('\r') {
                deny_flags.push_str(&format!(" --deny \"{}\"", safe.replace('"', "")));
            }
        }
        let app_esc = app.desktop_id.replace('"', "\\\"");
        let script = format!(
            "#!/bin/sh\n{SHIELD_MARKER}\nexec \"{}\" shield --profile vault{deny_flags} -- /usr/bin/open -W -a \"{app_esc}\" \"$@\"\n",
            scour_exe.replace('"', "\\\"")
        );
        std::fs::write(&wrapper, script)?;
        let _ = std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755));
        return Ok(ShieldAppStatus { shielded: true, ..app });
    }

    #[cfg(not(target_os = "macos"))]
    {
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

    let sys_dirs = desktop_search_dirs(Some(&home));
    let sys_file = sys_dirs
        .iter()
        .map(|(d, _)| d.join(&app.desktop_id))
        .find(|p| p.is_file())
        .ok_or_else(|| anyhow::anyhow!("system desktop file {} missing", app.desktop_id))?;
    let original = std::fs::read_to_string(&sys_file)?;

    let scour_exe = scour_bin
        .map(|p| p.display().to_string())
        .or_else(|| std::env::current_exe().ok().map(|p| p.display().to_string()))
        .unwrap_or_else(|| "scour".to_string());
    let profile = if app.category == "PDF reader" || app.category == "Media player" {
        "viewer"
    } else if app.category.contains("Dev") {
        "dev-agent"
    } else {
        "vault"
    };

    let mut deny_flags = String::new();
    for d in custom_deny {
        let safe = d.trim();
        if !safe.is_empty() && !safe.contains('\n') && !safe.contains('\r') {
            deny_flags.push_str(&format!(" --deny \"{}\"", safe.replace('"', "")));
        }
    }

    let mut out = String::with_capacity(original.len() + 192);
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
                out.push_str(&format!("Exec={scour_exe} shield --profile {profile}{deny_flags} -- {cmd_trim}\n"));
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_allowlists_omit_credentials_persistence_and_custom_deny() {
        let tmp = std::env::temp_dir().join(format!("scour-shield-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join(".ssh")).unwrap();
        std::fs::create_dir_all(tmp.join(".aws")).unwrap();
        std::fs::create_dir_all(tmp.join("Downloads")).unwrap();
        std::fs::create_dir_all(tmp.join("PrivateTaxes")).unwrap();
        std::fs::create_dir_all(tmp.join(".config/autostart")).unwrap();
        std::fs::create_dir_all(tmp.join(".config/firefox")).unwrap();
        std::fs::create_dir_all(tmp.join(".local/bin")).unwrap();
        std::fs::create_dir_all(tmp.join(".local/share/keyrings")).unwrap();
        std::fs::create_dir_all(tmp.join(".local/share/icons")).unwrap();
        std::fs::write(tmp.join(".bashrc"), "export PATH=$PATH").unwrap();

        let (_ro_exec, ro_data, rw) = compute_vault_allowlists(&tmp, &[PathBuf::from("~/PrivateTaxes")]);
        assert!(rw.contains(&tmp.join("Downloads")));
        assert!(rw.contains(&tmp.join(".config/firefox")));
        assert!(rw.contains(&tmp.join(".local/share/icons")));
        assert!(!rw.contains(&tmp.join("PrivateTaxes")), "custom tilde deny must be omitted");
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
