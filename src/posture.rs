//! Layer 6: Proactive Zero-Day Anticipation — Attack-Surface & OSV/CVE Posture Auditor,
//! Real Kernel Landlock Virtual Patching (`scour confine`), and Supply-Chain Script Guard.

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(feature = "endpoint")]
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct CveFinding {
    pub package: String,
    pub version: String,
    pub vuln_ids: Vec<String>,
    pub patch_cmd: String,
}

#[derive(Clone, Debug)]
pub struct HygieneIssue {
    pub severity: String, // "high" | "medium" | "low"
    pub title: String,
    pub detail: String,
    pub remediation: String,
}

#[derive(Clone, Debug)]
pub struct PostureReport {
    pub scanned_packages: usize,
    pub vulnerable_packages: Vec<CveFinding>,
    pub listening_ports: Vec<String>,
    pub hygiene_issues: Vec<HygieneIssue>,
    pub virtual_patches: Vec<String>,
    pub osv_checked: bool,
    pub timestamp: u64,
}

impl PostureReport {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let vulns = self
            .vulnerable_packages
            .iter()
            .map(|v| {
                let ids = v.vuln_ids.iter().map(|i| q(i)).collect::<Vec<_>>().join(",");
                format!(
                    "{{\"package\":{},\"version\":{},\"vuln_ids\":[{ids}],\"patch_cmd\":{}}}",
                    q(&v.package),
                    q(&v.version),
                    q(&v.patch_cmd)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let ports = self.listening_ports.iter().map(|p| q(p)).collect::<Vec<_>>().join(",");
        let issues = self
            .hygiene_issues
            .iter()
            .map(|h| {
                format!(
                    "{{\"severity\":{},\"title\":{},\"detail\":{},\"remediation\":{}}}",
                    q(&h.severity),
                    q(&h.title),
                    q(&h.detail),
                    q(&h.remediation)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let vps = self.virtual_patches.iter().map(|p| q(p)).collect::<Vec<_>>().join(",");
        format!(
            "{{\"scanned_packages\":{},\"vulnerable_count\":{},\"vulnerable_packages\":[{vulns}],\"listening_ports\":[{ports}],\"hygiene_issues\":[{issues}],\"virtual_patches\":[{vps}],\"osv_checked\":{},\"timestamp\":{}}}",
            self.scanned_packages,
            self.vulnerable_packages.len(),
            self.osv_checked,
            self.timestamp,
        )
    }
}

/// High-risk / internet-exposed packages prioritized for fast OSV.dev batch CVE checks.
#[cfg(feature = "endpoint")]
const PRIORITY_PACKAGES: &[&str] = &[
    "openssl", "libssl3t64", "libssl3", "openssh-server", "openssh-client", "curl", "libcurl4t64",
    "sudo", "bash", "xz-utils", "liblzma5", "zlib1g", "libc6", "git", "python3", "nodejs",
    "firefox", "chromium", "libxml2", "libpng16-16t64", "libwebp7", "poppler-utils", "ghostscript",
    "ffmpeg", "imagemagick", "sqlite3", "nginx", "apache2", "docker.io", "containerd", "runc",
    "systemd", "dbus", "polkitd", "gnutls-bin", "libgnutls30t64", "gnupg", "tar", "unzip",
];

/// Audit local system attack surface, hygiene, and optionally query OSV.dev for known CVEs.
pub fn audit_posture(query_osv: bool) -> PostureReport {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let (pkgs, pkg_eco) = collect_system_packages();
    let scanned_packages = pkgs.len();

    let (vulnerable_packages, osv_checked) = if query_osv && !pkgs.is_empty() {
        match query_osv_batch(&pkgs, pkg_eco) {
            Ok(v) => (v, true),
            Err(_) => (Vec::new(), false),
        }
    } else {
        (Vec::new(), false)
    };

    let listening_ports = collect_listening_ports();
    let hygiene_issues = audit_local_hygiene();
    let virtual_patches = recommend_virtual_patches(&pkgs);

    PostureReport {
        scanned_packages,
        vulnerable_packages,
        listening_ports,
        hygiene_issues,
        virtual_patches,
        osv_checked,
        timestamp: ts,
    }
}

fn collect_system_packages() -> (Vec<(String, String)>, &'static str) {
    // 1. Debian / Ubuntu (dpkg-query)
    if let Ok(out) = Command::new("dpkg-query")
        .args(["-W", "-f=${Package}\t${Version}\n"])
        .output()
        && out.status.success()
    {
        let pkgs: Vec<(String, String)> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let (pkg, ver) = l.split_once('\t')?;
                Some((pkg.trim().to_string(), ver.trim().to_string()))
            })
            .collect();
        if !pkgs.is_empty() {
            return (pkgs, detect_debian_or_ubuntu());
        }
    }
    // 2. Fedora / RHEL / Rocky / Alma / openSUSE (rpm)
    if let Ok(out) = Command::new("rpm")
        .args(["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
        .output()
        && out.status.success()
    {
        let pkgs: Vec<(String, String)> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let (pkg, ver) = l.split_once('\t')?;
                Some((pkg.trim().to_string(), ver.trim().to_string()))
            })
            .collect();
        if !pkgs.is_empty() {
            return (pkgs, "Rocky Linux");
        }
    }
    // 3. Arch Linux (pacman)
    if let Ok(out) = Command::new("pacman").args(["-Q"]).output()
        && out.status.success()
    {
        let pkgs: Vec<(String, String)> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let (pkg, ver) = l.split_once(' ')?;
                Some((pkg.trim().to_string(), ver.trim().to_string()))
            })
            .collect();
        if !pkgs.is_empty() {
            return (pkgs, "Arch Linux");
        }
    }
    // 4. Alpine (apk)
    if let Ok(out) = Command::new("apk").args(["info", "-v"]).output()
        && out.status.success()
    {
        let pkgs: Vec<(String, String)> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let idx = l.rfind('-')?;
                let prev = l[..idx].rfind('-')?;
                Some((l[..prev].to_string(), l[prev + 1..].to_string()))
            })
            .collect();
        if !pkgs.is_empty() {
            return (pkgs, "Alpine");
        }
    }
    // 5. macOS Homebrew
    if let Ok(out) = Command::new("brew").args(["list", "--versions"]).output()
        && out.status.success()
    {
        let pkgs: Vec<(String, String)> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                Some((it.next()?.to_string(), it.next()?.to_string()))
            })
            .collect();
        if !pkgs.is_empty() {
            return (pkgs, "Homebrew");
        }
    }
    (Vec::new(), "Ubuntu")
}

fn detect_debian_or_ubuntu() -> &'static str {
    if let Ok(osr) = std::fs::read_to_string("/etc/os-release") {
        let low = osr.to_ascii_lowercase();
        if low.contains("id=debian") && !low.contains("ubuntu") {
            return "Debian";
        }
    }
    "Ubuntu"
}

#[cfg(feature = "endpoint")]
fn query_osv_batch(pkgs: &[(String, String)], eco: &str) -> Result<Vec<CveFinding>> {
    let selected: Vec<&(String, String)> = pkgs
        .iter()
        .filter(|(name, _)| PRIORITY_PACKAGES.iter().any(|p| name == p))
        .take(64)
        .collect();
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    let items: Vec<(String, String, String)> = selected
        .iter()
        .map(|(n, v)| (n.clone(), v.clone(), eco.to_string()))
        .collect();
    query_osv_generic(&items)
}

#[cfg(feature = "endpoint")]
fn query_osv_generic(items: &[(String, String, String)]) -> Result<Vec<CveFinding>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let mut body = String::from("{\"queries\":[");
    for (i, (name, ver, eco)) in items.iter().enumerate() {
        if i > 0 {
            body.push(',');
        }
        body.push_str(&format!(
            "{{\"version\":{},\"package\":{{\"name\":{},\"ecosystem\":{}}}}}",
            crate::http::json_escape(ver),
            crate::http::json_escape(name),
            crate::http::json_escape(eco),
        ));
    }
    body.push_str("]}");

    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(12)))
        .http_status_as_error(false)
        .build()
        .into();
    let mut resp = agent
        .post("https://api.osv.dev/v1/querybatch")
        .header("Content-Type", "application/json")
        .send(body.as_bytes())
        .context("POST api.osv.dev/v1/querybatch")?;
    if resp.status().as_u16() != 200 {
        bail!("OSV API returned HTTP {}", resp.status().as_u16());
    }
    let text = resp.body_mut().read_to_string().unwrap_or_default();

    let mut findings = Vec::new();
    let Some(pos) = text.find("\"results\"") else {
        return Ok(findings);
    };
    let rest = &text[pos..];
    let Some(arr_start) = rest.find('[') else {
        return Ok(findings);
    };
    let bytes = rest.as_bytes();
    let mut i = arr_start + 1;
    let mut idx = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut obj_start = None;

    while i < bytes.len() && idx < items.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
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
                    if depth == 0 {
                        if let Some(st) = obj_start.take() {
                            let obj = &rest[st..=i];
                            let ids = extract_osv_ids(obj);
                            if !ids.is_empty() {
                                let (pkg, ver, eco) = &items[idx];
                                let patch_cmd = match eco.as_str() {
                                    "crates.io" => format!("cargo update -p {pkg}"),
                                    "npm" => format!("npm update {pkg}"),
                                    "PyPI" => format!("pip install --upgrade {pkg}"),
                                    "Go" => format!("go get -u {pkg}"),
                                    "Homebrew" => format!("brew upgrade {pkg}"),
                                    "Arch Linux" => format!("sudo pacman -Syu {pkg}"),
                                    "Alpine" => format!("sudo apk upgrade {pkg}"),
                                    "Rocky Linux" => format!("sudo dnf upgrade -y {pkg}"),
                                    _ => format!("sudo apt-get update && sudo apt-get install --only-upgrade -y {pkg}"),
                                };
                                findings.push(CveFinding {
                                    package: pkg.clone(),
                                    version: ver.clone(),
                                    vuln_ids: ids,
                                    patch_cmd,
                                });
                            }
                            idx += 1;
                        }
                    }
                }
                b']' if depth == 0 => break,
                _ => {}
            }
        }
        i += 1;
    }

    Ok(findings)
}

#[cfg(not(feature = "endpoint"))]
fn query_osv_batch(_pkgs: &[(String, String)], _eco: &str) -> Result<Vec<CveFinding>> {
    Ok(Vec::new())
}

#[cfg(not(feature = "endpoint"))]
fn query_osv_generic(_items: &[(String, String, String)]) -> Result<Vec<CveFinding>> {
    Ok(Vec::new())
}

#[cfg(feature = "endpoint")]
fn extract_osv_ids(obj: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = obj;
    while let Some(pos) = rest.find("\"id\"") {
        rest = &rest[pos + 4..];
        let trimmed = rest.trim_start();
        let Some(after_colon) = trimmed.strip_prefix(':') else {
            continue;
        };
        let after_q = after_colon.trim_start();
        let Some(after_open) = after_q.strip_prefix('"') else {
            continue;
        };
        if let Some(end) = after_open.find('"') {
            let id = &after_open[..end];
            if !id.is_empty() && out.len() < 12 && !out.iter().any(|x| x == id) {
                out.push(id.to_string());
            }
            rest = &after_open[end + 1..];
        }
    }
    out
}

fn collect_listening_ports() -> Vec<String> {
    let mut out = Vec::new();
    for (file, proto) in [("/proc/net/tcp", "tcp4"), ("/proc/net/tcp6", "tcp6")] {
        let Ok(txt) = std::fs::read_to_string(file) else {
            continue;
        };
        for line in txt.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 4 || cols[3] != "0A" {
                // 0A = TCP_LISTEN
                continue;
            }
            if let Some((ip_hex, port_hex)) = cols[1].split_once(':')
                && let Ok(port) = u16::from_str_radix(port_hex, 16)
            {
                let bind = if ip_hex == "00000000" || ip_hex == "00000000000000000000000000000000" {
                    "0.0.0.0"
                } else if ip_hex == "0100007F" || ip_hex.ends_with("01000000") {
                    "127.0.0.1"
                } else {
                    ip_hex
                };
                let entry = format!("{proto} {bind}:{port}");
                if !out.contains(&entry) && out.len() < 32 {
                    out.push(entry);
                }
            }
        }
    }
    out
}

fn audit_local_hygiene() -> Vec<HygieneIssue> {
    let mut issues = Vec::new();

    // 1. Check /etc/ld.so.preload (classic Linux rootkit persistence!)
    if let Ok(txt) = std::fs::read_to_string("/etc/ld.so.preload")
        && !txt.trim().is_empty()
    {
        issues.push(HygieneIssue {
            severity: "high".into(),
            title: "/etc/ld.so.preload is non-empty".into(),
            detail: format!("Active preloaded libraries: {}", txt.trim()),
            remediation: "Inspect /etc/ld.so.preload and remove any unrecognized shared libraries.".into(),
        });
    }

    // 2. Check ~/.ssh permissions and world-writable autostart/local-bin directories
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        use std::os::unix::fs::PermissionsExt;
        for (rel, label) in [
            (".config/autostart", "Autostart directory"),
            (".local/bin", "User PATH bin directory"),
            (".ssh", "SSH key directory"),
        ] {
            let p = home.join(rel);
            if let Ok(md) = std::fs::metadata(&p) {
                let mode = md.permissions().mode() & 0o777;
                if mode & 0o002 != 0 {
                    issues.push(HygieneIssue {
                        severity: "high".into(),
                        title: format!("{label} is world-writable ({mode:03o})"),
                        detail: format!("{} allows any local user/process to inject persistence.", p.display()),
                        remediation: format!("chmod 0700 {}", p.display()),
                    });
                }
            }
        }

        // 3. Check user systemd services missing NoNewPrivileges=yes
        let sd_dir = home.join(".config/systemd/user");
        if let Ok(rd) = std::fs::read_dir(&sd_dir) {
            for ent in rd.flatten().take(32) {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("service")
                    && let Ok(txt) = std::fs::read_to_string(&p)
                    && !txt.contains("NoNewPrivileges=yes")
                {
                    issues.push(HygieneIssue {
                        severity: "low".into(),
                        title: format!(
                            "User service {} lacks NoNewPrivileges=yes",
                            p.file_name().unwrap_or_default().to_string_lossy()
                        ),
                        detail: "Adding NoNewPrivileges=yes prevents setuid privilege escalation if compromised.".into(),
                        remediation: "Apply Scour systemd virtual-patch drop-in.".into(),
                    });
                }
            }
        }
    }

    issues
}

fn recommend_virtual_patches(pkgs: &[(String, String)]) -> Vec<String> {
    let mut recs = Vec::new();
    let has = |p: &str| pkgs.iter().any(|(n, _)| n == p);
    if has("evince") || has("okular") || has("poppler-utils") {
        recs.push("scour confine --profile reader -- evince <file.pdf>  (blocks ~/.ssh, ~/.aws, autostart & network)".into());
    }
    if has("vlc") || has("mpv") || has("ffmpeg") {
        recs.push("scour confine --profile media -- mpv <file>  (blocks credentials, persistence & network)".into());
    }
    if has("firefox") || has("chromium") || has("google-chrome-stable") {
        recs.push("scour confine --profile browser -- firefox  (isolates browser from ~/.ssh, ~/.aws, ~/.gnupg)".into());
    }
    recs.push("scour confine --profile builder -- npm install  (blocks build hooks from reading ~/.ssh, ~/.aws, browser cookies)".into());
    recs
}

/// Real live Linux kernel Landlock Virtual Patching wrapper (`scour confine --profile P -- CMD...`).
/// Applies strict Landlock rules directly to the current process before `execvp(CMD)`, making
/// credential theft & persistence physically impossible even under an arbitrary zero-day RCE.
#[cfg(target_os = "linux")]
pub fn confine_and_exec(profile: &str, cmd: &[String]) -> Result<()> {
    use std::os::unix::process::CommandExt;

    if cmd.is_empty() {
        bail!("scour confine requires a command after `--`");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/tmp"));

    let exec_owned = vec![
        PathBuf::from("/usr"),
        PathBuf::from("/lib"),
        PathBuf::from("/lib64"),
        PathBuf::from("/bin"),
        PathBuf::from("/etc"),
    ];
    let (block_net, ro_data_owned, rw_owned): (bool, Vec<PathBuf>, Vec<PathBuf>) =
        match profile.to_ascii_lowercase().as_str() {
            "reader" | "media" => (
                true,
                vec![home.join("Downloads"), home.join("Documents"), cwd.clone()],
                vec![PathBuf::from("/tmp")],
            ),
            "builder" => (false, vec![], vec![cwd.clone(), PathBuf::from("/tmp")]),
            "browser" => (
                false,
                vec![PathBuf::from("/dev"), PathBuf::from("/proc")],
                vec![
                    home.join("Downloads"),
                    home.join(".cache"),
                    home.join(".mozilla"),
                    home.join(".config/chromium"),
                    PathBuf::from("/tmp"),
                ],
            ),
            "strict" => (true, vec![cwd.clone()], vec![]),
            other => bail!(
                "unknown confine profile {other:?}: use reader, media, browser, builder, or strict"
            ),
        };

    let ro_exec: Vec<&Path> = exec_owned.iter().filter(|p| p.exists()).map(|p| p.as_path()).collect();
    let ro_data: Vec<&Path> = ro_data_owned.iter().filter(|p| p.exists()).map(|p| p.as_path()).collect();
    let rw: Vec<&Path> = rw_owned.iter().filter(|p| p.exists()).map(|p| p.as_path()).collect();

    let sb = crate::sandbox::apply_confined(&ro_exec, &ro_data, &rw, block_net)?;
    eprintln!(
        "scour confine: profile={profile} landlock=v{} fs={} no-net={} exec={}",
        sb.abi, sb.fs_restricted, sb.net_restricted, cmd[0]
    );
    let err = Command::new(&cmd[0]).args(&cmd[1..]).exec();
    Err(err).with_context(|| format!("exec {}", cmd[0]))
}

#[cfg(target_os = "macos")]
pub fn confine_and_exec(profile: &str, cmd: &[String]) -> Result<()> {
    use std::os::unix::process::CommandExt;
    if cmd.is_empty() {
        bail!("scour confine requires a command after `--`");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    let block_net = profile != "net-client";
    let sbpl = crate::sandbox::generate_macos_sbpl(&home, &[], block_net);
    let sb_path = std::env::temp_dir().join(format!("scour-confine-{}.sb", std::process::id()));
    std::fs::write(&sb_path, sbpl)?;
    let err = Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(&sb_path)
        .args(cmd)
        .exec();
    Err(err).with_context(|| format!("sandbox-exec {}", cmd[0]))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn confine_and_exec(_profile: &str, _cmd: &[String]) -> Result<()> {
    bail!("virtual patching (`scour confine`) requires Linux Landlock or macOS Seatbelt")
}

/// Generate a ready-to-apply systemd hardening drop-in for virtual patching user services.
pub fn generate_systemd_dropin(service_name: &str, allow_network: bool) -> String {
    let af = if allow_network {
        "AF_UNIX AF_INET AF_INET6"
    } else {
        "AF_UNIX"
    };
    format!(
        "# Scour Virtual Patch drop-in for {service_name}\n\
         # Install to: ~/.config/systemd/user/{service_name}.d/10-scour-hardening.conf\n\
         [Service]\n\
         NoNewPrivileges=yes\n\
         RestrictAddressFamilies={af}\n\
         RestrictSUIDSGID=yes\n\
         RestrictRealtime=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         SystemCallArchitectures=native\n\
         UMask=0077\n"
    )
}

/// Apply a systemd user hardening drop-in cleanly and reload `systemd --user`.
pub fn apply_systemd_dropin(service_name: &str, allow_network: bool) -> Result<PathBuf> {
    let clean = service_name.trim();
    if clean.is_empty()
        || clean.contains('/')
        || clean.contains("..")
        || !clean.ends_with(".service")
    {
        bail!("invalid systemd user service name {service_name:?} (expected e.g. foo.service)");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("HOME not set"))?;
    let drop_dir = home.join(".config/systemd/user").join(format!("{clean}.d"));
    std::fs::create_dir_all(&drop_dir)?;
    let dest = drop_dir.join("10-scour-hardening.conf");
    std::fs::write(&dest, generate_systemd_dropin(clean, allow_network))?;
    let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).status();
    Ok(dest)
}

/// Scan developer lockfiles (`Cargo.lock`, `package-lock.json`, `requirements.txt`, `go.sum`)
/// in a directory or file path against OSV.dev batch CVE API.
#[derive(Clone, Debug)]
pub struct LockfileScanReport {
    pub lockfiles_found: Vec<String>,
    pub packages_checked: usize,
    pub vulnerable: Vec<CveFinding>,
    pub osv_checked: bool,
}

impl LockfileScanReport {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let lfs = self.lockfiles_found.iter().map(|s| q(s)).collect::<Vec<_>>().join(",");
        let vulns = self
            .vulnerable
            .iter()
            .map(|v| {
                let ids = v.vuln_ids.iter().map(|i| q(i)).collect::<Vec<_>>().join(",");
                format!(
                    "{{\"package\":{},\"version\":{},\"vuln_ids\":[{ids}],\"patch_cmd\":{}}}",
                    q(&v.package),
                    q(&v.version),
                    q(&v.patch_cmd)
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"lockfiles_found\":[{lfs}],\"packages_checked\":{},\"vulnerable_count\":{},\"vulnerable\":[{vulns}],\"osv_checked\":{}}}",
            self.packages_checked,
            self.vulnerable.len(),
            self.osv_checked
        )
    }
}

pub fn scan_lockfiles(target: &Path, query_osv: bool) -> LockfileScanReport {
    let mut lockfiles = Vec::new();
    let mut deps: Vec<(String, String, String)> = Vec::new(); // (name, version, eco)

    let mut inspect_file = |p: &Path| {
        let Some(fname) = p.file_name().and_then(|n| n.to_str()) else { return };
        let Ok(txt) = std::fs::read_to_string(p) else { return };
        match fname {
            "Cargo.lock" => {
                lockfiles.push(p.display().to_string());
                let mut cur_name: Option<String> = None;
                for line in txt.lines() {
                    let t = line.trim();
                    if t == "[[package]]" {
                        cur_name = None;
                    } else if let Some(n) = t.strip_prefix("name = ") {
                        cur_name = Some(n.trim_matches('"').to_string());
                    } else if let Some(v) = t.strip_prefix("version = ")
                        && let Some(name) = cur_name.take()
                    {
                        deps.push((name, v.trim_matches('"').to_string(), "crates.io".into()));
                    }
                }
            }
            "requirements.txt" => {
                lockfiles.push(p.display().to_string());
                for line in txt.lines() {
                    let t = line.split('#').next().unwrap_or("").trim();
                    if let Some((n, v)) = t.split_once("==") {
                        deps.push((n.trim().to_string(), v.trim().to_string(), "PyPI".into()));
                    }
                }
            }
            "go.sum" => {
                lockfiles.push(p.display().to_string());
                for line in txt.lines() {
                    let mut it = line.split_whitespace();
                    let (Some(mod_name), Some(ver)) = (it.next(), it.next()) else { continue };
                    let clean_v = ver.trim_end_matches("/go.mod").trim_start_matches('v');
                    if !clean_v.is_empty() {
                        deps.push((mod_name.to_string(), clean_v.to_string(), "Go".into()));
                    }
                }
            }
            "package-lock.json" => {
                lockfiles.push(p.display().to_string());
                // Lightweight zero-dep parse of `"node_modules/pkg": { "version": "1.2.3" }`
                let mut last_pkg: Option<String> = None;
                for line in txt.lines() {
                    let t = line.trim();
                    if let Some(rest) = t.strip_prefix("\"node_modules/")
                        && let Some(end) = rest.find('"')
                    {
                        let pkg = &rest[..end];
                        let base = pkg.rsplit("node_modules/").next().unwrap_or(pkg);
                        last_pkg = Some(base.to_string());
                    } else if let Some(rest) = t.strip_prefix("\"version\": \"")
                        && let Some(end) = rest.find('"')
                        && let Some(pkg) = last_pkg.take()
                    {
                        deps.push((pkg, rest[..end].to_string(), "npm".into()));
                    }
                }
            }
            _ => {}
        }
    };

    if target.is_file() {
        inspect_file(target);
    } else if target.is_dir() {
        for name in ["Cargo.lock", "package-lock.json", "requirements.txt", "go.sum"] {
            let p = target.join(name);
            if p.is_file() {
                inspect_file(&p);
            }
        }
    }

    deps.sort();
    deps.dedup();
    let total = deps.len();
    let batch: Vec<(String, String, String)> = deps.into_iter().take(200).collect();
    let (vulnerable, osv_checked) = if query_osv && !batch.is_empty() {
        match query_osv_generic(&batch) {
            Ok(v) => (v, true),
            Err(_) => (Vec::new(), false),
        }
    } else {
        (Vec::new(), false)
    };

    LockfileScanReport {
        lockfiles_found: lockfiles,
        packages_checked: total,
        vulnerable,
        osv_checked,
    }
}

/// Persistence Inventory entry (cron, systemd, autostart, LaunchAgents, SSH keys, shell hooks, browser extensions).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PersistenceEntry {
    pub category: String,
    pub path: String,
    pub summary: String,
    pub fingerprint: String,
    pub suspicious: bool,
}

impl PersistenceEntry {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        format!(
            "{{\"category\":{},\"path\":{},\"summary\":{},\"fingerprint\":{},\"suspicious\":{}}}",
            q(&self.category),
            q(&self.path),
            q(&self.summary),
            q(&self.fingerprint),
            self.suspicious
        )
    }
}

#[derive(Clone, Debug)]
pub struct PersistenceReport {
    pub timestamp: u64,
    pub entries: Vec<PersistenceEntry>,
    pub added_since_baseline: Vec<PersistenceEntry>,
    pub removed_count: usize,
    pub baseline_exists: bool,
}

impl PersistenceReport {
    pub fn to_json(&self) -> String {
        let arr = |v: &[PersistenceEntry]| {
            format!("[{}]", v.iter().map(|e| e.to_json()).collect::<Vec<_>>().join(","))
        };
        format!(
            "{{\"timestamp\":{},\"total\":{},\"baseline_exists\":{},\"added_count\":{},\"removed_count\":{},\"entries\":{},\"added_since_baseline\":{}}}",
            self.timestamp,
            self.entries.len(),
            self.baseline_exists,
            self.added_since_baseline.len(),
            self.removed_count,
            arr(&self.entries),
            arr(&self.added_since_baseline)
        )
    }
}

fn fp_str(s: &str) -> String {
    blake3::hash(s.as_bytes()).to_hex()[..16].to_string()
}

/// Collect a cross-platform (Linux + macOS) Persistence Inventory.
pub fn collect_persistence() -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    let home = std::env::var_os("HOME").map(PathBuf::from);

    // 1. User crontab
    if let Ok(out) = Command::new("crontab").arg("-l").output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let tl = t.to_ascii_lowercase();
            let susp = tl.contains("curl ") || tl.contains("wget ") || tl.contains("/tmp/") || tl.contains("base64");
            entries.push(PersistenceEntry {
                category: "crontab".into(),
                path: "crontab -l".into(),
                summary: t.chars().take(160).collect(),
                fingerprint: fp_str(t),
                suspicious: susp,
            });
        }
    }

    // 2. /etc/ld.so.preload
    if let Ok(txt) = std::fs::read_to_string("/etc/ld.so.preload")
        && !txt.trim().is_empty()
    {
        entries.push(PersistenceEntry {
            category: "ld_preload".into(),
            path: "/etc/ld.so.preload".into(),
            summary: txt.trim().chars().take(160).collect(),
            fingerprint: fp_str(txt.trim()),
            suspicious: true,
        });
    }

    if let Some(h) = &home {
        // 3. Linux XDG autostart & systemd user units
        for (rel, cat) in [
            (".config/autostart", "autostart"),
            (".config/systemd/user", "systemd_user"),
            ("Library/LaunchAgents", "macos_launch_agent"),
        ] {
            let dir = h.join(rel);
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for ent in rd.flatten().take(64) {
                    let p = ent.path();
                    if !p.is_file() {
                        continue;
                    }
                    let txt = std::fs::read_to_string(&p).unwrap_or_default();
                    let summary = txt
                        .lines()
                        .find(|l| l.starts_with("Exec=") || l.starts_with("ExecStart=") || l.contains("<string>"))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_else(|| p.file_name().unwrap_or_default().to_string_lossy().into_owned());
                    let sl = summary.to_ascii_lowercase();
                    let susp = sl.contains("/tmp/") || sl.contains("/dev/shm/") || sl.contains("curl ") || sl.contains("base64");
                    entries.push(PersistenceEntry {
                        category: cat.into(),
                        path: p.display().to_string(),
                        summary: summary.chars().take(160).collect(),
                        fingerprint: fp_str(&txt),
                        suspicious: susp,
                    });
                }
            }
        }

        // 4. SSH authorized_keys
        let ak = h.join(".ssh/authorized_keys");
        if let Ok(txt) = std::fs::read_to_string(&ak) {
            for (idx, line) in txt.lines().enumerate() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let comment = t.split_whitespace().nth(2).unwrap_or("unnamed-key");
                entries.push(PersistenceEntry {
                    category: "ssh_authorized_key".into(),
                    path: format!("{}:{}", ak.display(), idx + 1),
                    summary: format!("{} ({})", t.split_whitespace().next().unwrap_or("ssh"), comment),
                    fingerprint: fp_str(t),
                    suspicious: t.contains("command="),
                });
            }
        }

        // 5. Shell startup hooks (flag suspicious pipes/downloads/LD_PRELOAD)
        for rc in [".bashrc", ".zshrc", ".profile", ".bash_profile"] {
            let p = h.join(rc);
            if let Ok(txt) = std::fs::read_to_string(&p) {
                for (idx, line) in txt.lines().enumerate() {
                    let tl = line.trim().to_ascii_lowercase();
                    if tl.is_empty() || tl.starts_with('#') {
                        continue;
                    }
                    if tl.contains("ld_preload=")
                        || tl.contains("dyld_insert_libraries=")
                        || ((tl.contains("curl ") || tl.contains("wget ")) && (tl.contains("| sh") || tl.contains("| bash")))
                        || tl.contains("/dev/tcp/")
                    {
                        entries.push(PersistenceEntry {
                            category: "shell_rc_hook".into(),
                            path: format!("{}:{}", p.display(), idx + 1),
                            summary: line.trim().chars().take(160).collect(),
                            fingerprint: fp_str(line.trim()),
                            suspicious: true,
                        });
                    }
                }
            }
        }

        // 6. Browser extensions (Chrome / Chromium / Brave / Firefox)
        for rel in [
            ".config/google-chrome/Default/Extensions",
            ".config/chromium/Default/Extensions",
            ".config/BraveSoftware/Brave-Browser/Default/Extensions",
            "Library/Application Support/Google/Chrome/Default/Extensions",
        ] {
            let ext_dir = h.join(rel);
            if let Ok(rd) = std::fs::read_dir(&ext_dir) {
                for ent in rd.flatten().take(48) {
                    let p = ent.path();
                    if p.is_dir() {
                        let id = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
                        entries.push(PersistenceEntry {
                            category: "browser_extension".into(),
                            path: p.display().to_string(),
                            summary: format!("Chromium extension {id}"),
                            fingerprint: fp_str(&p.display().to_string()),
                            suspicious: false,
                        });
                    }
                }
            }
        }
    }

    entries.sort();
    entries
}

/// Compare live persistence entries against a saved TSV baseline (`category\tpath\tfingerprint`).
pub fn audit_persistence_with_baseline(baseline_path: &Path) -> PersistenceReport {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let entries = collect_persistence();
    let mut baseline_keys: std::collections::HashSet<(String, String, String)> =
        std::collections::HashSet::new();
    let baseline_exists = baseline_path.is_file();
    if let Ok(txt) = std::fs::read_to_string(baseline_path) {
        for line in txt.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() >= 3 {
                baseline_keys.insert((parts[0].to_string(), parts[1].to_string(), parts[2].to_string()));
            }
        }
    }
    let cur_keys: std::collections::HashSet<(String, String, String)> = entries
        .iter()
        .map(|e| (e.category.clone(), e.path.clone(), e.fingerprint.clone()))
        .collect();
    let added = if baseline_exists {
        entries
            .iter()
            .filter(|e| !baseline_keys.contains(&(e.category.clone(), e.path.clone(), e.fingerprint.clone())))
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let removed_count = if baseline_exists {
        baseline_keys.iter().filter(|k| !cur_keys.contains(*k)).count()
    } else {
        0
    };
    PersistenceReport {
        timestamp: ts,
        entries,
        added_since_baseline: added,
        removed_count,
        baseline_exists,
    }
}

pub fn save_persistence_baseline(baseline_path: &Path) -> Result<PersistenceReport> {
    if let Some(parent) = baseline_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let entries = collect_persistence();
    let mut out = String::new();
    for e in &entries {
        out.push_str(&format!("{}\t{}\t{}\n", e.category, e.path, e.fingerprint));
    }
    std::fs::write(baseline_path, out)?;
    Ok(audit_persistence_with_baseline(baseline_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_posture_lockfiles_and_persistence_baseline_work() {
        let rep = audit_posture(false);
        assert!(!rep.osv_checked);
        assert!(rep.to_json().contains("\"scanned_packages\":"));
        let dropin = generate_systemd_dropin("demo.service", false);
        assert!(dropin.contains("NoNewPrivileges=yes"));
        assert!(dropin.contains("RestrictAddressFamilies=AF_UNIX"));

        // Lockfile parser test (offline)
        let tmp = std::env::temp_dir().join(format!("scour-posture-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join("Cargo.lock"),
            "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n[[package]]\nname = \"tokio\"\nversion = \"1.38.0\"\n",
        )
        .unwrap();
        std::fs::write(tmp.join("requirements.txt"), "requests==2.31.0\nurllib3==2.0.0\n").unwrap();
        let lf = scan_lockfiles(&tmp, false);
        assert_eq!(lf.lockfiles_found.len(), 2);
        assert_eq!(lf.packages_checked, 4);

        // Persistence baseline diff test
        let base = tmp.join("baseline.tsv");
        let saved = save_persistence_baseline(&base).unwrap();
        assert!(saved.baseline_exists);
        assert_eq!(saved.added_since_baseline.len(), 0);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
