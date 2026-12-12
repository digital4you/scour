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

    let pkgs = collect_dpkg_packages();
    let scanned_packages = pkgs.len();

    let (vulnerable_packages, osv_checked) = if query_osv && !pkgs.is_empty() {
        match query_osv_batch(&pkgs) {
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

fn collect_dpkg_packages() -> Vec<(String, String)> {
    let Ok(out) = Command::new("dpkg-query")
        .args(["-W", "-f=${Package}\t${Version}\n"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| {
            let (pkg, ver) = l.split_once('\t')?;
            Some((pkg.trim().to_string(), ver.trim().to_string()))
        })
        .collect()
}

#[cfg(feature = "endpoint")]
fn detect_osv_ecosystem() -> &'static str {
    if let Ok(osr) = std::fs::read_to_string("/etc/os-release") {
        let low = osr.to_ascii_lowercase();
        if low.contains("id=ubuntu") || low.contains("ubuntu") {
            return "Ubuntu";
        }
        if low.contains("id=debian") {
            return "Debian";
        }
        if low.contains("id=alpine") {
            return "Alpine";
        }
    }
    "Ubuntu"
}

#[cfg(feature = "endpoint")]
fn query_osv_batch(pkgs: &[(String, String)]) -> Result<Vec<CveFinding>> {
    let eco = detect_osv_ecosystem();
    let selected: Vec<&(String, String)> = pkgs
        .iter()
        .filter(|(name, _)| PRIORITY_PACKAGES.iter().any(|p| name == p))
        .take(64)
        .collect();
    if selected.is_empty() {
        return Ok(Vec::new());
    }

    let mut body = String::from("{\"queries\":[");
    for (i, (name, ver)) in selected.iter().enumerate() {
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

    // Parse `"results":[{...},{...}]` without external JSON crate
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

    while i < bytes.len() && idx < selected.len() {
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
                                let (pkg, ver) = selected[idx];
                                findings.push(CveFinding {
                                    package: pkg.clone(),
                                    version: ver.clone(),
                                    vuln_ids: ids,
                                    patch_cmd: format!("sudo apt-get update && sudo apt-get install --only-upgrade -y {pkg}"),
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
fn query_osv_batch(_pkgs: &[(String, String)]) -> Result<Vec<CveFinding>> {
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

#[cfg(not(target_os = "linux"))]
pub fn confine_and_exec(_profile: &str, _cmd: &[String]) -> Result<()> {
    bail!("Landlock virtual patching (`scour confine`) is only supported on Linux")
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_posture_audit_and_dropin_generation() {
        let rep = audit_posture(false);
        assert!(!rep.osv_checked);
        assert!(rep.to_json().contains("\"scanned_packages\":"));
        let dropin = generate_systemd_dropin("demo.service", false);
        assert!(dropin.contains("NoNewPrivileges=yes"));
        assert!(dropin.contains("RestrictAddressFamilies=AF_UNIX"));
    }
}
