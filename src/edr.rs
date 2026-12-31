//! Layer 2: Kernel & User-Space Behavioral EDR Nervous System (`scour-edr`).
//!
//! Two seamless tiers with zero C dependencies:
//! - **Tier A (Unprivileged User-Space, runs inside `scour agent`)**: real-time `/proc` process
//!   lineage graph, 10 behavioral zero-day lineage rules (browser->shell, fileless `memfd:`,
//!   deleted `/tmp` exe, `LD_PRELOAD` hijack, kernel-thread masquerade, credential-file reads,
//!   anonymous RWX memory), safe `SIGSTOP`/`SIGCONT`/`SIGKILL` mitigation, and live
//!   `/proc/<pid>/mem` memory scanning to catch packed payloads after they unpack in RAM.
//! - **Tier B (Privileged Kernel Mode, `scour edr` with `CAP_SYS_ADMIN`)**: pure-Rust Linux
//!   `fanotify` (`FAN_OPEN_EXEC_PERM`) pre-execution gate blocking malicious binaries before
//!   their first instruction runs, with exact kernel-attributed PIDs.

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::{bail, Result};
use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct ProcessFinding {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub parent_comm: String,
    pub exe: String,
    pub cmdline: String,
    pub state: String,
    pub score: u32,
    pub signals: Vec<String>,
    pub frozen: bool,
    pub timestamp: u64,
}

impl ProcessFinding {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let sigs = self.signals.iter().map(|s| q(s)).collect::<Vec<_>>().join(",");
        format!(
            "{{\"pid\":{},\"ppid\":{},\"comm\":{},\"parent_comm\":{},\"exe\":{},\"cmdline\":{},\"state\":{},\"score\":{},\"frozen\":{},\"signals\":[{sigs}],\"timestamp\":{}}}",
            self.pid,
            self.ppid,
            q(&self.comm),
            q(&self.parent_comm),
            q(&self.exe),
            q(&self.cmdline),
            q(&self.state),
            self.score,
            self.frozen,
            self.timestamp,
        )
    }
}

#[derive(Clone, Debug)]
pub struct MemScanHit {
    pub pid: u32,
    pub comm: String,
    pub region: String,
    pub bytes_scanned: usize,
    pub matches: Vec<String>,
    pub ml_score: Option<f32>,
    pub ml_indicator: Option<String>,
}

impl MemScanHit {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let ms = self.matches.iter().map(|m| q(m)).collect::<Vec<_>>().join(",");
        let ml_sc = self.ml_score.map_or_else(|| "null".into(), |s| format!("{s:.4}"));
        let ml_ind = self.ml_indicator.as_deref().map_or_else(|| "null".into(), q);
        format!(
            "{{\"pid\":{},\"comm\":{},\"region\":{},\"bytes_scanned\":{},\"matches\":[{ms}],\"ml_score\":{ml_sc},\"ml_indicator\":{ml_ind}}}",
            self.pid,
            q(&self.comm),
            q(&self.region),
            self.bytes_scanned,
        )
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

const PROTECTED_COMMS: &[&str] = &[
    "systemd", "init", "scour", "scour-desktop", "dbus-daemon", "dbus-broker",
    "gnome-shell", "kwin_wayland", "kwin_x11", "sway", "hyprland", "xorg",
    "xwayland", "sshd", "pipewire", "wireplumber", "gdm", "sddm", "lightdm",
];

const BROWSER_OR_VIEWER: &[&str] = &[
    "firefox", "firefox-bin", "chromium", "chrome", "brave", "vivaldi", "zen",
    "evince", "okular", "zathura", "mupdf", "soffice.bin", "libreoffice",
    "thunderbird", "evolution", "vlc", "mpv",
];

const SHELL_OR_LOLBIN: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "curl", "wget", "nc", "ncat", "netcat",
    "socat", "python", "python3", "perl", "ruby", "php", "base64", "openssl",
];

#[cfg(target_os = "linux")]
const CRED_ALLOW_COMMS: &[&str] = &[
    "ssh", "ssh-agent", "sshd", "scp", "sftp", "git", "git-remote-http", "gpg",
    "gpg-agent", "firefox", "chromium", "chrome", "brave", "aws", "gnome-keyring",
    "scour", "scour-desktop", "systemd", "code", "codex",
];

#[cfg(target_os = "linux")]
struct RawProc {
    pid: u32,
    ppid: u32,
    comm: String,
    state: String,
    exe: String,
    cmdline: String,
    #[allow(dead_code)]
    uid: u32,
}

/// Snapshot current user's (or all, when root) running processes and score behavioral anomalies.
#[cfg(target_os = "linux")]
pub fn scan_process_tree(all_users: bool) -> Vec<ProcessFinding> {
    let my_pid = std::process::id();
    let my_uid = unsafe { libc::geteuid() };
    let mut procs: HashMap<u32, RawProc> = HashMap::new();

    let Ok(rd) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for ent in rd.flatten() {
        let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let pdir = ent.path();
        let uid = match std::fs::metadata(&pdir) {
            Ok(md) => {
                use std::os::unix::fs::MetadataExt;
                md.uid()
            }
            Err(_) => continue,
        };
        if !all_users && uid != my_uid {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(pdir.join("stat")) else {
            continue;
        };
        let Some((comm, state, ppid)) = parse_proc_stat(&stat) else {
            continue;
        };
        let exe = std::fs::read_link(pdir.join("exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let cmdline = std::fs::read(pdir.join("cmdline"))
            .map(|b| {
                b.split(|&c| c == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        procs.insert(
            pid,
            RawProc {
                pid,
                ppid,
                comm,
                state,
                exe,
                cmdline,
                uid,
            },
        );
    }

    let ts = now_unix();
    let mut findings = Vec::new();

    for p in procs.values() {
        if p.pid <= 2 || p.pid == my_pid {
            continue;
        }
        if PROTECTED_COMMS.iter().any(|c| p.comm.eq_ignore_ascii_case(c)) {
            continue;
        }

        let parent_comm = procs
            .get(&p.ppid)
            .map(|par| par.comm.clone())
            .unwrap_or_default();
        let mut score = 0u32;
        let mut signals = Vec::new();
        let comm_l = p.comm.to_ascii_lowercase();
        let pcomm_l = parent_comm.to_ascii_lowercase();
        let cmd_l = p.cmdline.to_ascii_lowercase();

        // 1. Browser / PDF viewer / Office / Mail spawning shell or LOLBin
        if BROWSER_OR_VIEWER.iter().any(|b| pcomm_l == *b)
            && SHELL_OR_LOLBIN.iter().any(|s| comm_l == *s)
            && !cmd_l.contains("xdg-open")
            && !cmd_l.contains("lsb_release")
        {
            score += 70;
            signals.push(format!("browser_or_viewer_spawns_shell ({parent_comm} -> {})", p.comm));
        }

        // 2. Fileless memfd_create execution (excluding browsers/audio)
        if p.exe.starts_with("/memfd:")
            && !BROWSER_OR_VIEWER.iter().any(|b| comm_l.contains(b))
        {
            score += 85;
            signals.push("memfd_fileless_execution".to_string());
        }

        // 3. Self-deleting /tmp or /dev/shm executable
        if (p.exe.starts_with("/tmp/") || p.exe.starts_with("/dev/shm/"))
            && p.exe.ends_with(" (deleted)")
        {
            score += 75;
            signals.push("deleted_tmp_executable".to_string());
        }

        // 4. Kernel-thread name masquerading from user space
        if p.ppid != 2
            && !p.exe.is_empty()
            && (p.comm.starts_with("[kworker")
                || p.comm.starts_with("[watchdog")
                || p.comm.starts_with("[migration")
                || p.comm.starts_with("[ksoftirqd"))
        {
            score += 95;
            signals.push("kernel_thread_masquerade".to_string());
        }

        // 5. Suspicious download-and-execute / reverse-shell cmdline
        let pipes_to_shell = cmd_l.contains("| sh")
            || cmd_l.contains("|sh")
            || cmd_l.contains("| bash")
            || cmd_l.contains("|bash")
            || cmd_l.contains("| dash")
            || cmd_l.contains("| zsh")
            || cmd_l.contains("| python")
            || cmd_l.contains("|python");
        if cmd_l.contains("/dev/tcp/")
            || (cmd_l.contains("base64") && pipes_to_shell)
            || ((cmd_l.contains("curl ") || cmd_l.contains("wget ")) && pipes_to_shell)
            || (cmd_l.contains("nc ") && cmd_l.contains(" -e "))
        {
            score += 70;
            signals.push("suspicious_shell_pipeline".to_string());
        }

        // 6. LD_PRELOAD hijack pointing to /tmp or /dev/shm
        if let Ok(env_bytes) = std::fs::read(format!("/proc/{}/environ", p.pid)) {
            for item in env_bytes.split(|&b| b == 0) {
                if let Some(rest) = item.strip_prefix(b"LD_PRELOAD=") {
                    let v = String::from_utf8_lossy(rest);
                    if v.contains("/tmp/") || v.contains("/dev/shm/") || v.contains("/.") {
                        score += 80;
                        signals.push(format!("ld_preload_hijack ({v})"));
                        break;
                    }
                }
            }
        }

        // 7 & 8. Inspect open FDs for credential theft, persistence tamper, or /tmp+socket
        let mut has_socket = false;
        let is_tmp_exe = p.exe.starts_with("/tmp/") || p.exe.starts_with("/dev/shm/");
        let allow_cred = CRED_ALLOW_COMMS.iter().any(|c| comm_l.contains(c));
        if let Ok(fds) = std::fs::read_dir(format!("/proc/{}/fd", p.pid)) {
            let mut seen_cred = false;
            let mut seen_persist = false;
            for fd in fds.flatten().take(128) {
                let Ok(target) = std::fs::read_link(fd.path()) else {
                    continue;
                };
                let ts = target.to_string_lossy();
                if ts.starts_with("socket:[") {
                    has_socket = true;
                } else if !allow_cred
                    && !seen_cred
                    && (ts.contains("/.ssh/id_")
                        || ts.contains("/.scour_honey_")
                        || ts.ends_with("/cookies.sqlite")
                        || ts.ends_with("/Login Data")
                        || ts.contains("/.aws/credentials"))
                {
                    seen_cred = true;
                    score += 75;
                    signals.push(format!("unauthorized_credential_access ({ts})"));
                } else if !seen_persist
                    && (ts == "/etc/ld.so.preload"
                        || ts.contains("/.config/autostart/")
                        || ts.ends_with("/.ssh/authorized_keys"))
                    && is_tmp_exe
                {
                    seen_persist = true;
                    score += 65;
                    signals.push(format!("tmp_process_persistence_access ({ts})"));
                }
            }
        }
        if is_tmp_exe && has_socket {
            score += 55;
            signals.push("tmp_executable_with_network_socket".to_string());
        }

        // 9. Anonymous RWX memory pages in a /tmp or /dev/shm executable
        if is_tmp_exe
            && let Ok(maps) = std::fs::read_to_string(format!("/proc/{}/maps", p.pid))
            && maps.lines().any(|l| l.contains(" rwxp ") && !l.contains('/')) {
                score += 35;
                signals.push("anonymous_rwx_memory".to_string());
            }

        if score >= 55 {
            findings.push(ProcessFinding {
                pid: p.pid,
                ppid: p.ppid,
                comm: p.comm.clone(),
                parent_comm,
                exe: p.exe.clone(),
                cmdline: p.cmdline.chars().take(240).collect(),
                state: p.state.clone(),
                score: score.min(100),
                signals,
                frozen: p.state == "T",
                timestamp: ts,
            });
        }
    }

    findings.sort_by_key(|a| std::cmp::Reverse(a.score));
    findings
}

#[cfg(target_os = "macos")]
pub fn scan_process_tree(_all_users: bool) -> Vec<ProcessFinding> {
    use std::process::Command;
    let my_pid = std::process::id();
    let Ok(out) = Command::new("ps").args(["-axo", "pid=,ppid=,stat=,comm=,args="]).output() else {
        return Vec::new();
    };
    struct MacProc {
        pid: u32,
        ppid: u32,
        state: String,
        comm: String,
        cmdline: String,
    }
    let mut procs: HashMap<u32, MacProc> = HashMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(p), Some(pp), Some(st), Some(cm)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let (Ok(pid), Ok(ppid)) = (p.parse::<u32>(), pp.parse::<u32>()) else { continue };
        let args = parts.collect::<Vec<_>>().join(" ");
        let short_comm = cm.rsplit('/').next().unwrap_or(cm).to_string();
        procs.insert(
            pid,
            MacProc {
                pid,
                ppid,
                state: st.to_string(),
                comm: short_comm,
                cmdline: if args.is_empty() { cm.to_string() } else { args },
            },
        );
    }

    let ts = now_unix();
    let mut findings = Vec::new();
    for p in procs.values() {
        if p.pid <= 2 || p.pid == my_pid {
            continue;
        }
        if PROTECTED_COMMS.iter().any(|c| p.comm.eq_ignore_ascii_case(c))
            || matches!(p.comm.as_str(), "launchd" | "WindowServer" | "Finder" | "Dock")
        {
            continue;
        }
        let parent_comm = procs.get(&p.ppid).map(|par| par.comm.clone()).unwrap_or_default();
        let comm_l = p.comm.to_ascii_lowercase();
        let pcomm_l = parent_comm.to_ascii_lowercase();
        let cmd_l = p.cmdline.to_ascii_lowercase();
        let mut score = 0u32;
        let mut signals = Vec::new();

        if (BROWSER_OR_VIEWER.iter().any(|b| pcomm_l.contains(b)) || pcomm_l == "safari" || pcomm_l == "preview")
            && SHELL_OR_LOLBIN.iter().any(|s| comm_l == *s)
        {
            score += 70;
            signals.push(format!("browser_or_viewer_spawns_shell ({parent_comm} -> {})", p.comm));
        }
        let pipes_to_shell = cmd_l.contains("| sh") || cmd_l.contains("| bash") || cmd_l.contains("| zsh") || cmd_l.contains("| python");
        if cmd_l.contains("/dev/tcp/")
            || (cmd_l.contains("base64") && pipes_to_shell)
            || ((cmd_l.contains("curl ") || cmd_l.contains("wget ")) && pipes_to_shell)
            || cmd_l.contains("osascript -e") && (cmd_l.contains("password") || cmd_l.contains("keychain"))
        {
            score += 70;
            signals.push("suspicious_shell_or_osascript_pipeline".into());
        }
        if cmd_l.contains("dyld_insert_libraries=") {
            score += 80;
            signals.push("dyld_insert_libraries_hijack".into());
        }
        if cmd_l.starts_with("/tmp/") || cmd_l.starts_with("/private/tmp/") {
            score += 55;
            signals.push("tmp_executable".into());
        }
        if score >= 55 {
            findings.push(ProcessFinding {
                pid: p.pid,
                ppid: p.ppid,
                comm: p.comm.clone(),
                parent_comm,
                exe: p.cmdline.split_whitespace().next().unwrap_or("").to_string(),
                cmdline: p.cmdline.chars().take(240).collect(),
                state: p.state.clone(),
                score: score.min(100),
                signals,
                frozen: p.state.starts_with('T'),
                timestamp: ts,
            });
        }
    }
    findings.sort_by_key(|a| std::cmp::Reverse(a.score));
    findings
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn scan_process_tree(_all_users: bool) -> Vec<ProcessFinding> {
    Vec::new()
}

/// Safely freeze (`SIGSTOP`), resume (`SIGCONT`), or terminate (`SIGKILL`) a user-owned process.
#[cfg(unix)]
pub fn control_process(pid: u32, action: &str) -> Result<String> {
    if pid <= 2 || pid == std::process::id() {
        bail!("refusing to signal protected PID {pid}");
    }
    #[cfg(target_os = "linux")]
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .with_context(|| format!("PID {pid} not found"))?
        .trim()
        .to_string();
    #[cfg(not(target_os = "linux"))]
    let comm = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("PID {pid} not found"))?;
    let short = comm.rsplit('/').next().unwrap_or(&comm);
    if PROTECTED_COMMS.iter().any(|c| short.eq_ignore_ascii_case(c))
        || matches!(short, "launchd" | "WindowServer" | "Finder" | "Dock")
    {
        bail!("refusing to signal protected system process {comm} (PID {pid})");
    }
    let sig = match action.trim().to_ascii_lowercase().as_str() {
        "freeze" | "stop" | "sigstop" => libc::SIGSTOP,
        "resume" | "cont" | "sigcont" => libc::SIGCONT,
        "kill" | "terminate" | "sigkill" => libc::SIGKILL,
        other => bail!("unknown process action {other:?}: use freeze, resume, or kill"),
    };
    let rc = unsafe { libc::kill(pid as i32, sig) };
    if rc != 0 {
        bail!("kill({pid}, {action}) failed: {}", std::io::Error::last_os_error());
    }
    Ok(format!("{action} sent to {comm} (PID {pid})"))
}

#[cfg(not(unix))]
pub fn control_process(_pid: u32, _action: &str) -> Result<String> {
    bail!("process control requires Linux or macOS")
}

/// Scan readable anonymous/executable memory segments of a live Linux process (`/proc/<pid>/mem`)
/// with `scour`'s signature DB + optional ML bundle, catching packed/encrypted payloads after they
/// unpack themselves in RAM.
#[cfg(target_os = "linux")]
pub fn scan_process_memory(
    pid: u32,
    db: &crate::db::Db,
    ml: Option<&crate::ml::MlBundle>,
) -> Result<Vec<MemScanHit>> {
    use std::io::{Read, Seek, SeekFrom};

    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .with_context(|| format!("PID {pid} not found"))?
        .trim()
        .to_string();
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps"))
        .with_context(|| format!("reading /proc/{pid}/maps"))?;
    let mut mem = std::fs::File::open(format!("/proc/{pid}/mem"))
        .with_context(|| format!("opening /proc/{pid}/mem (requires same UID or CAP_SYS_PTRACE)"))?;

    const MAX_TOTAL_MEM: usize = 16 << 20;
    const MAX_REGION: usize = 2 << 20;
    let mut scanned_total = 0usize;
    let mut hits = Vec::new();
    let limits = crate::engine::Limits::default();

    for line in maps.lines() {
        if scanned_total >= MAX_TOTAL_MEM {
            break;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let perms = parts[1];
        // Focus on anonymous RWX, executable heap/anon segments, or memfd mappings
        let path_part = parts.get(5).copied().unwrap_or("");
        let interesting = perms.contains('x')
            && (path_part.is_empty() || path_part.starts_with("/memfd:") || path_part.starts_with("/tmp/") || path_part.starts_with("/dev/shm/"))
            || perms == "rwxp";
        if !interesting {
            continue;
        }
        let Some((s_hex, e_hex)) = parts[0].split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(s_hex, 16), u64::from_str_radix(e_hex, 16)) else {
            continue;
        };
        if end <= start {
            continue;
        }
        let to_read = ((end - start) as usize).min(MAX_REGION).min(MAX_TOTAL_MEM - scanned_total);
        if to_read < 256 {
            continue;
        }
        if mem.seek(SeekFrom::Start(start)).is_err() {
            continue;
        }
        let mut buf = vec![0u8; to_read];
        let n = match mem.read(&mut buf) {
            Ok(n) if n >= 256 => n,
            _ => continue,
        };
        buf.truncate(n);
        scanned_total += n;

        let mut scanner = crate::engine::Scanner::new(db, &limits);
        if let Some(b) = ml {
            scanner.check_ml(b, crate::url::extract::Policy::Alert);
        }
        let rep = scanner.scan_report(&buf, true);
        let ml_susp = rep.ml.as_ref().is_some_and(|m| m.suspicious);
        if !rep.matches.is_empty() || ml_susp {
            hits.push(MemScanHit {
                pid,
                comm: comm.clone(),
                region: format!("{} {} {}", parts[0], perms, path_part),
                bytes_scanned: n,
                matches: rep.matches,
                ml_score: rep.ml.as_ref().map(|m| m.score),
                ml_indicator: rep.ml.as_ref().map(|m| m.indicator.clone()),
            });
        }
    }

    Ok(hits)
}

#[cfg(not(target_os = "linux"))]
pub fn scan_process_memory(
    _pid: u32,
    _db: &crate::db::Db,
    _ml: Option<&crate::ml::MlBundle>,
) -> Result<Vec<MemScanHit>> {
    bail!("live memory scanning is only supported on Linux")
}

/// Tier-B Privileged Kernel Mode (`scour edr`): pure-Rust Linux `fanotify` pre-execution gate
/// (`FAN_OPEN_EXEC_PERM`) using direct libc syscalls (zero C libraries). Requires `CAP_SYS_ADMIN`.
#[cfg(target_os = "linux")]
pub fn run_fanotify_gate(
    db: &crate::db::Db,
    ml: Option<&crate::ml::MlBundle>,
    watch_mounts: &[std::path::PathBuf],
    enforce_block: bool,
) -> Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    const FAN_CLOEXEC: u32 = 0x0000_0001;
    const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
    const FAN_MARK_ADD: u32 = 0x0000_0001;
    const FAN_MARK_MOUNT: u32 = 0x0000_0010;
    const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
    const FAN_ALLOW: u32 = 0x01;
    const FAN_DENY: u32 = 0x02;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FanotifyEventMetadata {
        event_len: u32,
        vers: u8,
        reserved: u8,
        metadata_len: u16,
        mask: u64,
        fd: i32,
        pid: i32,
    }

    #[repr(C)]
    struct FanotifyResponse {
        fd: i32,
        response: u32,
    }

    let fan_fd = unsafe {
        libc::fanotify_init(
            FAN_CLOEXEC | FAN_CLASS_CONTENT,
            (libc::O_RDONLY | libc::O_LARGEFILE) as u32,
        )
    };
    if fan_fd < 0 {
        bail!(
            "fanotify_init failed (requires root / CAP_SYS_ADMIN): {}",
            std::io::Error::last_os_error()
        );
    }

    let mut marked = HashSet::new();
    let targets: Vec<&Path> = if watch_mounts.is_empty() {
        vec![Path::new("/")]
    } else {
        watch_mounts.iter().map(|p| p.as_path()).collect()
    };
    for p in targets {
        let c = CString::new(p.as_os_str().as_bytes())?;
        let rc = unsafe {
            libc::fanotify_mark(
                fan_fd,
                FAN_MARK_ADD | FAN_MARK_MOUNT,
                FAN_OPEN_EXEC_PERM,
                libc::AT_FDCWD,
                c.as_ptr(),
            )
        };
        if rc != 0 {
            unsafe { libc::close(fan_fd) };
            bail!(
                "fanotify_mark({}) failed: {}",
                p.display(),
                std::io::Error::last_os_error()
            );
        }
        marked.insert(p.to_path_buf());
    }

    eprintln!(
        "scour edr: fanotify FAN_OPEN_EXEC_PERM kernel gate active on {} mount(s) (enforce={enforce_block})",
        marked.len()
    );

    let my_pid = std::process::id() as i32;
    let limits = crate::engine::Limits::default();
    let mut buf = vec![0u8; 64 << 10];

    loop {
        let n = unsafe { libc::read(fan_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            unsafe { libc::close(fan_fd) };
            bail!("fanotify read failed: {err}");
        }
        let mut off = 0usize;
        let total = n as usize;
        while off + std::mem::size_of::<FanotifyEventMetadata>() <= total {
            let meta = unsafe {
                std::ptr::read_unaligned(buf.as_ptr().add(off) as *const FanotifyEventMetadata)
            };
            if meta.event_len == 0 {
                break;
            }
            let mut allow = true;
            if meta.fd >= 0 {
                if meta.pid != my_pid {
                    let mut file = unsafe { std::fs::File::from_raw_fd(meta.fd) };
                    let mut data = Vec::new();
                    use std::io::Read;
                    let _ = std::io::Read::by_ref(&mut file).take(16 << 20).read_to_end(&mut data);
                    // Prevent double-close: we still need meta.fd to send FanotifyResponse, so forget file after reading?
                    // Wait: better to dup or read via pread without closing meta.fd!
                    let _ = std::mem::ManuallyDrop::new(file);
                    if !data.is_empty() {
                        let mut scanner = crate::engine::Scanner::new(db, &limits);
                        if let Some(b) = ml {
                            scanner.check_ml(b, crate::url::extract::Policy::Alert);
                        }
                        let rep = scanner.scan_report(&data, false);
                        if !rep.matches.is_empty() {
                            let proc_path = std::fs::read_link(format!("/proc/self/fd/{}", meta.fd))
                                .map(|p| p.display().to_string())
                                .unwrap_or_else(|_| "<unknown>".into());
                            eprintln!(
                                "scour edr: {} exec of {proc_path} (PID {}): {:?}",
                                if enforce_block { "BLOCKED" } else { "DETECTED" },
                                meta.pid,
                                rep.matches
                            );
                            if enforce_block {
                                allow = false;
                            }
                        }
                    }
                }
                let resp = FanotifyResponse {
                    fd: meta.fd,
                    response: if allow { FAN_ALLOW } else { FAN_DENY },
                };
                unsafe {
                    libc::write(
                        fan_fd,
                        &resp as *const FanotifyResponse as *const libc::c_void,
                        std::mem::size_of::<FanotifyResponse>(),
                    );
                    libc::close(meta.fd);
                }
            }
            off += meta.event_len as usize;
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run_fanotify_gate(
    _db: &crate::db::Db,
    _ml: Option<&crate::ml::MlBundle>,
    _watch_mounts: &[std::path::PathBuf],
    _enforce_block: bool,
) -> Result<()> {
    bail!("fanotify kernel gate is only supported on Linux")
}

/// Privileged Linux real-time Kernel Sensor (`scour sensor`):
/// Runs `fanotify` (`FAN_OPEN_EXEC_PERM`) with zero 5-second polling blind spot and streams
/// real-time execution & block events as NDJSON over a Unix domain socket (`socket_path`,
/// default `/run/scour-sensor/sensor.sock`, mode `0666` read-only broadcast) so unprivileged
/// `scour agent` instances immediately observe millisecond-lived process executions.
#[cfg(target_os = "linux")]
pub fn run_kernel_sensor(
    db: &crate::db::Db,
    ml: Option<&crate::ml::MlBundle>,
    watch_mounts: &[std::path::PathBuf],
    socket_path: &Path,
    enforce_block: bool,
) -> Result<()> {
    use std::ffi::CString;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::FromRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::{Arc, Mutex};

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("binding sensor socket {}", socket_path.display()))?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o666));

    let subscribers: Arc<Mutex<Vec<UnixStream>>> = Arc::new(Mutex::new(Vec::new()));
    {
        let subs = subscribers.clone();
        std::thread::spawn(move || {
            for s in listener.incoming().flatten() {
                let _ = s.set_nonblocking(true);
                if let Ok(mut g) = subs.lock()
                    && g.len() < 16
                {
                    g.push(s);
                }
            }
        });
    }

    let broadcast = |line: String| {
        if let Ok(mut g) = subscribers.lock() {
            g.retain_mut(|s| writeln!(s, "{line}").is_ok());
        }
    };

    const FAN_CLOEXEC: u32 = 0x0000_0001;
    const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
    const FAN_MARK_ADD: u32 = 0x0000_0001;
    const FAN_MARK_MOUNT: u32 = 0x0000_0010;
    const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
    const FAN_ALLOW: u32 = 0x01;
    const FAN_DENY: u32 = 0x02;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FanMeta {
        event_len: u32,
        vers: u8,
        reserved: u8,
        metadata_len: u16,
        mask: u64,
        fd: i32,
        pid: i32,
    }
    #[repr(C)]
    struct FanResp {
        fd: i32,
        response: u32,
    }

    let fan_fd = unsafe {
        libc::fanotify_init(
            FAN_CLOEXEC | FAN_CLASS_CONTENT,
            (libc::O_RDONLY | libc::O_LARGEFILE) as u32,
        )
    };
    if fan_fd < 0 {
        bail!(
            "fanotify_init failed (requires root / CAP_SYS_ADMIN): {}",
            std::io::Error::last_os_error()
        );
    }

    let targets: Vec<&Path> = if watch_mounts.is_empty() {
        vec![Path::new("/")]
    } else {
        watch_mounts.iter().map(|p| p.as_path()).collect()
    };
    for p in &targets {
        let c = CString::new(p.as_os_str().as_bytes())?;
        let rc = unsafe {
            libc::fanotify_mark(
                fan_fd,
                FAN_MARK_ADD | FAN_MARK_MOUNT,
                FAN_OPEN_EXEC_PERM,
                libc::AT_FDCWD,
                c.as_ptr(),
            )
        };
        if rc != 0 {
            unsafe { libc::close(fan_fd) };
            bail!("fanotify_mark({}) failed: {}", p.display(), std::io::Error::last_os_error());
        }
    }

    eprintln!(
        "scour sensor: fanotify kernel exec sensor streaming on {} (enforce={enforce_block})",
        socket_path.display()
    );

    let my_pid = std::process::id() as i32;
    let limits = crate::engine::Limits::default();
    let mut buf = vec![0u8; 64 << 10];
    let q = crate::http::json_escape;

    loop {
        let n = unsafe { libc::read(fan_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n <= 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            unsafe { libc::close(fan_fd) };
            bail!("fanotify read failed: {err}");
        }
        let mut off = 0usize;
        let total = n as usize;
        while off + std::mem::size_of::<FanMeta>() <= total {
            let meta = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(off) as *const FanMeta) };
            if meta.event_len == 0 {
                break;
            }
            let mut allow = true;
            if meta.fd >= 0 {
                if meta.pid != my_pid {
                    let proc_path = std::fs::read_link(format!("/proc/self/fd/{}", meta.fd))
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| "<unknown>".into());
                    let comm = std::fs::read_to_string(format!("/proc/{}/comm", meta.pid))
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    let mut file = unsafe { std::fs::File::from_raw_fd(meta.fd) };
                    let mut data = Vec::new();
                    use std::io::Read;
                    let _ = std::io::Read::by_ref(&mut file).take(16 << 20).read_to_end(&mut data);
                    let _ = std::mem::ManuallyDrop::new(file);
                    if !data.is_empty() {
                        let mut scanner = crate::engine::Scanner::new(db, &limits);
                        if let Some(b) = ml {
                            scanner.check_ml(b, crate::url::extract::Policy::Alert);
                        }
                        let rep = scanner.scan_report(&data, false);
                        if !rep.matches.is_empty() {
                            if enforce_block {
                                allow = false;
                            }
                            let ms = rep.matches.iter().map(|m| q(m)).collect::<Vec<_>>().join(",");
                            broadcast(format!(
                                "{{\"type\":\"sensor_exec_alert\",\"pid\":{},\"comm\":{},\"path\":{},\"blocked\":{},\"matches\":[{ms}],\"timestamp\":{}}}",
                                meta.pid,
                                q(&comm),
                                q(&proc_path),
                                !allow,
                                now_unix()
                            ));
                        } else if proc_path.starts_with("/tmp/") || proc_path.starts_with("/dev/shm/") {
                            broadcast(format!(
                                "{{\"type\":\"sensor_tmp_exec\",\"pid\":{},\"comm\":{},\"path\":{},\"blocked\":false,\"timestamp\":{}}}",
                                meta.pid,
                                q(&comm),
                                q(&proc_path),
                                now_unix()
                            ));
                        }
                    }
                }
                let resp = FanResp {
                    fd: meta.fd,
                    response: if allow { FAN_ALLOW } else { FAN_DENY },
                };
                unsafe {
                    libc::write(
                        fan_fd,
                        &resp as *const FanResp as *const libc::c_void,
                        std::mem::size_of::<FanResp>(),
                    );
                    libc::close(meta.fd);
                }
            }
            off += meta.event_len as usize;
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn run_kernel_sensor(
    _db: &crate::db::Db,
    _ml: Option<&crate::ml::MlBundle>,
    _watch_mounts: &[std::path::PathBuf],
    _socket_path: &Path,
    _enforce_block: bool,
) -> Result<()> {
    bail!("fanotify kernel sensor is only supported on Linux")
}

/// Parse `/proc/<pid>/stat` safely even when `comm` contains spaces or parentheses.
#[cfg(target_os = "linux")]
fn parse_proc_stat(stat: &str) -> Option<(String, String, u32)> {
    let lp = stat.find('(')?;
    let rp = stat.rfind(')')?;
    if rp <= lp {
        return None;
    }
    let comm = stat[lp + 1..rp].to_string();
    let rest = stat.get(rp + 2..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.to_string();
    let ppid = fields.next()?.parse::<u32>().ok()?;
    Some((comm, state, ppid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stat_handles_spaces_and_parens() {
        #[cfg(target_os = "linux")]
        {
            let (comm, state, ppid) = parse_proc_stat("1234 (Web Content (1)) S 999 1234").unwrap();
            assert_eq!(comm, "Web Content (1)");
            assert_eq!(state, "S");
            assert_eq!(ppid, 999);
        }
    }

    #[test]
    fn scan_process_tree_runs_cleanly_on_host() {
        let findings = scan_process_tree(false);
        // Should never crash and every finding has score >= 55
        for f in &findings {
            assert!(f.score >= 55);
            assert!(f.to_json().contains("\"pid\":"));
        }
    }
}
