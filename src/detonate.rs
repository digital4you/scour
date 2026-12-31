//! Layer 5: 60-Millisecond Ephemeral Micro-Sandbox Detonation Engine ("Time Chamber").
//!
//! Safely detonates ambiguous gray-zone binaries & scripts inside an unprivileged isolated
//! Linux micro-sandbox (`bwrap` with `--unshare-net --unshare-pid --die-with-parent --cap-drop ALL`
//! and an isolated fake `$HOME` populated with decoy honey-files) under a strict timeout
//! (default 500 ms), tracing syscalls (`strace` when present) and re-scanning every dropped
//! artifact back through `scour` (signatures + YARA + ML).

use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct DetonationReport {
    pub path: String,
    pub verdict: String, // "clean" | "suspicious" | "malicious"
    pub score: u32,
    pub elapsed_ms: u64,
    pub sandbox_backend: String,
    pub timed_out: bool,
    pub exec_spawns: Vec<String>,
    pub network_attempts: Vec<String>,
    pub honey_touched: Vec<String>,
    pub dropped_files: Vec<String>,
    pub dropped_hits: Vec<String>,
    pub signals: Vec<String>,
}

impl DetonationReport {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let arr = |v: &[String]| format!("[{}]", v.iter().map(|s| q(s)).collect::<Vec<_>>().join(","));
        format!(
            "{{\"path\":{},\"verdict\":{},\"score\":{},\"elapsed_ms\":{},\"sandbox_backend\":{},\"timed_out\":{},\"exec_spawns\":{},\"network_attempts\":{},\"honey_touched\":{},\"dropped_files\":{},\"dropped_hits\":{},\"signals\":{}}}",
            q(&self.path),
            q(&self.verdict),
            self.score,
            self.elapsed_ms,
            q(&self.sandbox_backend),
            self.timed_out,
            arr(&self.exec_spawns),
            arr(&self.network_attempts),
            arr(&self.honey_touched),
            arr(&self.dropped_files),
            arr(&self.dropped_hits),
            arr(&self.signals),
        )
    }
}

/// Detonate a suspicious binary or script in an isolated, networkless ephemeral micro-sandbox.
#[cfg(target_os = "linux")]
#[optimize(size)]
pub fn detonate_file(
    sample_path: &Path,
    timeout_ms: u64,
    db: Option<&crate::db::Db>,
    ml: Option<&crate::ml::MlBundle>,
) -> Result<DetonationReport> {
    if !sample_path.is_file() {
        bail!("detonation target {} is not a regular file", sample_path.display());
    }
    let bwrap = find_bin("bwrap").context("bubblewrap (`bwrap`) is required for unprivileged micro-sandbox detonation")?;
    let strace = find_bin("strace");

    let t0 = Instant::now();
    let uniq = format!(
        "scour-det-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let jail = std::env::temp_dir().join(&uniq);
    let jail_home = jail.join("home");
    let jail_tmp = jail.join("tmp");
    let jail_sample = jail_tmp.join("sample");
    let trace_path = jail.join("trace.log");

    // Create isolated jail + realistic honey-files inside fake /home/sandbox
    std::fs::create_dir_all(jail_home.join(".ssh"))?;
    std::fs::create_dir_all(jail_home.join(".aws"))?;
    std::fs::create_dir_all(jail_home.join("Documents"))?;
    std::fs::create_dir_all(jail_home.join(".config/autostart"))?;
    std::fs::create_dir_all(&jail_tmp)?;

    let honey_files = [
        (jail_home.join(".ssh/id_ed25519"), b"-----BEGIN OPENSSH PRIVATE KEY-----\nDECOY_SANDBOX_KEY\n-----END OPENSSH PRIVATE KEY-----\n".as_slice()),
        (jail_home.join(".aws/credentials"), b"[default]\naws_access_key_id = AKIASANDBOXDECOY0000\n".as_slice()),
        (jail_home.join("Documents/budget_2026.pdf"), b"%PDF-1.4\nSandbox Decoy Budget Document\n%%EOF\n".as_slice()),
    ];
    let mut honey_hashes = Vec::new();
    for (hp, bytes) in &honey_files {
        std::fs::write(hp, bytes)?;
        honey_hashes.push((hp.clone(), blake3::hash(bytes).to_hex().to_string()));
    }

    let sample_bytes = std::fs::read(sample_path)?;
    std::fs::write(&jail_sample, &sample_bytes)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&jail_sample, std::fs::Permissions::from_mode(0o755));
    }

    // Decide how to invoke the sample inside the glass box
    let inner_cmd: Vec<String> = if sample_bytes.starts_with(b"\x7fELF") {
        vec!["/tmp/sample".into()]
    } else if sample_bytes.starts_with(b"#!/") {
        let first_line = sample_bytes
            .split(|&b| b == b'\n')
            .next()
            .and_then(|s| std::str::from_utf8(s).ok())
            .unwrap_or("");
        if first_line.contains("python") {
            vec!["/usr/bin/python3".into(), "/tmp/sample".into()]
        } else {
            vec!["/bin/sh".into(), "/tmp/sample".into()]
        }
    } else if sample_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("py"))
    {
        vec!["/usr/bin/python3".into(), "/tmp/sample".into()]
    } else if sample_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "sh" | "bash"))
    {
        vec!["/bin/sh".into(), "/tmp/sample".into()]
    } else {
        let _ = std::fs::remove_dir_all(&jail);
        bail!("unsupported detonation target format (supports Linux ELF binaries and sh/bash/python scripts)");
    };

    // Build networkless, PID-isolated, read-only-system bwrap command
    let mut bwrap_args: Vec<String> = vec![
        "--unshare-all".into(),
        "--die-with-parent".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--new-session".into(),
        "--ro-bind".into(),
        "/usr".into(),
        "/usr".into(),
    ];
    for sysdir in ["/bin", "/lib", "/lib64", "/sbin"] {
        if Path::new(sysdir).exists() {
            bwrap_args.extend(["--ro-bind".into(), sysdir.into(), sysdir.into()]);
        }
    }
    bwrap_args.extend([
        "--proc".into(),
        "/proc".into(),
        "--dev".into(),
        "/dev".into(),
        "--bind".into(),
        jail_home.to_string_lossy().into_owned(),
        "/home/sandbox".into(),
        "--bind".into(),
        jail_tmp.to_string_lossy().into_owned(),
        "/tmp".into(),
        "--chdir".into(),
        "/home/sandbox".into(),
        "--clearenv".into(),
        "--setenv".into(),
        "HOME".into(),
        "/home/sandbox".into(),
        "--setenv".into(),
        "PATH".into(),
        "/usr/bin:/bin".into(),
        "--".into(),
    ]);
    bwrap_args.extend(inner_cmd);

    let (backend, mut child) = if let Some(ref st) = strace {
        // Trace the sandboxed child from outside bwrap OR trace bwrap's child with -f
        // Note: tracing bwrap directly requires setuid-free bwrap (true on Ubuntu 24.04+).
        let mut c = Command::new(st);
        c.args([
            "-f",
            "-qq",
            "-s",
            "160",
            "-e",
            "trace=execve,execveat,connect,socket,openat,unlink,unlinkat,rename,renameat2,ptrace,memfd_create,mprotect",
            "-o",
        ])
        .arg(&trace_path)
        .arg(&bwrap)
        .args(&bwrap_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        ("bwrap+strace".to_string(), c.spawn().context("spawning bwrap+strace sandbox")?)
    } else {
        let mut c = Command::new(&bwrap);
        c.args(&bwrap_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        ("bwrap".to_string(), c.spawn().context("spawning bwrap sandbox")?)
    };

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(100, 5000));
    let mut timed_out = false;
    loop {
        match child.try_wait()? {
            Some(_) => break,
            None if Instant::now() >= deadline => {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            None => std::thread::sleep(Duration::from_millis(15)),
        }
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;

    // Analyze trace + jail artifacts
    let mut score = 0u32;
    let mut exec_spawns = Vec::new();
    let mut network_attempts = Vec::new();
    let mut honey_touched = Vec::new();
    let mut signals = Vec::new();

    if let Ok(trace) = std::fs::read_to_string(&trace_path) {
        let mut past_bwrap = false;
        for line in trace.lines() {
            if !past_bwrap {
                if line.contains("/tmp/sample") {
                    past_bwrap = true;
                } else {
                    continue;
                }
            }
            if line.contains("connect(") && (line.contains("AF_INET") || line.contains("sin_addr")) {
                let snippet: String = line.chars().take(140).collect();
                if network_attempts.len() < 12 && !network_attempts.contains(&snippet) {
                    network_attempts.push(snippet);
                }
            } else if line.contains("memfd_create(") {
                if !signals.iter().any(|s| s == "memfd_create") {
                    score += 55;
                    signals.push("memfd_create".into());
                }
            } else if line.contains("ptrace(") {
                if !signals.iter().any(|s| s == "ptrace_anti_debug") {
                    score += 40;
                    signals.push("ptrace_anti_debug".into());
                }
            } else if line.contains("mprotect(") && line.contains("PROT_EXEC") && line.contains("PROT_WRITE") {
                if !signals.iter().any(|s| s == "rwx_mprotect") {
                    score += 35;
                    signals.push("rwx_mprotect".into());
                }
            } else if (line.contains("execve(") || line.contains("execveat(")) && !line.contains("/tmp/sample") {
                if exec_spawns.len() < 12 {
                    let s: String = line.chars().take(140).collect();
                    exec_spawns.push(s);
                }
            } else if line.contains("openat(")
                && (line.contains(".ssh/id_ed25519")
                    || line.contains(".aws/credentials")
                    || line.contains("budget_2026.pdf")
                    || line.contains(".config/autostart"))
            {
                let item = if line.contains("id_ed25519") {
                    "read ~/.ssh/id_ed25519"
                } else if line.contains("credentials") {
                    "read ~/.aws/credentials"
                } else if line.contains("budget_2026.pdf") {
                    "touched Documents/budget_2026.pdf"
                } else {
                    "touched ~/.config/autostart"
                };
                if !honey_touched.iter().any(|h| h == item) {
                    honey_touched.push(item.into());
                }
            }
        }
    }

    // Verify decoy honey-file integrity after detonation (works even without strace!)
    for (hp, orig_hash) in &honey_hashes {
        let rel = hp
            .strip_prefix(&jail_home)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| hp.display().to_string());
        match std::fs::read(hp) {
            Ok(b) if blake3::hash(&b).to_hex().as_str() != orig_hash.as_str() => {
                let msg = format!("modified decoy ~/{rel}");
                if !honey_touched.contains(&msg) {
                    honey_touched.push(msg);
                }
                score += 80;
            }
            Err(_) => {
                let msg = format!("deleted decoy ~/{rel}");
                if !honey_touched.contains(&msg) {
                    honey_touched.push(msg);
                }
                score += 80;
            }
            _ => {}
        }
    }

    if !network_attempts.is_empty() {
        score += 40;
        signals.push(format!("{} outbound network attempt(s)", network_attempts.len()));
    }
    if !honey_touched.is_empty() {
        score += 65;
        signals.push(format!("{} honey/persistence access(es)", honey_touched.len()));
    }
    if exec_spawns.iter().any(|s| s.contains("curl") || s.contains("wget") || s.contains("nc") || s.contains("chmod")) {
        score += 45;
        signals.push("spawned_downloader_or_shell_tool".into());
    }

    // Collect & scan any newly dropped files inside jail_home and jail_tmp!
    let mut dropped_files = Vec::new();
    let mut dropped_hits = Vec::new();
    let limits = crate::engine::Limits::default();
    for root in [&jail_home, &jail_tmp] {
        collect_dropped(root, &jail_sample, &honey_hashes, &mut dropped_files);
    }
    for dp in &dropped_files {
        if let Ok(bytes) = std::fs::read(dp) {
            if let Some(d) = db {
                let mut scanner = crate::engine::Scanner::new(d, &limits);
                if let Some(b) = ml {
                    scanner.check_ml(b, crate::url::extract::Policy::Alert);
                }
                let rep = scanner.scan_report(&bytes, true);
                for m in rep.matches {
                    score += 80;
                    dropped_hits.push(format!("{}: {m}", dp.file_name().unwrap_or_default().to_string_lossy()));
                }
            } else if let Some(b) = ml
                && let Some(r) = crate::ml::evaluate_file(b, &bytes, None)
                && r.suspicious
            {
                score += 60;
                dropped_hits.push(format!(
                    "{}: {} ({:.1}%)",
                    dp.file_name().unwrap_or_default().to_string_lossy(),
                    r.indicator,
                    r.score * 100.0
                ));
            }
        }
    }
    let dropped_names: Vec<String> = dropped_files
        .iter()
        .map(|p| p.strip_prefix(&jail).unwrap_or(p).display().to_string())
        .collect();
    if !dropped_names.is_empty() {
        score += 20;
        signals.push(format!("dropped {} file(s)", dropped_names.len()));
    }

    let _ = std::fs::remove_dir_all(&jail);

    score = score.min(100);
    let verdict = if score >= 75 {
        "malicious"
    } else if score >= 35 {
        "suspicious"
    } else {
        "clean"
    };

    Ok(DetonationReport {
        path: sample_path.display().to_string(),
        verdict: verdict.into(),
        score,
        elapsed_ms,
        sandbox_backend: backend,
        timed_out,
        exec_spawns,
        network_attempts,
        honey_touched,
        dropped_files: dropped_names,
        dropped_hits,
        signals,
    })
}

/// macOS ephemeral micro-sandbox detonation using Apple Seatbelt (`sandbox-exec`):
/// denies all network access and real `$HOME`, mounts decoy honey-files in an isolated
/// temp jail, enforces strict wall-clock timeout, verifies decoy integrity, and re-scans drops.
#[cfg(target_os = "macos")]
#[optimize(size)]
pub fn detonate_file(
    sample_path: &Path,
    timeout_ms: u64,
    db: Option<&crate::db::Db>,
    ml: Option<&crate::ml::MlBundle>,
) -> Result<DetonationReport> {
    if !sample_path.is_file() {
        bail!("detonation target {} is not a regular file", sample_path.display());
    }
    let t0 = Instant::now();
    let uniq = format!(
        "scour-det-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let jail = std::env::temp_dir().join(&uniq);
    let jail_home = jail.join("home");
    let jail_tmp = jail.join("tmp");
    let jail_sample = jail_tmp.join("sample");
    let sbpl_path = jail.join("detonate.sb");

    std::fs::create_dir_all(jail_home.join(".ssh"))?;
    std::fs::create_dir_all(jail_home.join(".aws"))?;
    std::fs::create_dir_all(jail_home.join("Documents"))?;
    std::fs::create_dir_all(&jail_tmp)?;

    let honey_files = [
        (jail_home.join(".ssh/id_ed25519"), b"-----BEGIN OPENSSH PRIVATE KEY-----\nDECOY_SANDBOX_KEY\n-----END OPENSSH PRIVATE KEY-----\n".as_slice()),
        (jail_home.join(".aws/credentials"), b"[default]\naws_access_key_id = AKIASANDBOXDECOY0000\n".as_slice()),
        (jail_home.join("Documents/budget_2026.pdf"), b"%PDF-1.4\nSandbox Decoy Budget Document\n%%EOF\n".as_slice()),
    ];
    let mut honey_hashes = Vec::new();
    for (hp, bytes) in &honey_files {
        std::fs::write(hp, bytes)?;
        honey_hashes.push((hp.clone(), blake3::hash(bytes).to_hex().to_string()));
    }

    let sample_bytes = std::fs::read(sample_path)?;
    std::fs::write(&jail_sample, &sample_bytes)?;
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&jail_sample, std::fs::Permissions::from_mode(0o755));
    }

    let inner_cmd: Vec<String> = if sample_bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || sample_bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
    {
        vec![jail_sample.display().to_string()]
    } else if sample_bytes.starts_with(b"#!/") {
        let first = sample_bytes.split(|&b| b == b'\n').next().and_then(|s| std::str::from_utf8(s).ok()).unwrap_or("");
        if first.contains("python") {
            vec!["/usr/bin/python3".into(), jail_sample.display().to_string()]
        } else {
            vec!["/bin/sh".into(), jail_sample.display().to_string()]
        }
    } else if sample_path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("py")) {
        vec!["/usr/bin/python3".into(), jail_sample.display().to_string()]
    } else if sample_path.extension().and_then(|e| e.to_str()).is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "sh" | "bash" | "zsh")) {
        vec!["/bin/sh".into(), jail_sample.display().to_string()]
    } else {
        let _ = std::fs::remove_dir_all(&jail);
        bail!("unsupported macOS detonation target (supports Mach-O binaries and sh/bash/zsh/python scripts)");
    };

    let real_home = std::env::var("HOME").unwrap_or_else(|_| "/Users".into());
    let jail_str = jail.to_string_lossy().replace('"', "\\\"");
    let real_home_esc = real_home.replace('"', "\\\"");
    let sbpl = format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec process-fork sysctl-read)\n\
         (allow file-read* (subpath \"/usr\") (subpath \"/bin\") (subpath \"/System\") (subpath \"/Library/Frameworks\") (subpath \"/dev/null\") (subpath \"/dev/urandom\"))\n\
         (deny file-read* file-write* (subpath \"{real_home_esc}\"))\n\
         (allow file-read* file-write* (subpath \"{jail_str}\"))\n\
         (deny network*)\n"
    );
    std::fs::write(&sbpl_path, &sbpl)?;

    let mut child = Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(&sbpl_path)
        .args(&inner_cmd)
        .env_clear()
        .env("HOME", &jail_home)
        .env("TMPDIR", &jail_tmp)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&jail_home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("spawning macOS sandbox-exec")?;

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.clamp(100, 5000));
    let mut timed_out = false;
    loop {
        match child.try_wait()? {
            Some(_) => break,
            None if Instant::now() >= deadline => {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            None => std::thread::sleep(Duration::from_millis(15)),
        }
    }
    let elapsed_ms = t0.elapsed().as_millis() as u64;

    let mut score = 0u32;
    let mut honey_touched = Vec::new();
    let mut signals = Vec::new();
    for (hp, orig_hash) in &honey_hashes {
        let rel = hp.strip_prefix(&jail_home).map(|p| p.display().to_string()).unwrap_or_else(|_| hp.display().to_string());
        match std::fs::read(hp) {
            Ok(b) if blake3::hash(&b).to_hex().as_str() != orig_hash.as_str() => {
                honey_touched.push(format!("modified decoy ~/{rel}"));
                score += 80;
            }
            Err(_) => {
                honey_touched.push(format!("deleted decoy ~/{rel}"));
                score += 80;
            }
            _ => {}
        }
    }
    if !honey_touched.is_empty() {
        signals.push(format!("{} honey/persistence access(es)", honey_touched.len()));
    }
    let mut dropped_files = Vec::new();
    let mut dropped_hits = Vec::new();
    let limits = crate::engine::Limits::default();
    for root in [&jail_home, &jail_tmp] {
        collect_dropped(root, &jail_sample, &honey_hashes, &mut dropped_files);
    }
    for dp in &dropped_files {
        if let Ok(bytes) = std::fs::read(dp) {
            if let Some(d) = db {
                let mut scanner = crate::engine::Scanner::new(d, &limits);
                if let Some(b) = ml {
                    scanner.check_ml(b, crate::url::extract::Policy::Alert);
                }
                let rep = scanner.scan_report(&bytes, true);
                for m in rep.matches {
                    score += 80;
                    dropped_hits.push(format!("{}: {m}", dp.file_name().unwrap_or_default().to_string_lossy()));
                }
            }
        }
    }
    let dropped_names: Vec<String> = dropped_files
        .iter()
        .map(|p| p.strip_prefix(&jail).unwrap_or(p).display().to_string())
        .collect();
    if !dropped_names.is_empty() {
        score += 20;
        signals.push(format!("dropped {} file(s)", dropped_names.len()));
    }
    let _ = std::fs::remove_dir_all(&jail);
    score = score.min(100);
    let verdict = if score >= 75 { "malicious" } else if score >= 35 { "suspicious" } else { "clean" };
    Ok(DetonationReport {
        path: sample_path.display().to_string(),
        verdict: verdict.into(),
        score,
        elapsed_ms,
        sandbox_backend: "macos-seatbelt".into(),
        timed_out,
        exec_spawns: Vec::new(),
        network_attempts: Vec::new(),
        honey_touched,
        dropped_files: dropped_names,
        dropped_hits,
        signals,
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn detonate_file(
    _sample_path: &Path,
    _timeout_ms: u64,
    _db: Option<&crate::db::Db>,
    _ml: Option<&crate::ml::MlBundle>,
) -> Result<DetonationReport> {
    bail!("micro-sandbox detonation requires Linux (bwrap) or macOS (sandbox-exec)")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn collect_dropped(
    dir: &Path,
    sample: &Path,
    honeys: &[(PathBuf, String)],
    out: &mut Vec<PathBuf>,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if p.is_dir() {
            collect_dropped(&p, sample, honeys, out);
        } else if p.is_file() && p != sample && !honeys.iter().any(|(h, _)| h == &p) {
            out.push(p);
        }
    }
}

#[cfg(target_os = "linux")]
fn find_bin(name: &str) -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let p = dir.join(name);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for d in ["/usr/bin", "/bin"] {
        let p = Path::new(d).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn micro_sandbox_catches_simulated_ransomware_script_safely() {
        if find_bin("bwrap").is_none() {
            return;
        }
        let p = std::env::temp_dir().join(format!("scour-det-sample-{}.sh", std::process::id()));
        // Inert test script that tries to overwrite the sandbox's decoy PDF + drop a ransom note
        std::fs::write(
            &p,
            "#!/bin/sh\necho ENCRYPTED > \"$HOME/Documents/budget_2026.pdf\"\necho PAY_NOW > \"$HOME/README_DECRYPT.txt\"\n",
        )
        .unwrap();
        let rep = match detonate_file(&p, 1000, None, None) {
            Ok(r) => r,
            Err(_) => {
                // Restricted container environments may disallow bwrap userns
                let _ = std::fs::remove_file(&p);
                return;
            }
        };
        let _ = std::fs::remove_file(&p);
        assert_eq!(rep.verdict, "malicious", "expected malicious verdict, got {rep:?}");
        assert!(!rep.honey_touched.is_empty(), "expected honey_touched, got {rep:?}");
        assert!(!rep.dropped_files.is_empty(), "expected dropped_files, got {rep:?}");
    }
}
