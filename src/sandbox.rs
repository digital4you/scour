//! In-process Linux Landlock (ABI v1–v8) self-sandboxing.
//!
//! Applied right after `scour serve` opens the database and binds its listening
//! sockets, and BEFORE worker threads are spawned (so every thread inherits the
//! restriction). Requires zero external crates and zero root privileges.
//!
//! Defenses enforced at the Linux kernel LSM layer:
//! - ABI v1–v5: Filesystem allowlist (read-only DB dir + `/proc/self`, read-write
//!   no-exec `--tmpdir`, optional Unix socket dir; everything else returns `EACCES`).
//! - ABI v4+:   Zero outbound TCP `connect()` and zero new TCP `bind()`, blocking
//!   reverse shells, SSRF, C2 callbacks, and cloud metadata access even when the
//!   HTTP REST API is exposed.
//! - ABI v6+:   Abstract Unix socket and cross-sandbox signal scoping.

use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SandboxMode {
    /// Enforce Landlock net + IPC/signal scoping always; also enforce Landlock FS
    /// when running in HTTP-only mode (no `clamd` path-scanning socket/TCP).
    Auto,
    /// Enforce full Landlock FS + net + IPC/signal scoping (fail-closed if unsupported)
    /// and disable `SCAN`/`CONTSCAN`/`MULTISCAN`/`ALLMATCHSCAN` path-scanning commands.
    Strict,
    /// Disable Landlock self-sandboxing.
    Off,
}

impl SandboxMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "strict" => Ok(Self::Strict),
            "off" | "none" | "disabled" => Ok(Self::Off),
            _ => bail!("invalid --sandbox value {s:?} (expected auto|strict|off)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxReport {
    pub active: bool,
    pub abi: i32,
    pub fs_restricted: bool,
    pub net_restricted: bool,
    pub scope_restricted: bool,
}

#[cfg(target_os = "linux")]
pub fn apply(
    mode: SandboxMode,
    restrict_fs: bool,
    ro_paths: &[&Path],
    rw_tmp_paths: &[&Path],
    sock_dirs: &[&Path],
) -> Result<SandboxReport> {
    if mode == SandboxMode::Off {
        return Ok(SandboxReport { active: false, abi: 0, fs_restricted: false, net_restricted: false, scope_restricted: false });
    }

    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

    // Filesystem access rights (Linux UAPI <linux/landlock.h>)
    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13;    // ABI v2
    const FS_TRUNCATE: u64 = 1 << 14; // ABI v3
    const FS_IOCTL_DEV: u64 = 1 << 15; // ABI v5

    const NET_BIND_TCP: u64 = 1 << 0;    // ABI v4
    const NET_CONNECT_TCP: u64 = 1 << 1; // ABI v4

    const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0; // ABI v6
    const SCOPE_SIGNAL: u64 = 1 << 1;               // ABI v6

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }

    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    } as i32;

    if abi <= 0 {
        if mode == SandboxMode::Strict {
            bail!("--sandbox=strict requested, but Linux Landlock is not supported by this kernel");
        }
        return Ok(SandboxReport { active: false, abi: 0, fs_restricted: false, net_restricted: false, scope_restricted: false });
    }

    let mut handled_fs: u64 = 0;
    if restrict_fs {
        handled_fs = FS_EXECUTE
            | FS_WRITE_FILE
            | FS_READ_FILE
            | FS_READ_DIR
            | FS_REMOVE_DIR
            | FS_REMOVE_FILE
            | FS_MAKE_CHAR
            | FS_MAKE_DIR
            | FS_MAKE_REG
            | FS_MAKE_SOCK
            | FS_MAKE_FIFO
            | FS_MAKE_BLOCK
            | FS_MAKE_SYM;
        if abi >= 2 { handled_fs |= FS_REFER; }
        if abi >= 3 { handled_fs |= FS_TRUNCATE; }
        if abi >= 5 { handled_fs |= FS_IOCTL_DEV; }
    }

    let handled_net: u64 = if abi >= 4 { NET_BIND_TCP | NET_CONNECT_TCP } else { 0 };
    let scoped: u64 = if abi >= 6 { SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL } else { 0 };

    if handled_fs == 0 && handled_net == 0 && scoped == 0 {
        return Ok(SandboxReport { active: false, abi, fs_restricted: false, net_restricted: false, scope_restricted: false });
    }

    let attr = RulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
        scoped,
    };
    let attr_size: usize = if abi >= 6 {
        24
    } else if abi >= 4 {
        16
    } else {
        8
    };

    let rs_fd = unsafe {
        libc::syscall(libc::SYS_landlock_create_ruleset, &attr as *const RulesetAttr, attr_size, 0u32)
    } as i32;
    if rs_fd < 0 {
        let err = std::io::Error::last_os_error();
        if mode == SandboxMode::Strict {
            bail!("landlock_create_ruleset failed: {err}");
        }
        return Ok(SandboxReport { active: false, abi, fs_restricted: false, net_restricted: false, scope_restricted: false });
    }

    let add_path = |p: &Path, allowed: u64| {
        let Ok(cpath) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else { return };
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let is_dir = unsafe { libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR };
        let mut mask = allowed & handled_fs;
        if !is_dir {
            // Landlock rejects directory-only rights on regular files!
            mask &= FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
        }
        if mask != 0 {
            let rule = PathBeneathAttr { allowed_access: mask, parent_fd: fd };
            unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    rs_fd,
                    LANDLOCK_RULE_PATH_BENEATH,
                    &rule as *const PathBeneathAttr,
                    0u32,
                );
            }
        }
        unsafe { libc::close(fd) };
    };

    if restrict_fs {
        let ro_mask = FS_READ_FILE | FS_READ_DIR;
        let rw_tmp_mask = FS_READ_FILE | FS_READ_DIR | FS_WRITE_FILE | FS_REMOVE_FILE | FS_REMOVE_DIR | FS_MAKE_REG | FS_MAKE_DIR | FS_TRUNCATE;
        let sock_mask = FS_READ_FILE | FS_READ_DIR | FS_WRITE_FILE | FS_REMOVE_FILE | FS_MAKE_SOCK;

        for p in ro_paths {
            add_path(p, ro_mask);
        }
        // Allow reading /proc/self for `memstats()` telemetry (strictly read-only, no execute)
        add_path(Path::new("/proc/self"), ro_mask);
        for p in rw_tmp_paths {
            add_path(p, rw_tmp_mask);
        }
        for p in sock_dirs {
            add_path(p, sock_mask);
        }
    }

    // Ensure PR_SET_NO_NEW_PRIVS is set (required by landlock_restrict_self)
    unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rs_fd, 0u32) };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(rs_fd) };
    if rc != 0 {
        if mode == SandboxMode::Strict {
            bail!("landlock_restrict_self failed: {err}");
        }
        return Ok(SandboxReport { active: false, abi, fs_restricted: false, net_restricted: false, scope_restricted: false });
    }

    Ok(SandboxReport {
        active: true,
        abi,
        fs_restricted: restrict_fs,
        net_restricted: handled_net != 0,
        scope_restricted: scoped != 0,
    })
}

/// Apply Linux Landlock confinement tailored for `scour confine --profile P -- CMD...`:
/// allows executing binaries inside `ro_exec_paths` (`/usr`, `/lib`, `/bin`, `/etc`),
/// read-only access to `ro_data_paths`, read-write (no-exec) to `rw_paths`, and optional
/// full TCP network isolation (`block_net`). Everything else (e.g. `~/.ssh`, `~/.aws`,
/// `~/.gnupg`, `~/.config/autostart`) returns `EACCES` at the kernel LSM layer.
#[cfg(target_os = "linux")]
pub fn apply_confined(
    ro_exec_paths: &[&Path],
    ro_data_paths: &[&Path],
    rw_paths: &[&Path],
    block_net: bool,
) -> Result<SandboxReport> {
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
    const FS_EXECUTE: u64 = 1 << 0;
    const FS_WRITE_FILE: u64 = 1 << 1;
    const FS_READ_FILE: u64 = 1 << 2;
    const FS_READ_DIR: u64 = 1 << 3;
    const FS_REMOVE_DIR: u64 = 1 << 4;
    const FS_REMOVE_FILE: u64 = 1 << 5;
    const FS_MAKE_CHAR: u64 = 1 << 6;
    const FS_MAKE_DIR: u64 = 1 << 7;
    const FS_MAKE_REG: u64 = 1 << 8;
    const FS_MAKE_SOCK: u64 = 1 << 9;
    const FS_MAKE_FIFO: u64 = 1 << 10;
    const FS_MAKE_BLOCK: u64 = 1 << 11;
    const FS_MAKE_SYM: u64 = 1 << 12;
    const FS_REFER: u64 = 1 << 13;
    const FS_TRUNCATE: u64 = 1 << 14;
    const FS_IOCTL_DEV: u64 = 1 << 15;
    const NET_BIND_TCP: u64 = 1 << 0;
    const NET_CONNECT_TCP: u64 = 1 << 1;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
        handled_access_net: u64,
        scoped: u64,
    }
    #[repr(C, packed)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    } as i32;
    if abi <= 0 {
        bail!("Linux Landlock is not supported by this kernel");
    }

    let mut handled_fs = FS_EXECUTE
        | FS_WRITE_FILE
        | FS_READ_FILE
        | FS_READ_DIR
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    if abi >= 2 { handled_fs |= FS_REFER; }
    if abi >= 3 { handled_fs |= FS_TRUNCATE; }
    if abi >= 5 { handled_fs |= FS_IOCTL_DEV; }

    let handled_net = if block_net && abi >= 4 { NET_BIND_TCP | NET_CONNECT_TCP } else { 0 };
    let attr = RulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: handled_net,
        scoped: 0,
    };
    let attr_size = if abi >= 4 { 16 } else { 8 };
    let rs_fd = unsafe {
        libc::syscall(libc::SYS_landlock_create_ruleset, &attr as *const RulesetAttr, attr_size, 0u32)
    } as i32;
    if rs_fd < 0 {
        bail!("landlock_create_ruleset failed: {}", std::io::Error::last_os_error());
    }

    let add_path = |p: &Path, allowed: u64| {
        let Ok(cpath) = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()) else { return };
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            return;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let is_dir = unsafe { libc::fstat(fd, &mut st) == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR };
        let mut mask = allowed & handled_fs;
        if !is_dir {
            mask &= FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;
        }
        if mask != 0 {
            let rule = PathBeneathAttr { allowed_access: mask, parent_fd: fd };
            unsafe {
                libc::syscall(libc::SYS_landlock_add_rule, rs_fd, LANDLOCK_RULE_PATH_BENEATH, &rule as *const PathBeneathAttr, 0u32);
            }
        }
        unsafe { libc::close(fd) };
    };

    let exec_mask = FS_READ_FILE | FS_READ_DIR | FS_EXECUTE;
    let ro_mask = FS_READ_FILE | FS_READ_DIR;
    let rw_mask = FS_READ_FILE | FS_READ_DIR | FS_WRITE_FILE | FS_REMOVE_FILE | FS_REMOVE_DIR | FS_MAKE_REG | FS_MAKE_DIR | FS_TRUNCATE | FS_MAKE_SYM | FS_REFER;

    for p in ro_exec_paths {
        add_path(p, exec_mask);
    }
    for p in ro_data_paths {
        add_path(p, ro_mask);
    }
    add_path(Path::new("/proc/self"), ro_mask);
    add_path(Path::new("/dev/null"), FS_READ_FILE | FS_WRITE_FILE);
    add_path(Path::new("/dev/urandom"), FS_READ_FILE);
    add_path(Path::new("/dev/zero"), FS_READ_FILE);
    for p in rw_paths {
        add_path(p, rw_mask);
    }

    unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rs_fd, 0u32) };
    let err = std::io::Error::last_os_error();
    unsafe { libc::close(rs_fd) };
    if rc != 0 {
        bail!("landlock_restrict_self failed: {err}");
    }
    Ok(SandboxReport {
        active: true,
        abi,
        fs_restricted: true,
        net_restricted: handled_net != 0,
        scope_restricted: false,
    })
}

/// Generate a macOS Seatbelt (SBPL) profile for Vault Shield / Confine sandboxing.
pub fn generate_macos_sbpl(
    home: &Path,
    deny_paths: &[PathBuf],
    block_net: bool,
) -> String {
    let esc = |p: &Path| {
        p.to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    };
    let mut s = String::from("(version 1)\n(allow default)\n");
    if block_net {
        s.push_str("(deny network-outbound)\n(deny network-inbound)\n(allow network* (local unix))\n");
    }
    for dp in deny_paths {
        let ep = esc(dp);
        s.push_str(&format!("(deny file-read* file-write* (subpath \"{ep}\"))\n"));
    }
    // Always protect macOS persistence & keychains
    for rel in [
        "Library/Keychains",
        "Library/LaunchAgents",
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
    ] {
        let p = home.join(rel);
        let ep = esc(&p);
        s.push_str(&format!("(deny file-read* file-write* (subpath \"{ep}\"))\n"));
    }
    s
}

#[cfg(not(target_os = "linux"))]
pub fn apply_confined(
    _ro_exec_paths: &[&Path],
    _ro_data_paths: &[&Path],
    _rw_paths: &[&Path],
    _block_net: bool,
) -> Result<SandboxReport> {
    bail!("in-process Landlock confinement requires Linux (use `scour shield` for macOS Seatbelt)")
}

#[cfg(not(target_os = "linux"))]
pub fn apply(
    mode: SandboxMode,
    _restrict_fs: bool,
    _ro_paths: &[&Path],
    _rw_tmp_paths: &[&Path],
    _sock_dirs: &[&Path],
) -> Result<SandboxReport> {
    if mode == SandboxMode::Strict {
        bail!("--sandbox=strict requires Linux Landlock");
    }
    Ok(SandboxReport { active: false, abi: 0, fs_restricted: false, net_restricted: false, scope_restricted: false })
}
