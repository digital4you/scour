//! Layer 8: Kernel Network Telemetry, eBPF Capability Probe, Live Attack Graph & Outbound Guard.
//!
//! Zero-C-dependency pure-Rust kernel socket & lineage correlator (Linux + macOS):
//! - Linux: correlates `/proc/net/{tcp,tcp6,udp,udp6}` socket inodes with `/proc/<pid>/fd/*`
//!   and parent-child process lineage.
//! - macOS: correlates active TCP/UDP sockets via `lsof -nP -iTCP -iUDP` + `ps` parent lineage.
//! - Threat-intel correlation: cross-checks every remote destination IP against Scour's loaded
//!   local `.scurl` URL/IP blocklist database (Feodo botnet C2 IPs, ThreatFox IOCs, etc.) in
//!   microseconds with zero network lookups!
//! - Active Enforcement: when `enforcement_mode == "enforce"`, flags blocked apps and C2-listed
//!   non-protected processes for immediate `SIGSTOP` freeze + alert emission.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::collections::HashSet;
#[cfg(target_os = "linux")]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

const C2_SUSPICIOUS_PORTS: &[u16] = &[4444, 4445, 1337, 31337, 9001, 9002, 5555, 6666, 6667, 12345, 50050];

const SHELL_OR_LOLBIN: &[&str] = &[
    "sh", "bash", "dash", "zsh", "fish", "nc", "ncat", "netcat", "socat", "perl", "php",
];

#[derive(Clone, Debug, Default)]
pub struct EbpfCapability {
    pub kernel_release: String,
    pub btf_available: bool,
    pub bpf_lsm_enabled: bool,
    pub cap_bpf: bool,
    pub cap_perfmon: bool,
    pub cap_net_admin: bool,
    pub active_sensor: &'static str,
}

impl EbpfCapability {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        format!(
            "{{\"kernel_release\":{},\"btf_available\":{},\"bpf_lsm_enabled\":{},\"cap_bpf\":{},\"cap_perfmon\":{},\"cap_net_admin\":{},\"active_sensor\":{}}}",
            q(&self.kernel_release),
            self.btf_available,
            self.bpf_lsm_enabled,
            self.cap_bpf,
            self.cap_perfmon,
            self.cap_net_admin,
            q(self.active_sensor)
        )
    }
}

#[derive(Clone, Debug)]
pub struct NetConnection {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub parent_comm: String,
    pub exe: String,
    pub proto: &'static str,
    pub local_addr: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: &'static str,
    pub risk_score: u32,
    pub risk_signals: Vec<String>,
    pub policy_action: &'static str,
    pub threat_feed: Option<String>,
}

impl NetConnection {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let sigs = self.risk_signals.iter().map(|s| q(s)).collect::<Vec<_>>().join(",");
        let feed_j = self.threat_feed.as_deref().map(q).unwrap_or_else(|| "null".into());
        format!(
            "{{\"pid\":{},\"ppid\":{},\"comm\":{},\"parent_comm\":{},\"exe\":{},\"proto\":{},\"local_addr\":{},\"remote_addr\":{},\"remote_port\":{},\"state\":{},\"risk_score\":{},\"policy_action\":{},\"threat_feed\":{feed_j},\"risk_signals\":[{sigs}]}}",
            self.pid,
            self.ppid,
            q(&self.comm),
            q(&self.parent_comm),
            q(&self.exe),
            q(self.proto),
            q(&self.local_addr),
            q(&self.remote_addr),
            self.remote_port,
            q(self.state),
            self.risk_score,
            q(self.policy_action),
        )
    }
}

#[derive(Clone, Debug)]
pub struct AttackGraphSnapshot {
    pub timestamp: u64,
    pub enforcement_mode: String,
    pub ebpf: EbpfCapability,
    pub url_db_correlated: bool,
    pub total_connections: usize,
    pub flagged_connections: usize,
    pub connections: Vec<NetConnection>,
}

impl AttackGraphSnapshot {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let items = self.connections.iter().map(|c| c.to_json()).collect::<Vec<_>>().join(",");
        format!(
            "{{\"timestamp\":{},\"enforcement_mode\":{},\"ebpf\":{},\"url_db_correlated\":{},\"total_connections\":{},\"flagged_connections\":{},\"connections\":[{items}]}}",
            self.timestamp,
            q(&self.enforcement_mode),
            self.ebpf.to_json(),
            self.url_db_correlated,
            self.total_connections,
            self.flagged_connections,
        )
    }

    /// Return connections that violate active outbound policy or match a C2 threat-intel feed
    /// when `enforcement_mode == "enforce"`.
    pub fn enforcement_targets(&self) -> Vec<&NetConnection> {
        if self.enforcement_mode != "enforce" {
            return Vec::new();
        }
        self.connections
            .iter()
            .filter(|c| c.policy_action == "block" || c.threat_feed.is_some())
            .collect()
    }
}

/// Probe host kernel telemetry capability (Linux eBPF/BTF/BPF-LSM, macOS lsof/Seatbelt).
pub fn probe_ebpf_capability() -> EbpfCapability {
    #[cfg(target_os = "linux")]
    {
        let kernel_release = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string();
        let btf_available = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
        let bpf_lsm_enabled = std::fs::read_to_string("/sys/kernel/security/lsm")
            .unwrap_or_default()
            .split(',')
            .any(|s| s.trim() == "bpf");
        let cap_eff = std::fs::read_to_string("/proc/self/status")
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
            .unwrap_or(0);
        let cap_sys_admin = (cap_eff & (1u64 << 21)) != 0;
        let cap_net_admin = (cap_eff & (1u64 << 12)) != 0;
        let cap_perfmon = cap_sys_admin || (cap_eff & (1u64 << 38)) != 0;
        let cap_bpf = cap_sys_admin || (cap_eff & (1u64 << 39)) != 0;
        let sensor_sock = std::path::Path::new("/run/scour-sensor/sensor.sock").exists();
        let active_sensor = if sensor_sock {
            "fanotify_kernel_sensor+proc_net"
        } else if btf_available && cap_bpf && cap_perfmon {
            "ebpf_co_re_ready+proc_net"
        } else {
            "proc_net_unprivileged"
        };
        EbpfCapability {
            kernel_release,
            btf_available,
            bpf_lsm_enabled,
            cap_bpf,
            cap_perfmon,
            cap_net_admin,
            active_sensor,
        }
    }
    #[cfg(target_os = "macos")]
    {
        let kernel_release = std::process::Command::new("uname")
            .arg("-r")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_else(|| "darwin".into());
        EbpfCapability {
            kernel_release,
            active_sensor: "macos_lsof_proc",
            ..Default::default()
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        EbpfCapability {
            kernel_release: std::env::consts::OS.to_string(),
            active_sensor: "unsupported_os",
            ..Default::default()
        }
    }
}

/// Capture a live Process ↔ Socket ↔ Destination IP:Port Attack Graph snapshot.
pub fn snapshot_attack_graph(
    enforcement_mode: &str,
    blocked_apps: &HashSet<String>,
    allowed_apps: &HashSet<String>,
) -> AttackGraphSnapshot {
    snapshot_attack_graph_with_url_db(enforcement_mode, blocked_apps, allowed_apps, None)
}

/// Capture a live Attack Graph snapshot with optional local `.scurl` C2 IP correlation.
pub fn snapshot_attack_graph_with_url_db(
    enforcement_mode: &str,
    blocked_apps: &HashSet<String>,
    allowed_apps: &HashSet<String>,
    url_db: Option<&crate::url::db::UrlDb>,
) -> AttackGraphSnapshot {
    let ebpf = probe_ebpf_capability();
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);

    #[cfg(target_os = "linux")]
    let mut conns = collect_linux_connections(blocked_apps, allowed_apps);
    #[cfg(target_os = "macos")]
    let mut conns = collect_macos_connections(blocked_apps, allowed_apps);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let mut conns: Vec<NetConnection> = {
        let _ = (blocked_apps, allowed_apps);
        Vec::new()
    };

    if let Some(udb) = url_db {
        correlate_with_url_db(&mut conns, udb, blocked_apps, allowed_apps);
    }

    conns.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then_with(|| a.pid.cmp(&b.pid)));
    let flagged = conns
        .iter()
        .filter(|c| c.risk_score >= 40 || c.policy_action == "block" || c.threat_feed.is_some())
        .count();
    AttackGraphSnapshot {
        timestamp: ts,
        enforcement_mode: enforcement_mode.to_string(),
        ebpf,
        url_db_correlated: url_db.is_some(),
        total_connections: conns.len(),
        flagged_connections: flagged,
        connections: conns,
    }
}

/// Cross-check outbound connection destination IPs against the local `.scurl` database
/// (e.g., abuse.ch Feodo Tracker botnet C2 IPs, ThreatFox IOCs).
pub fn correlate_with_url_db(
    conns: &mut [NetConnection],
    url_db: &crate::url::db::UrlDb,
    blocked_apps: &HashSet<String>,
    allowed_apps: &HashSet<String>,
) {
    for c in conns.iter_mut() {
        let probe = if c.remote_addr.contains(':') {
            format!("http://[{}]:{}/", c.remote_addr, c.remote_port)
        } else {
            format!("http://{}:{}/", c.remote_addr, c.remote_port)
        };
        let rep = crate::url::lookup_with(url_db, probe.as_bytes(), false);
        if rep.status == crate::url::Status::Listed {
            if let Some(hit) = rep.levels.iter().flat_map(|l| l.hits.iter()).next() {
                c.threat_feed = Some(hit.feed.clone());
                c.risk_score = c.risk_score.saturating_add(95).min(100);
                c.risk_signals.push(format!("c2_url_db_listed:{}", hit.feed));
                let cl = c.comm.to_ascii_lowercase();
                if !allowed_apps.contains(&cl) && !allowed_apps.contains(&c.exe) {
                    c.policy_action = if blocked_apps.contains(&cl) || blocked_apps.contains(&c.exe) {
                        "block"
                    } else {
                        "alert"
                    };
                }
            }
        }
    }
}

fn score_connection(
    comm: &str,
    exe: &str,
    remote_port: u16,
    blocked_apps: &HashSet<String>,
    allowed_apps: &HashSet<String>,
) -> (u32, Vec<String>, &'static str) {
    let mut score = 0u32;
    let mut signals = Vec::new();
    let cl = comm.to_ascii_lowercase();
    let el = exe.to_ascii_lowercase();

    if C2_SUSPICIOUS_PORTS.contains(&remote_port) {
        score += 55;
        signals.push(format!("suspicious_c2_port:{remote_port}"));
    }
    if SHELL_OR_LOLBIN.contains(&cl.as_str()) {
        score += 60;
        signals.push(format!("shell_lolbin_outbound:{cl}"));
    }
    if el.contains(" (deleted)") || el.starts_with("/memfd:") {
        score += 75;
        signals.push("deleted_or_memfd_binary_outbound".into());
    }
    if el.starts_with("/tmp/") || el.starts_with("/dev/shm/") || el.starts_with("/private/tmp/") {
        score += 50;
        signals.push("temp_dir_binary_outbound".into());
    }

    let policy_action = if blocked_apps.contains(&cl) || blocked_apps.contains(exe) {
        "block"
    } else if allowed_apps.contains(&cl) || allowed_apps.contains(exe) {
        "allow"
    } else if score >= 50 {
        "alert"
    } else {
        "monitor"
    };
    (score.min(100), signals, policy_action)
}

#[cfg(target_os = "linux")]
fn collect_linux_connections(
    blocked_apps: &HashSet<String>,
    allowed_apps: &HashSet<String>,
) -> Vec<NetConnection> {
    struct ProcMeta {
        pid: u32,
        ppid: u32,
        comm: String,
        exe: String,
    }
    let mut procs: HashMap<u32, ProcMeta> = HashMap::new();
    let mut inode_to_pid: HashMap<u64, u32> = HashMap::new();

    if let Ok(entries) = std::fs::read_dir("/proc") {
        for e in entries.flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else { continue };
            let pdir = e.path();
            let Ok(stat) = std::fs::read_to_string(pdir.join("stat")) else { continue };
            let Some((comm, ppid)) = parse_comm_ppid(&stat) else { continue };
            let exe = std::fs::read_link(pdir.join("exe"))
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            if let Ok(fds) = std::fs::read_dir(pdir.join("fd")) {
                for fd in fds.flatten().take(256) {
                    if let Ok(link) = std::fs::read_link(fd.path()) {
                        let s = link.to_string_lossy();
                        if let Some(rest) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                            if let Ok(ino) = rest.parse::<u64>() {
                                inode_to_pid.entry(ino).or_insert(pid);
                            }
                        }
                    }
                }
            }
            procs.insert(pid, ProcMeta { pid, ppid, comm, exe });
        }
    }

    let mut out = Vec::new();
    for &(path, proto, is_v6) in &[
        ("/proc/net/tcp", "tcp", false),
        ("/proc/net/tcp6", "tcp6", true),
        ("/proc/net/udp", "udp", false),
        ("/proc/net/udp6", "udp6", true),
    ] {
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let st_code = u8::from_str_radix(cols[3], 16).unwrap_or(0);
            if st_code == 0x0a || st_code == 0x07 {
                continue;
            }
            let Some((loc_ip, loc_port, _)) = parse_proc_addr(cols[1], is_v6) else { continue };
            let Some((rem_ip, rem_port, is_local)) = parse_proc_addr(cols[2], is_v6) else { continue };
            if rem_port == 0 || is_local {
                continue;
            }
            let Ok(inode) = cols[9].parse::<u64>() else { continue };
            let Some(&pid) = inode_to_pid.get(&inode) else { continue };
            let Some(pm) = procs.get(&pid) else { continue };
            let parent_comm = procs.get(&pm.ppid).map(|p| p.comm.clone()).unwrap_or_default();

            let (risk_score, risk_signals, policy_action) =
                score_connection(&pm.comm, &pm.exe, rem_port, blocked_apps, allowed_apps);

            let state = match st_code {
                0x01 => "ESTABLISHED",
                0x02 => "SYN_SENT",
                0x03 => "SYN_RECV",
                0x04 => "FIN_WAIT1",
                0x05 => "FIN_WAIT2",
                0x06 => "TIME_WAIT",
                0x08 => "CLOSE_WAIT",
                _ => "ACTIVE",
            };

            out.push(NetConnection {
                pid: pm.pid,
                ppid: pm.ppid,
                comm: pm.comm.clone(),
                parent_comm,
                exe: pm.exe.clone(),
                proto,
                local_addr: format!("{loc_ip}:{loc_port}"),
                remote_addr: rem_ip,
                remote_port: rem_port,
                state,
                risk_score,
                risk_signals,
                policy_action,
                threat_feed: None,
            });
            if out.len() >= 256 {
                break;
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn collect_macos_connections(
    blocked_apps: &HashSet<String>,
    allowed_apps: &HashSet<String>,
) -> Vec<NetConnection> {
    use std::collections::HashMap;
    use std::process::Command;

    let mut ppids: HashMap<u32, (u32, String)> = HashMap::new();
    if let Ok(ps) = Command::new("ps").args(["-axo", "pid=,ppid=,comm="]).output() {
        for line in String::from_utf8_lossy(&ps.stdout).lines() {
            let mut it = line.split_whitespace();
            let (Some(p), Some(pp)) = (it.next(), it.next()) else { continue };
            let (Ok(pid), Ok(ppid)) = (p.parse::<u32>(), pp.parse::<u32>()) else { continue };
            let comm = it.collect::<Vec<_>>().join(" ");
            ppids.insert(pid, (ppid, comm));
        }
    }

    let Ok(out_cmd) = Command::new("lsof")
        .args(["-nP", "-iTCP", "-iUDP", "-F", "pcnPT"])
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out_cmd.stdout);
    let mut out = Vec::new();
    let mut cur_pid = 0u32;
    let mut cur_comm = String::new();
    let mut cur_proto: &'static str = "tcp";

    for line in text.lines() {
        let Some(tag) = line.bytes().next() else { continue };
        let val = &line[1..];
        match tag {
            b'p' => cur_pid = val.parse().unwrap_or(0),
            b'c' => cur_comm = val.to_string(),
            b'P' => cur_proto = if val.eq_ignore_ascii_case("UDP") { "udp" } else { "tcp" },
            b'n' => {
                let Some((local, remote)) = val.split_once("->") else { continue };
                let Some((rem_ip_raw, port_s)) = remote.rsplit_once(':') else { continue };
                let rem_ip = rem_ip_raw.trim_matches(|c| c == '[' || c == ']').to_string();
                let Ok(rem_port) = port_s.parse::<u16>() else { continue };
                if rem_ip == "127.0.0.1" || rem_ip == "::1" || rem_port == 0 {
                    continue;
                }
                let (ppid, exe) = ppids.get(&cur_pid).cloned().unwrap_or((0, cur_comm.clone()));
                let parent_comm = ppids
                    .get(&ppid)
                    .map(|(_, c)| c.rsplit('/').next().unwrap_or(c).to_string())
                    .unwrap_or_default();
                let (risk_score, risk_signals, policy_action) =
                    score_connection(&cur_comm, &exe, rem_port, blocked_apps, allowed_apps);
                out.push(NetConnection {
                    pid: cur_pid,
                    ppid,
                    comm: cur_comm.clone(),
                    parent_comm,
                    exe,
                    proto: cur_proto,
                    local_addr: local.to_string(),
                    remote_addr: rem_ip,
                    remote_port: rem_port,
                    state: "ESTABLISHED",
                    risk_score,
                    risk_signals,
                    policy_action,
                    threat_feed: None,
                });
                if out.len() >= 256 {
                    break;
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn parse_comm_ppid(stat: &str) -> Option<(String, u32)> {
    let l = stat.find('(')?;
    let r = stat.rfind(')')?;
    if r <= l {
        return None;
    }
    let comm = stat[l + 1..r].to_string();
    let rest: Vec<&str> = stat[r + 2..].split_whitespace().collect();
    let ppid = rest.get(1)?.parse::<u32>().ok()?;
    Some((comm, ppid))
}

#[cfg(target_os = "linux")]
fn parse_proc_addr(field: &str, is_v6: bool) -> Option<(String, u16, bool)> {
    let (ip_hex, port_hex) = field.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        let raw = u32::from_str_radix(ip_hex, 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_be_bytes().into_iter().rev().collect::<Vec<u8>>().try_into().ok().map(|b: [u8; 4]| b)?);
        let is_local = ip.is_loopback() || ip.is_unspecified();
        Some((ip.to_string(), port, is_local))
    } else if ip_hex.len() == 32 {
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        let ip = Ipv6Addr::from(bytes);
        let is_local = ip.is_loopback() || ip.is_unspecified();
        Some((ip.to_string(), port, is_local))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attack_graph_and_c2_url_db_correlation_work() {
        let snap = snapshot_attack_graph("monitor", &HashSet::new(), &HashSet::new());
        let j = snap.to_json();
        assert!(j.contains("\"ebpf\":{"));
        assert!(j.contains("\"connections\":["));

        // Build tiny .scurl with a simulated Feodo C2 IP and verify correlation + enforcement targets
        let dir = std::env::temp_dir().join(format!("scour-netgraph-c2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ip_file = dir.join("feodo.txt");
        let scurl = dir.join("urls.scurl");
        std::fs::write(&ip_file, "198.51.100.77\n").unwrap();
        crate::url::build::compile(
            &crate::url::build::CompileOptions {
                feeds: vec![crate::url::build::FeedSpec {
                    name: "feodo".into(),
                    format: crate::url::build::FeedFormat::Ips,
                    path: ip_file,
                    changed: 0,
                    may_be_static: true,
                }],
                allow_files: Vec::new(),
                default_allow: true,
                redirector_files: Vec::new(),
                default_redirectors: true,
                psl_file: None,
                popular_file: None,
                popular_top: 0,
                stale_days: 0,
            },
            &scurl,
        )
        .unwrap();
        let udb = crate::url::db::UrlDb::open(&scurl).unwrap();
        let mut conns = vec![NetConnection {
            pid: 4242,
            ppid: 1,
            comm: "beacon".into(),
            parent_comm: "sh".into(),
            exe: "/tmp/beacon".into(),
            proto: "tcp",
            local_addr: "10.0.0.2:55555".into(),
            remote_addr: "198.51.100.77".into(),
            remote_port: 443,
            state: "ESTABLISHED",
            risk_score: 50,
            risk_signals: vec!["temp_dir_binary_outbound".into()],
            policy_action: "alert",
            threat_feed: None,
        }];
        correlate_with_url_db(&mut conns, &udb, &HashSet::new(), &HashSet::new());
        assert_eq!(conns[0].threat_feed.as_deref(), Some("feodo"));
        assert_eq!(conns[0].risk_score, 100);
        let enforced = AttackGraphSnapshot {
            timestamp: 0,
            enforcement_mode: "enforce".into(),
            ebpf: EbpfCapability::default(),
            url_db_correlated: true,
            total_connections: 1,
            flagged_connections: 1,
            connections: conns,
        };
        assert_eq!(enforced.enforcement_targets().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
