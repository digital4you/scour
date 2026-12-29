//! Non-blocking Audit Log (JSONL with size rotation), Syslog (RFC 5424 + ArcSight CEF),
//! and Webhook Alert Dispatcher (ntfy, Gotify, Slack, Discord, generic SIEM JSON).
//!
//! Designed so slow/unreachable external endpoints NEVER stall scanning threads: events
//! are dispatched through a bounded channel to a dedicated background thread.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_QUEUE: usize = 512;
const DEFAULT_ROTATE_BYTES: u64 = 50 << 20; // 50 MiB

#[derive(Clone, Debug, Default)]
pub struct AuditConfig {
    pub jsonl_path: Option<PathBuf>,
    pub webhook_url: Option<String>,
    pub syslog_addr: Option<String>,
}

impl AuditConfig {
    pub fn is_enabled(&self) -> bool {
        self.jsonl_path.is_some() || self.webhook_url.is_some() || self.syslog_addr.is_some()
    }
}

#[derive(Clone, Debug)]
pub struct AuditEvent {
    pub timestamp: u64,
    pub source: String,
    pub event_type: String,
    pub severity: String,
    pub target: String,
    pub blake3: String,
    pub size: u64,
    pub matches: Vec<String>,
    pub detail: String,
}

impl AuditEvent {
    pub fn to_jsonl(&self) -> String {
        let q = crate::http::json_escape;
        let ms = self.matches.iter().map(|m| q(m)).collect::<Vec<_>>().join(",");
        format!(
            "{{\"timestamp\":{},\"source\":{},\"event\":{},\"severity\":{},\"target\":{},\"blake3\":{},\"size\":{},\"matches\":[{ms}],\"detail\":{}}}",
            self.timestamp,
            q(&self.source),
            q(&self.event_type),
            q(&self.severity),
            q(&self.target),
            q(&self.blake3),
            self.size,
            q(&self.detail),
        )
    }

    /// Format as RFC 5424 syslog with ArcSight CEF payload (compatible with Wazuh, Splunk, QRadar, Loki).
    pub fn to_syslog_cef(&self) -> String {
        let pri = match self.severity.as_str() {
            "critical" => 130, // local0.crit
            "high" => 131,     // local0.err
            "medium" => 132,   // local0.warning
            _ => 134,          // local0.info
        };
        let sev_num = match self.severity.as_str() {
            "critical" => 10,
            "high" => 8,
            "medium" => 5,
            _ => 2,
        };
        let esc = |s: &str| {
            s.replace('\\', "\\\\")
                .replace('|', "\\|")
                .replace('=', "\\=")
                .replace('\n', " ")
                .replace('\r', "")
        };
        let sig_name = self
            .matches
            .first()
            .map(|s| s.as_str())
            .unwrap_or(&self.event_type);
        format!(
            "<{pri}>1 {} scour-host scour {} {} - CEF:0|digital4you|scour|{}|{}|{}|{sev_num}|src={} fname={} fileHash={} fsize={} msg={}",
            self.timestamp,
            std::process::id(),
            esc(&self.event_type),
            env!("CARGO_PKG_VERSION"),
            esc(&self.event_type),
            esc(sig_name),
            esc(&self.source),
            esc(&self.target),
            esc(&self.blake3),
            self.size,
            esc(&self.detail),
        )
    }
}

pub struct AuditSink {
    tx: mpsc::SyncSender<AuditEvent>,
    cfg: Arc<Mutex<AuditConfig>>,
}

impl AuditSink {
    pub fn start(cfg: AuditConfig) -> Arc<Self> {
        let (tx, rx) = mpsc::sync_channel::<AuditEvent>(MAX_QUEUE);
        let shared_cfg = Arc::new(Mutex::new(cfg));
        let bg_cfg = shared_cfg.clone();
        std::thread::spawn(move || worker_loop(rx, bg_cfg));
        Arc::new(Self { tx, cfg: shared_cfg })
    }

    pub fn update_config(&self, cfg: AuditConfig) {
        if let Ok(mut g) = self.cfg.lock() {
            *g = cfg;
        }
    }

    pub fn config(&self) -> AuditConfig {
        self.cfg.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn emit(&self, ev: AuditEvent) {
        let _ = self.tx.try_send(ev);
    }

    pub fn emit_detection(&self, source: &str, target: &str, blake3: &str, size: u64, matches: &[String]) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.emit(AuditEvent {
            timestamp: ts,
            source: source.to_string(),
            event_type: "malware_detection".to_string(),
            severity: "high".to_string(),
            target: target.to_string(),
            blake3: blake3.to_string(),
            size,
            matches: matches.to_vec(),
            detail: matches.join(", "),
        });
    }
}

fn worker_loop(rx: mpsc::Receiver<AuditEvent>, cfg_lock: Arc<Mutex<AuditConfig>>) {
    let udp = UdpSocket::bind("0.0.0.0:0").ok();
    while let Ok(ev) = rx.recv() {
        let cfg = cfg_lock.lock().map(|g| g.clone()).unwrap_or_default();

        // 1. Append JSONL with simple size rotation (.1)
        if let Some(path) = &cfg.jsonl_path {
            let _ = append_jsonl(path, &ev.to_jsonl());
        }

        // 2. UDP Syslog (RFC 5424 + CEF)
        if let (Some(addr), Some(sock)) = (&cfg.syslog_addr, &udp) {
            let msg = ev.to_syslog_cef();
            let _ = sock.send_to(msg.as_bytes(), addr);
        }

        // 3. Optional Webhook POST (requires `endpoint` feature with ureq)
        #[cfg(feature = "endpoint")]
        if let Some(url) = &cfg.webhook_url {
            if !url.trim().is_empty() {
                let _ = post_webhook(url, &ev);
            }
        }
    }
}

fn append_jsonl(path: &PathBuf, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(md) = std::fs::metadata(path)
        && md.len() >= DEFAULT_ROTATE_BYTES
    {
        let rotated = PathBuf::from(format!("{}.1", path.display()));
        let _ = std::fs::rename(path, rotated);
    }
    let mut f: File = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{line}")?;
    Ok(())
}

#[cfg(feature = "endpoint")]
fn post_webhook(url: &str, ev: &AuditEvent) -> anyhow::Result<()> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(6)))
        .http_status_as_error(false)
        .build()
        .into();

    let low = url.to_ascii_lowercase();
    let title = format!("Scour Alert [{}]: {}", ev.severity.to_uppercase(), ev.event_type);
    let summary = format!("{} -> {} ({})", ev.source, ev.target, ev.detail);

    if low.contains("ntfy.sh") || low.contains("/ntfy") {
        let _ = agent
            .post(url)
            .header("Title", &title)
            .header("Priority", if ev.severity == "critical" || ev.severity == "high" { "urgent" } else { "default" })
            .header("Tags", "shield,warning")
            .send(summary.as_bytes())?;
    } else if low.contains("hooks.slack.com") {
        let body = format!("{{\"text\":{}}}", crate::http::json_escape(&format!("*{title}*\n{summary}")));
        let _ = agent.post(url).header("Content-Type", "application/json").send(body.as_bytes())?;
    } else if low.contains("discord.com/api/webhooks") {
        let body = format!("{{\"content\":{}}}", crate::http::json_escape(&format!("**{title}**\n{summary}")));
        let _ = agent.post(url).header("Content-Type", "application/json").send(body.as_bytes())?;
    } else {
        let body = ev.to_jsonl();
        let _ = agent.post(url).header("Content-Type", "application/json").send(body.as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_sink_writes_jsonl_and_formats_cef() {
        let tmp = std::env::temp_dir().join(format!("scour-audit-test-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let sink = AuditSink::start(AuditConfig {
            jsonl_path: Some(tmp.clone()),
            webhook_url: None,
            syslog_addr: None,
        });
        sink.emit_detection("http", "invoice.pdf", "abcd1234", 4096, &["PDF.Exploit.JS".into()]);
        std::thread::sleep(std::time::Duration::from_millis(80));
        let content = std::fs::read_to_string(&tmp).unwrap();
        assert!(content.contains("\"event\":\"malware_detection\""));
        assert!(content.contains("PDF.Exploit.JS"));
        let _ = std::fs::remove_file(&tmp);

        let ev = AuditEvent {
            timestamp: 1700000000,
            source: "icap".into(),
            event_type: "malware_detection".into(),
            severity: "high".into(),
            target: "/upload.exe".into(),
            blake3: "deadbeef".into(),
            size: 123,
            matches: vec!["Win.Trojan.Test".into()],
            detail: "Win.Trojan.Test".into(),
        };
        let cef = ev.to_syslog_cef();
        assert!(cef.contains("CEF:0|digital4you|scour|"));
        assert!(cef.contains("fileHash=deadbeef"));
    }
}
