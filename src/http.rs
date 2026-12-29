//! Lightweight, zero-bloat HTTP/1.1 REST API for scanning uploaded files
//! (served over TCP `--http` and/or air-gapped Unix domain socket `--http-socket`).
//!
//! Endpoints:
//!   GET  /health               -> 200 JSON {"status":"ok","version":"...","db_version":"...","sandbox":"...","uptime_s":...}
//!   GET  /stats                -> 200 JSON scan & cache metrics
//!   GET  /metrics              -> 200 Prometheus text exposition format
//!   POST /reload               -> 200 JSON live zero-downtime DB reload
//!   POST /url                  -> 200 JSON URL lookups against the local URL database
//!                                 body {"urls":["...",...]} or {"url":"..."}
//!   POST /url/reload           -> 200 JSON reload of the URL database only
//!   POST /sanitize[?query]     -> 200 sanitized file bytes (or JSON with mode=json) via Pure-Rust CDR
//!                                 Query options: strict=1, strip_prompts=1 (default 1, 0 to disable),
//!                                 reject_infected=1 (422 if malware/ML hits before CDR), mode=json|raw
//!   POST /scan[?query]         -> 200 JSON verdict + risk signals + MIME mismatch check + AI prompt shield
//!                                 (+ "urls" with listed URLs when a URL database is loaded,
//!                                 + "phishing" with phishing links found in mail)
//!                                 Query options: allmatch=1, policy=strict,
//!                                 alert_macros=1, alert_pdf_js=1, alert_svg_script=1,
//!                                 alert_polyglot=1, alert_encrypted=1, alert_mime_mismatch=1,
//!                                 alert_url=1, alert_phishing_ssl=1, alert_phishing_cloak=1,
//!                                 alert_sim=1 (similarity matches count as detections),
//!                                 alert_heur=1 (suspicious file heuristics count as detections),
//!                                 hashes=1 ("hashes": SHA-256, MD5, import hash, TLSH, ssdeep)
//!                                 (+ "similarity" when a similarity database is loaded)

use crate::engine::Limits;
use crate::server::{self, Shared, SpillBudget, Upload, UploadWriter};
use crate::url::extract::Policy;
use anyhow::{bail, Result};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const MAX_HEADER_BYTES: usize = 16 << 10;

pub enum HttpConn {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl Read for HttpConn {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            HttpConn::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            HttpConn::Unix(s) => s.read(buf),
        }
    }
}

impl Write for HttpConn {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            HttpConn::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            HttpConn::Unix(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            HttpConn::Tcp(s) => s.flush(),
            #[cfg(unix)]
            HttpConn::Unix(s) => s.flush(),
        }
    }
}

impl HttpConn {
    fn shutdown_write(&self) {
        match self {
            HttpConn::Tcp(s) => { let _ = s.shutdown(Shutdown::Write); }
            #[cfg(unix)]
            HttpConn::Unix(s) => { let _ = s.shutdown(Shutdown::Write); }
        }
    }
    fn set_read_timeout(&self, dur: Option<Duration>) {
        match self {
            HttpConn::Tcp(s) => { let _ = s.set_read_timeout(dur); }
            #[cfg(unix)]
            HttpConn::Unix(s) => { let _ = s.set_read_timeout(dur); }
        }
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn send_response(s: &mut HttpConn, status: u16, reason: &str, content_type: &str, body: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(resp.as_bytes())?;
    s.flush()
}

fn send_json(s: &mut HttpConn, status: u16, reason: &str, body: &str) -> std::io::Result<()> {
    send_response(s, status, reason, "application/json", body)
}

fn send_binary_with_headers(
    s: &mut HttpConn,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        let safe_v: String = v.chars().filter(|&c| c != '\r' && c != '\n').collect();
        head.push_str(&format!("{k}: {safe_v}\r\n"));
    }
    head.push_str("\r\n");
    s.write_all(head.as_bytes())?;
    s.write_all(body)?;
    s.flush()
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Send an early error response (e.g. 401/413) cleanly without triggering a TCP RST
/// while the client is still transmitting a large request body.
fn send_early_json(s: &mut HttpConn, status: u16, reason: &str, body: &str) -> std::io::Result<()> {
    send_json(s, status, reason, body)?;
    s.shutdown_write();
    s.set_read_timeout(Some(Duration::from_millis(150)));
    let mut drain = [0u8; 8192];
    let mut drained = 0usize;
    while drained < (8 << 20) {
        match s.read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
    Ok(())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

fn auth_ok(headers: &[(String, String)], expected_key: Option<&str>) -> bool {
    let Some(key) = expected_key else { return true };
    for (k, v) in headers {
        if k == "x-api-key" && ct_eq(v.as_bytes(), key.as_bytes()) {
            return true;
        }
        if k == "authorization" {
            if let Some(tok) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
                if ct_eq(tok.trim().as_bytes(), key.as_bytes()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Read HTTP request head (`Method Target HTTP/1.x\r\nHeaders\r\n\r\n`) and any body bytes
/// already received in the same socket read.
fn read_head<R: Read>(s: &mut R) -> Result<Option<(String, String, Vec<(String, String)>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = memchr::memmem::find(&buf, b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            bail!("HTTP headers exceed {MAX_HEADER_BYTES} bytes");
        }
        let n = s.read(&mut tmp)?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("unexpected EOF in HTTP headers");
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| anyhow::anyhow!("non-UTF8 HTTP headers"))?;
    let leftover = buf[head_end + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or_else(|| anyhow::anyhow!("empty HTTP request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or_else(|| anyhow::anyhow!("missing method"))?.to_string();
    let target = parts.next().ok_or_else(|| anyhow::anyhow!("missing target"))?.to_string();
    let mut headers = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok(Some((method, target, headers, leftover)))
}

/// Read body strictly bounded by `max_len`, spilling to a private unlinked temp file above 4 MiB.
fn read_body_fixed<'a, R: Read>(s: &mut R, leftover: &[u8], content_len: u64, max_len: u64, tmpdir: &'a std::path::Path, budget: &'a SpillBudget) -> Result<Option<Upload<'a>>> {
    if content_len > max_len {
        return Ok(None);
    }
    let mut writer = UploadWriter::new(tmpdir, budget, Some(content_len))?;
    let take_left = (leftover.len() as u64).min(content_len) as usize;
    writer.append(&leftover[..take_left])?;
    let mut rem = content_len - take_left as u64;
    let mut chunk = [0u8; 64 << 10];
    while rem > 0 {
        let want = rem.min(chunk.len() as u64) as usize;
        let n = s.read(&mut chunk[..want])?;
        if n == 0 {
            bail!("truncated HTTP body");
        }
        writer.append(&chunk[..n])?;
        rem -= n as u64;
    }
    Ok(Some(writer.finish()?))
}

fn read_body_chunked<'a, R: Read>(s: &mut R, leftover: &[u8], max_len: u64, tmpdir: &'a std::path::Path, budget: &'a SpillBudget) -> Result<Option<Upload<'a>>> {
    let mut reader = std::io::Cursor::new(leftover).chain(s);
    let mut writer = UploadWriter::new(tmpdir, budget, None)?;
    let mut total = 0u64;
    let mut chunk_buf = [0u8; 64 << 10];

    let read_line = |r: &mut dyn Read| -> Result<String> {
        let mut line = Vec::with_capacity(32);
        let mut b = [0u8; 1];
        loop {
            if line.len() > 256 { bail!("chunk header too long"); }
            r.read_exact(&mut b)?;
            if b[0] == b'\n' { break; }
            if b[0] != b'\r' { line.push(b[0]); }
        }
        Ok(String::from_utf8_lossy(&line).to_string())
    };

    loop {
        let sz_line = read_line(&mut reader)?;
        let sz_hex = sz_line.split(';').next().unwrap_or("").trim();
        let mut sz = u64::from_str_radix(sz_hex, 16).map_err(|_| anyhow::anyhow!("bad chunk size"))?;
        if sz == 0 {
            break;
        }
        total = total.saturating_add(sz);
        if total > max_len {
            return Ok(None);
        }
        while sz > 0 {
            let want = sz.min(chunk_buf.len() as u64) as usize;
            reader.read_exact(&mut chunk_buf[..want])?;
            writer.append(&chunk_buf[..want])?;
            sz -= want as u64;
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
    Ok(Some(writer.finish()?))
}

struct MultipartPart<'a> {
    filename: Option<String>,
    content_type: Option<String>,
    bytes: &'a [u8],
}

/// Extract file payload(s) from `multipart/form-data; boundary=...` without copying.
fn extract_multipart_files<'a>(body: &'a [u8], content_type: &str) -> Vec<MultipartPart<'a>> {
    let lower = content_type.to_ascii_lowercase();
    let Some(bpos) = lower.find("boundary=") else { return Vec::new() };
    let rest = content_type[bpos + 9..].trim_start();
    let boundary = if let Some(q) = rest.strip_prefix('"') {
        &q[..q.find('"').unwrap_or(q.len())]
    } else {
        &rest[..rest.find(|c: char| c == ';' || c.is_ascii_whitespace()).unwrap_or(rest.len())]
    };
    if boundary.is_empty() || boundary.len() > 200 {
        return Vec::new();
    }
    let delim = format!("--{boundary}");
    let db = delim.as_bytes();
    let mut parts = Vec::new();
    let mut pos = 0usize;
    let mut first = true;
    while let Some(rel) = memchr::memmem::find(&body[pos..], db) {
        let hit = pos + rel;
        if !first {
            let mut part = &body[pos..hit];
            if part.ends_with(b"\r\n") { part = &part[..part.len() - 2]; }
            else if part.ends_with(b"\n") { part = &part[..part.len() - 1]; }
            if let Some(sep) = memchr::memmem::find(part, b"\r\n\r\n") {
                let hdr = String::from_utf8_lossy(&part[..sep]);
                let filename = hdr.find("filename=\"").map(|p| {
                    let r = &hdr[p + 10..];
                    r[..r.find('"').unwrap_or(r.len())].to_string()
                });
                let mut part_ct = None;
                for line in hdr.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-type") {
                            let base = v.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                            if !base.is_empty() {
                                part_ct = Some(base);
                            }
                        }
                    }
                }
                parts.push(MultipartPart { filename, content_type: part_ct, bytes: &part[sep + 4..] });
            }
        }
        first = false;
        let after = hit + db.len();
        if body.get(after..after + 2) == Some(b"--") {
            break;
        }
        pos = match memchr::memchr(b'\n', &body[after..]) {
            Some(nl) => after + nl + 1,
            None => break,
        };
    }
    parts
}

/// Check whether a declared MIME type disagrees with Scour's magic-byte `detected_type`.
/// Returns `true` only on clear mismatches (e.g. an executable/HTML/PDF masquerading as `image/png`).
pub(crate) fn is_mime_mismatch(declared_mime: &str, detected: &str) -> bool {
    let mime = declared_mime.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if mime.is_empty()
        || mime == "application/octet-stream"
        || mime == "binary/octet-stream"
        || mime == "application/x-www-form-urlencoded"
        || mime.starts_with("multipart/")
    {
        return false;
    }
    match mime.as_str() {
        "image/png" => detected != "png",
        "image/jpeg" | "image/jpg" => detected != "jpeg",
        "image/gif" => detected != "gif",
        "image/webp" => detected != "webp",
        "image/bmp" | "image/x-ms-bmp" => detected != "bmp",
        "image/tiff" => detected != "tiff",
        "image/svg+xml" => !matches!(detected, "svg" | "html" | "text"),
        m if m.starts_with("image/") => {
            detected != "binary" && !matches!(detected, "png" | "jpeg" | "gif" | "webp" | "bmp" | "tiff" | "svg")
        }
        "application/pdf" => detected != "pdf",
        "text/html" | "application/xhtml+xml" => !matches!(detected, "html" | "text" | "svg"),
        "application/rtf" | "text/rtf" => !matches!(detected, "rtf" | "text"),
        m if m.starts_with("text/") || m == "application/json" || m == "application/xml" || m == "application/javascript" => {
            !matches!(detected, "text" | "html" | "svg" | "rtf" | "mail")
        }
        "application/zip" | "application/x-zip-compressed" => detected != "zip",
        m if m.starts_with("application/vnd.openxmlformats-") => detected != "zip",
        "application/msword"
        | "application/vnd.ms-excel"
        | "application/vnd.ms-powerpoint"
        | "application/vnd.ms-outlook" => !matches!(detected, "ole2" | "rtf" | "zip" | "text" | "html"),
        "application/gzip" | "application/x-gzip" => detected != "gzip",
        "application/x-bzip2" => detected != "bzip2",
        "application/x-xz" => detected != "xz",
        "application/x-7z-compressed" => detected != "7z",
        "application/zstd" => detected != "zstd",
        "application/x-tar" => detected != "tar",
        "message/rfc822" => !matches!(detected, "mail" | "text"),
        _ => false,
    }
}

fn rss_bytes_linux() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                return kb * 1024;
            }
        }
    }
    0
}

fn query_flag(query: &str, name: &str) -> bool {
    let eq1 = format!("{name}=1");
    let eqt = format!("{name}=true");
    query.split('&').any(|kv| kv == eq1 || kv == eqt)
}

pub(crate) fn handle_http(mut s: HttpConn, sh: &Shared) -> Result<()> {
    let Some((method, target, headers, leftover)) = read_head(&mut s)? else {
        return Ok(());
    };
    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));

    // /health is unauthenticated for load-balancer probes; other endpoints enforce --api-key if configured
    if method == "GET" && path == "/health" {
        let (_, db) = sh.current();
        let (v, d) = server::db_version(&db);
        let stats = db.signature_stats();
        let url_policy = if sh.cfg.url_db_path.is_some() { format!(",\"url_policy\":\"{}\",\"url_heuristics\":\"{}\"", sh.cfg.url_policy.name(), sh.cfg.url_heuristics.name()) } else { String::new() };
        let ml_field = format!(",\"ml_db\":{},\"ml_policy\":\"{}\"", sh.ml_db.health_json(), sh.cfg.ml_policy.name());
        let body = format!(
            "{{\"status\":\"ok\",\"engine\":\"scour\",\"version\":{},\"db_version\":{},\"db_date\":{},\"signatures\":{},\"rule_count\":{},\"hash_count\":{},\"db_bytes\":{},\"url_db\":{}{}{},\"sandbox\":{},\"uptime_s\":{}}}",
            json_escape(env!("CARGO_PKG_VERSION")),
            json_escape(&v),
            json_escape(&d),
            stats.total,
            stats.content_rules,
            stats.hash_sigs,
            stats.db_bytes,
            sh.url_db.health_json(),
            url_policy,
            ml_field,
            json_escape(&sh.sandbox_status),
            sh.started.elapsed().as_secs()
        );
        send_json(&mut s, 200, "OK", &body)?;
        return Ok(());
    }

    if !auth_ok(&headers, sh.cfg.http_api_key.as_deref()) {
        send_early_json(&mut s, 401, "Unauthorized", "{\"error\":\"unauthorized\"}")?;
        return Ok(());
    }

    match (method.as_str(), path) {
        ("GET", "/stats") => {
            let (_, db) = sh.current();
            let (v, _) = server::db_version(&db);
            let body = format!(
                "{{\"engine\":\"scour\",\"db_version\":{},\"uptime_s\":{},\"scans\":{},\"found\":{},\"cache_entries\":{},\"cache_hits\":{},\"cache_misses\":{}{},\"memstats\":{}}}",
                json_escape(&v),
                sh.started.elapsed().as_secs(),
                sh.scans.load(Ordering::Relaxed),
                sh.found.load(Ordering::Relaxed),
                sh.cache.len(),
                sh.cache.hits.load(Ordering::Relaxed),
                sh.cache.misses.load(Ordering::Relaxed),
                delta_stats(sh),
                json_escape(&crate::memstats())
            );
            send_json(&mut s, 200, "OK", &body)?;
        }
        ("GET", "/metrics") => {
            let body = format!(
                "# HELP scour_uptime_seconds Daemon uptime in seconds\n\
                 # TYPE scour_uptime_seconds gauge\n\
                 scour_uptime_seconds {}\n\
                 # HELP scour_scans_total Total files scanned\n\
                 # TYPE scour_scans_total counter\n\
                 scour_scans_total {}\n\
                 # HELP scour_infected_total Total files flagged as infected or policy-blocked\n\
                 # TYPE scour_infected_total counter\n\
                 scour_infected_total {}\n\
                 # HELP scour_cache_entries Current entries in BLAKE3 result cache\n\
                 # TYPE scour_cache_entries gauge\n\
                 scour_cache_entries {}\n\
                 # HELP scour_cache_hits_total Result cache hits\n\
                 # TYPE scour_cache_hits_total counter\n\
                 scour_cache_hits_total {}\n\
                 # HELP scour_cache_misses_total Result cache misses\n\
                 # TYPE scour_cache_misses_total counter\n\
                 scour_cache_misses_total {}\n{}\
                 # HELP scour_rss_bytes Resident set size in bytes\n\
                 # TYPE scour_rss_bytes gauge\n\
                 scour_rss_bytes {}\n",
                sh.started.elapsed().as_secs(),
                sh.scans.load(Ordering::Relaxed),
                sh.found.load(Ordering::Relaxed),
                sh.cache.len(),
                sh.cache.hits.load(Ordering::Relaxed),
                sh.cache.misses.load(Ordering::Relaxed),
                if sh.cfg.delta_cache {
                    format!("# HELP scour_cache_delta_hits_total Cached clean results answered by a delta scan after a reload\n# TYPE scour_cache_delta_hits_total counter\nscour_cache_delta_hits_total {}\n", sh.cache.delta_hits.load(Ordering::Relaxed))
                } else {
                    String::new()
                },
                rss_bytes_linux(),
            );
            send_response(&mut s, 200, "OK", "text/plain; version=0.0.4; charset=utf-8", &body)?;
        }
        ("POST", "/reload") => match sh.reload(true) {
            Ok(_) => {
                let (_, db) = sh.current();
                let (v, _) = server::db_version(&db);
                let body = format!("{{\"reloaded\":true,\"db_version\":{}}}", json_escape(&v));
                send_json(&mut s, 200, "OK", &body)?;
            }
            Err(e) => {
                let body = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                send_json(&mut s, 500, "Internal Server Error", &body)?;
            }
        },
        ("POST", "/url") => {
            let clen: Option<u64> = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok());
            let chunked = headers.iter().any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
            if clen.is_some_and(|n| n > crate::url::MAX_REQUEST_BODY) {
                send_early_json(&mut s, 413, "Payload Too Large", "{\"error\":\"request body exceeds 1 MiB\"}")?;
                return Ok(());
            }
            let body = if chunked {
                read_body_chunked(&mut s, &leftover, crate::url::MAX_REQUEST_BODY, &sh.cfg.tmpdir, &sh.spill)?
            } else {
                read_body_fixed(&mut s, &leftover, clen.unwrap_or(leftover.len() as u64), crate::url::MAX_REQUEST_BODY, &sh.cfg.tmpdir, &sh.spill)?
            };
            let Some(body) = body else {
                send_early_json(&mut s, 413, "Payload Too Large", "{\"error\":\"request body exceeds 1 MiB\"}")?;
                return Ok(());
            };
            let (status, reason, out) = crate::url::http_lookup(&sh.url_db, body.data.as_slice());
            send_json(&mut s, status, reason, &out)?;
        }
        ("POST", "/url/reload") => match sh.url_db.reload(true) {
            Ok(reloaded) => {
                let body = format!("{{\"reloaded\":{reloaded},\"url_db\":{}}}", sh.url_db.health_json());
                send_json(&mut s, 200, "OK", &body)?;
            }
            Err(e) => {
                let body = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                send_json(&mut s, 500, "Internal Server Error", &body)?;
            }
        },
        ("POST", "/ml/reload") => match sh.ml_db.reload(true) {
            Ok(reloaded) => {
                let body = format!("{{\"reloaded\":{reloaded},\"ml_db\":{}}}", sh.ml_db.health_json());
                send_json(&mut s, 200, "OK", &body)?;
            }
            Err(e) => {
                let body = format!("{{\"error\":{}}}", json_escape(&format!("{e:#}")));
                send_json(&mut s, 500, "Internal Server Error", &body)?;
            }
        },
        ("POST", "/scan") => {
            let t0 = Instant::now();
            let allmatch = query_flag(query, "allmatch");
            let strict_policy = query.split('&').any(|kv| kv == "policy=strict");
            let alert_mime_mismatch = strict_policy || query_flag(query, "alert_mime_mismatch");

            let mut req_limits: Limits = sh.cfg.limits.clone();
            req_limits.alert_encrypted |= strict_policy || query_flag(query, "alert_encrypted");
            req_limits.alert_macros |= strict_policy || query_flag(query, "alert_macros");
            req_limits.alert_pdf_js |= strict_policy || query_flag(query, "alert_pdf_js");
            req_limits.alert_svg_script |= strict_policy || query_flag(query, "alert_svg_script");
            req_limits.alert_polyglot |= strict_policy || query_flag(query, "alert_polyglot");
            req_limits.alert_lnk |= strict_policy || query_flag(query, "alert_lnk");
            req_limits.alert_prompt_injection |= strict_policy || query_flag(query, "alert_prompt_injection");
            req_limits.phishing_opts.ssl |= query_flag(query, "alert_phishing_ssl");
            req_limits.phishing_opts.cloak |= query_flag(query, "alert_phishing_cloak");
            if req_limits.file_heuristics == Policy::Report && (strict_policy || query_flag(query, "alert_heur")) {
                req_limits.file_heuristics = Policy::Alert;
            }
            // Like the alert_* flags, a request can raise URL findings from report to alert.
            let url_policy = match sh.cfg.url_policy {
                Policy::Report if strict_policy || query_flag(query, "alert_url") => Policy::Alert,
                p => p,
            };
            let mut sim = sh.cfg.sim;
            if sim.policy == Policy::Report && (strict_policy || query_flag(query, "alert_sim")) {
                sim.policy = Policy::Alert;
            }
            let ml_policy = if query.split('&').any(|kv| kv == "ml=off") {
                Policy::Off
            } else if query.split('&').any(|kv| kv == "ml=alert") {
                Policy::Alert
            } else if query.split('&').any(|kv| kv == "ml=report") {
                Policy::Report
            } else {
                match sh.cfg.ml_policy {
                    Policy::Report if strict_policy || query_flag(query, "alert_ml") => Policy::Alert,
                    p => p,
                }
            };
            let want_hashes = query_flag(query, "hashes");

            let ct = headers.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()).unwrap_or("");
            let is_chunked = headers
                .iter()
                .find(|(k, _)| k == "transfer-encoding")
                .is_some_and(|(_, v)| v.to_ascii_lowercase().contains("chunked"));
            let clen_opt: Option<u64> = headers
                .iter()
                .find(|(k, _)| k == "content-length")
                .and_then(|(_, v)| v.parse().ok());
            let max_upload = sh.spill.max_upload(sh.cfg.stream_max);
            if !is_chunked && clen_opt.is_some_and(|n| n > max_upload) {
                send_early_json(&mut s, 413, "Payload Too Large", "{\"error\":\"stream size limit exceeded\"}")?;
                return Ok(());
            }
            if headers.iter().any(|(k, v)| k == "expect" && v.eq_ignore_ascii_case("100-continue")) {
                s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                s.flush()?;
            }
            let data = if is_chunked {
                read_body_chunked(&mut s, &leftover, max_upload, &sh.cfg.tmpdir, &sh.spill)
            } else {
                let clen = clen_opt.unwrap_or(leftover.len() as u64);
                read_body_fixed(&mut s, &leftover, clen, max_upload, &sh.cfg.tmpdir, &sh.spill)
            };
            let data = match data {
                Err(e) if server::spill_full(&e) => {
                    send_early_json(&mut s, 503, "Service Unavailable", "{\"error\":\"upload capacity exhausted; retry later\"}")?;
                    return Ok(());
                }
                result => result?,
            };
            let Some(data) = data else {
                send_early_json(&mut s, 413, "Payload Too Large", "{\"error\":\"stream size limit exceeded\"}")?;
                return Ok(());
            };
            let raw = data.data.as_slice();

            let is_multipart = ct.to_ascii_lowercase().starts_with("multipart/form-data");
            let parts = if is_multipart {
                extract_multipart_files(raw, ct)
            } else {
                Vec::new()
            };

            let (payload, filename, declared_mime) = if let Some(p) = parts.into_iter().next() {
                (p.bytes, p.filename, p.content_type)
            } else {
                let base_ct = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
                let dm = if base_ct.is_empty() || base_ct.starts_with("multipart/") { None } else { Some(base_ct) };
                (raw, None, dm)
            };

            let attachment_details = query_flag(query, "attachment_details");
            let (mut rep, blake3_hex, served, findings) = server::scan_slice_with_limits(sh, payload, allmatch, &req_limits, attachment_details, url_policy, sim, ml_policy);
            let cached = served == server::Served::Cache;
            let delta_field = if served == server::Served::Delta { ",\"delta_scan\":true" } else { "" };

            let mime_mismatch = declared_mime
                .as_deref()
                .is_some_and(|dm| is_mime_mismatch(dm, rep.detected_type));
            if mime_mismatch && alert_mime_mismatch {
                let sig_name = "Heuristics.Policy.MimeMismatch".to_string();
                if !rep.matches.contains(&sig_name) {
                    rep.matches.push(sig_name);
                }
            }

            let clean = rep.matches.is_empty();
            if !clean
                && let Some(sink) = &sh.audit
            {
                let target = filename.as_deref().unwrap_or("<http-upload>");
                sink.emit_detection("http", target, &blake3_hex, payload.len() as u64, &rep.matches);
            }
            let verdict = if clean { "clean" } else { "infected" };
            let matches_json = rep.matches.iter().map(|m| json_escape(m)).collect::<Vec<_>>().join(",");
            let fname_field = match filename {
                Some(n) => format!(",\"filename\":{}", json_escape(&n)),
                None => String::new(),
            };
            let dm_field = match declared_mime {
                Some(m) => format!(",\"declared_mime\":{}", json_escape(&m)),
                None => String::new(),
            };
            let sig = &rep.signals;
            let attachment_field = if attachment_details {
                let entries = findings.iter().map(|f| {
                    let name = f.filename.as_deref().map_or_else(|| "null".into(), json_escape);
                    let names = f.matches.iter().map(|m| json_escape(m)).collect::<Vec<_>>().join(",");
                    format!("{{\"part\":{},\"filename\":{name},\"matches\":[{names}]}}", json_escape(&f.part))
                }).collect::<Vec<_>>().join(",");
                format!(",\"flagged_attachments\":[{entries}]")
            } else { String::new() };
            let mut urls_field = rep.urls.as_ref().map_or_else(String::new, |u| format!(",\"urls\":{}", u.json()));
            if let Some(r) = &rep.similarity {
                urls_field.push_str(&format!(",\"similarity\":{}", r.json()));
            }
            if let Some(h) = &rep.heuristics {
                urls_field.push_str(&format!(",\"heuristics\":{}", h.json()));
            }
            if let Some(m) = &rep.ml {
                urls_field.push_str(&format!(",\"ml\":{}", m.json()));
            }
            if let Some(a) = &rep.assessment {
                urls_field.push_str(&format!(",\"assessment\":{}", a.json()));
            }
            if let Some(ps) = &rep.prompt_shield {
                urls_field.push_str(&format!(",\"prompt_shield\":{}", ps.json()));
            }
            if want_hashes {
                urls_field.push_str(&format!(",\"hashes\":{}", crate::sim::Hashes::compute_with(payload, rep.similarity.as_ref()).json()));
            }
            if !rep.phishing.is_empty() {
                let shown: Vec<String> = rep.phishing.iter().take(crate::url::phish::MAX_FINDINGS).map(|f| {
                    format!("{{\"name\":{},\"real\":{},\"display\":{}}}", json_escape(f.name), json_escape(&f.real), json_escape(&f.display))
                }).collect();
                urls_field.push_str(&format!(",\"phishing\":{{\"count\":{},\"findings\":[{}]}}", rep.phishing.len(), shown.join(",")));
            }
            let body = format!(
                "{{\"clean\":{clean},\"verdict\":\"{verdict}\",\"matches\":[{matches_json}],\"detected_type\":{},\"mime_mismatch\":{mime_mismatch},\"size\":{},\"blake3\":\"{blake3_hex}\",\"cached\":{cached}{delta_field},\"scan_ms\":{:.2},\"entropy\":{:.2},\"signals\":{{\"macros\":{},\"pdf_js\":{},\"svg_script\":{},\"encrypted\":{},\"polyglot\":{},\"external_rels\":{},\"suspicious_lnk\":{},\"signed\":{},\"archive_entries\":{}}}{fname_field}{dm_field}{attachment_field}{urls_field}}}",
                json_escape(rep.detected_type),
                payload.len(),
                t0.elapsed().as_secs_f64() * 1000.0,
                rep.entropy,
                sig.has_macros,
                sig.has_pdf_js,
                sig.has_svg_script,
                sig.is_encrypted,
                sig.is_polyglot,
                sig.has_external_rels,
                sig.suspicious_lnk,
                sig.signed,
                sig.archive_entries,
            );
            send_json(&mut s, 200, "OK", &body)?;
        }
        ("POST", "/sanitize") => {
            let strict_cdr = query_flag(query, "strict");
            let strip_prompts = !query.split('&').any(|kv| kv == "strip_prompts=0" || kv == "strip_prompts=false");
            let reject_infected = query_flag(query, "reject_infected");
            let json_mode = query.split('&').any(|kv| kv == "mode=json" || kv == "format=json");

            let ct = headers.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()).unwrap_or("");
            let is_chunked = headers
                .iter()
                .find(|(k, _)| k == "transfer-encoding")
                .is_some_and(|(_, v)| v.to_ascii_lowercase().contains("chunked"));
            let clen_opt: Option<u64> = headers
                .iter()
                .find(|(k, _)| k == "content-length")
                .and_then(|(_, v)| v.parse().ok());
            let max_upload = sh.spill.max_upload(sh.cfg.stream_max);
            if !is_chunked && clen_opt.is_some_and(|n| n > max_upload) {
                send_early_json(&mut s, 413, "Payload Too Large", "{\"error\":\"stream size limit exceeded\"}")?;
                return Ok(());
            }
            let data = if is_chunked {
                read_body_chunked(&mut s, &leftover, max_upload, &sh.cfg.tmpdir, &sh.spill)
            } else {
                let clen = clen_opt.unwrap_or(leftover.len() as u64);
                read_body_fixed(&mut s, &leftover, clen, max_upload, &sh.cfg.tmpdir, &sh.spill)
            };
            let data = match data {
                Err(e) if server::spill_full(&e) => {
                    send_early_json(&mut s, 503, "Service Unavailable", "{\"error\":\"upload capacity exhausted; retry later\"}")?;
                    return Ok(());
                }
                result => result?,
            };
            let Some(data) = data else {
                send_early_json(&mut s, 413, "Payload Too Large", "{\"error\":\"stream size limit exceeded\"}")?;
                return Ok(());
            };
            let raw = data.data.as_slice();
            let payload = if ct.to_ascii_lowercase().starts_with("multipart/form-data") {
                extract_multipart_files(raw, ct).into_iter().next().map(|p| p.bytes).unwrap_or(raw)
            } else {
                raw
            };

            if reject_infected {
                let (rep, _, _, _) = server::scan_slice_with_limits(
                    sh,
                    payload,
                    false,
                    &sh.cfg.limits,
                    false,
                    sh.cfg.url_policy,
                    sh.cfg.sim,
                    sh.cfg.ml_policy,
                );
                if !rep.matches.is_empty() {
                    let m_json = rep.matches.iter().map(|m| json_escape(m)).collect::<Vec<_>>().join(",");
                    send_json(
                        &mut s,
                        422,
                        "Unprocessable Entity",
                        &format!("{{\"error\":\"infected upload rejected before CDR\",\"matches\":[{m_json}]}}"),
                    )?;
                    return Ok(());
                }
            }

            let opts = crate::cdr::CdrOptions {
                strip_prompts,
                strict: strict_cdr,
            };
            match crate::cdr::sanitize(payload, &opts) {
                Ok(res) => {
                    let orig_h = blake3::hash(payload).to_hex().to_string();
                    let san_h = blake3::hash(&res.sanitized).to_hex().to_string();
                    if json_mode {
                        let summary = res.summary_json(&orig_h, &san_h);
                        let b64 = b64_encode(&res.sanitized);
                        let body = format!("{},\"sanitized_base64\":{}}}", &summary[..summary.len() - 1], json_escape(&b64));
                        send_json(&mut s, 200, "OK", &body)?;
                    } else {
                        let extra = vec![
                            ("X-Scour-CDR-Format", res.format.to_string()),
                            ("X-Scour-CDR-Modified", res.modified.to_string()),
                            ("X-Scour-CDR-Actions", res.actions.join(",")),
                            ("X-Scour-Prompt-Score", format!("{:.4}", res.prompt_report.score)),
                            ("X-Scour-Prompt-Alert", res.prompt_report.alert.to_string()),
                            ("X-Scour-Original-Blake3", orig_h),
                            ("X-Scour-Sanitized-Blake3", san_h),
                        ];
                        send_binary_with_headers(&mut s, 200, "OK", res.content_type, &extra, &res.sanitized)?;
                    }
                }
                Err(e) => {
                    send_json(&mut s, 415, "Unsupported Media Type", &format!("{{\"error\":{}}}", json_escape(&format!("{e:#}"))))?;
                }
            }
        }
        (_, "/health" | "/stats" | "/metrics" | "/reload" | "/scan" | "/sanitize" | "/url" | "/url/reload") => {
            send_json(&mut s, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}")?;
        }
        _ => {
            send_json(&mut s, 404, "Not Found", "{\"error\":\"not found\"}")?;
        }
    }
    Ok(())
}

/// `/stats` fields of the delta cache (none while it is off): lookups answered by a delta scan,
/// and whether a delta database is loaded.
fn delta_stats(sh: &Shared) -> String {
    if !sh.cfg.delta_cache {
        return String::new();
    }
    let loaded = sh.db.read().unwrap().2.is_some();
    format!(",\"cache_delta_hits\":{},\"delta_loaded\":{loaded}", sh.cache.delta_hits.load(Ordering::Relaxed))
}

/// Fuzz entrypoint for all HTTP/1.1 request, chunked-transfer, multipart, auth, and MIME-mismatch parsers.
pub(crate) fn fuzz_http_parsers(data: &[u8]) {
    let mut cur = std::io::Cursor::new(data);
    let tmp = std::env::temp_dir();
    let budget = SpillBudget::new(256 << 10);
    if let Ok(Some((_method, target, headers, leftover))) = read_head(&mut cur) {
        let _ = auth_ok(&headers, Some("fuzz-secret-key"));
        let (_path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
        let _ = query_flag(query, "allmatch");
        let ct = headers.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()).unwrap_or("");
        let _ = is_mime_mismatch(ct, "pe");
        let is_chunked = headers
            .iter()
            .find(|(k, _)| k == "transfer-encoding")
            .is_some_and(|(_, v)| v.to_ascii_lowercase().contains("chunked"));
        let body = if is_chunked {
            read_body_chunked(&mut cur, &leftover, 256 << 10, &tmp, &budget).ok().flatten()
        } else {
            let clen = headers
                .iter()
                .find(|(k, _)| k == "content-length")
                .and_then(|(_, v)| v.parse::<u64>().ok())
                .unwrap_or(leftover.len() as u64)
                .min(256 << 10);
            read_body_fixed(&mut cur, &leftover, clen, 256 << 10, &tmp, &budget).ok().flatten()
        };
        if let Some(d) = body {
            let _ = extract_multipart_files(d.data.as_slice(), ct);
        }
    }
    // Also fuzz chunked & multipart parsers directly on raw bytes
    let mut empty = std::io::Cursor::new(&[][..]);
    let _ = read_body_chunked(&mut empty, data, 256 << 10, &tmp, &budget);
    let _ = extract_multipart_files(data, "multipart/form-data; boundary=BOUND");
}
