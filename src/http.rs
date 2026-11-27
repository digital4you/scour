//! Lightweight, zero-bloat HTTP/1.1 REST API for scanning uploaded files.
//!
//! Endpoints:
//!   GET  /health           -> 200 JSON {"status":"ok","version":"...","db_version":"...","uptime_s":...}
//!   GET  /stats            -> 200 JSON scan & cache metrics
//!   POST /reload           -> 200 JSON live zero-downtime DB reload
//!   POST /scan[?allmatch=1]-> 200 JSON scan verdict for raw binary OR multipart/form-data upload
//!                             (`curl -F file=@sample.pdf http://127.0.0.1:8080/scan`
//!                              or `curl --data-binary @sample.pdf http://127.0.0.1:8080/scan`)

use crate::server::{self, Data, Shared};
use anyhow::{bail, Result};
use memmap2::Mmap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::Ordering;
use std::time::Instant;

const MAX_HEADER_BYTES: usize = 16 << 10;
const SPILL_AT: usize = 4 << 20;

fn json_escape(s: &str) -> String {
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

fn send_json(s: &mut TcpStream, status: u16, reason: &str, body: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(resp.as_bytes())?;
    s.flush()
}

/// Send an early error response (e.g. 401/413) cleanly without triggering a TCP RST
/// while the client is still transmitting a large request body.
fn send_early_json(s: &mut TcpStream, status: u16, reason: &str, body: &str) -> std::io::Result<()> {
    send_json(s, status, reason, body)?;
    let _ = s.shutdown(std::net::Shutdown::Write);
    let _ = s.set_read_timeout(Some(std::time::Duration::from_millis(150)));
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
fn read_head(s: &mut TcpStream) -> Result<Option<(String, String, Vec<(String, String)>, Vec<u8>)>> {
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
fn read_body_fixed(s: &mut TcpStream, leftover: &[u8], content_len: u64, max_len: u64, tmpdir: &std::path::Path) -> Result<Option<Data>> {
    if content_len > max_len {
        return Ok(None);
    }
    let mut mem = Vec::new();
    let mut file: Option<std::fs::File> = None;
    let mut append = |bytes: &[u8]| -> Result<()> {
        match &mut file {
            Some(f) => f.write_all(bytes)?,
            None => {
                mem.extend_from_slice(bytes);
                if mem.len() > SPILL_AT {
                    let mut f = server::tempfile(tmpdir)?;
                    f.write_all(&mem)?;
                    mem = Vec::new();
                    file = Some(f);
                }
            }
        }
        Ok(())
    };
    let take_left = (leftover.len() as u64).min(content_len) as usize;
    append(&leftover[..take_left])?;
    let mut rem = content_len - take_left as u64;
    let mut chunk = [0u8; 64 << 10];
    while rem > 0 {
        let want = rem.min(chunk.len() as u64) as usize;
        let n = s.read(&mut chunk[..want])?;
        if n == 0 {
            bail!("truncated HTTP body");
        }
        append(&chunk[..n])?;
        rem -= n as u64;
    }
    match file {
        Some(f) => Ok(Some(Data::Map(unsafe { Mmap::map(&f)? }))),
        None => Ok(Some(Data::Mem(mem))),
    }
}

fn read_body_chunked(s: &mut TcpStream, leftover: &[u8], max_len: u64, tmpdir: &std::path::Path) -> Result<Option<Data>> {
    let mut reader = std::io::Cursor::new(leftover).chain(s);
    let mut mem = Vec::new();
    let mut file: Option<std::fs::File> = None;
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
            match &mut file {
                Some(f) => f.write_all(&chunk_buf[..want])?,
                None => {
                    mem.extend_from_slice(&chunk_buf[..want]);
                    if mem.len() > SPILL_AT {
                        let mut f = server::tempfile(tmpdir)?;
                        f.write_all(&mem)?;
                        mem = Vec::new();
                        file = Some(f);
                    }
                }
            }
            sz -= want as u64;
        }
        // Consume trailing CRLF after chunk data
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
    match file {
        Some(f) => Ok(Some(Data::Map(unsafe { Mmap::map(&f)? }))),
        None => Ok(Some(Data::Mem(mem))),
    }
}

/// Extract file payload(s) from `multipart/form-data; boundary=...` without copying unnecessarily.
fn extract_multipart_files<'a>(body: &'a [u8], content_type: &str) -> Vec<(Option<String>, &'a [u8])> {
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
                let filename = hdr
                    .find("filename=\"")
                    .map(|p| {
                        let r = &hdr[p + 10..];
                        r[..r.find('"').unwrap_or(r.len())].to_string()
                    });
                parts.push((filename, &part[sep + 4..]));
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

pub fn handle_http(mut s: TcpStream, sh: &Shared) -> Result<()> {
    let Some((method, target, headers, leftover)) = read_head(&mut s)? else {
        return Ok(());
    };
    let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));

    // /health is unauthenticated for load-balancer probes; other endpoints enforce --api-key if configured
    if method == "GET" && path == "/health" {
        let (_, db) = sh.current();
        let (v, d) = server::db_version(&db);
        let body = format!(
            "{{\"status\":\"ok\",\"version\":{},\"db_version\":{},\"db_date\":{},\"sandbox\":{},\"uptime_s\":{}}}",
            json_escape(env!("CARGO_PKG_VERSION")),
            json_escape(&v),
            json_escape(&d),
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
                "{{\"db_version\":{},\"uptime_s\":{},\"scans\":{},\"found\":{},\"cache_entries\":{},\"cache_hits\":{},\"cache_misses\":{},\"memstats\":{}}}",
                json_escape(&v),
                sh.started.elapsed().as_secs(),
                sh.scans.load(Ordering::Relaxed),
                sh.found.load(Ordering::Relaxed),
                sh.cache.len(),
                sh.cache.hits.load(Ordering::Relaxed),
                sh.cache.misses.load(Ordering::Relaxed),
                json_escape(&crate::memstats())
            );
            send_json(&mut s, 200, "OK", &body)?;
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
        ("POST", "/scan") => {
            let t0 = Instant::now();
            let allmatch = query.split('&').any(|kv| kv == "allmatch=1" || kv == "allmatch=true");
            let ct = headers.iter().find(|(k, _)| k == "content-type").map(|(_, v)| v.as_str()).unwrap_or("");
            let is_chunked = headers
                .iter()
                .find(|(k, _)| k == "transfer-encoding")
                .is_some_and(|(_, v)| v.to_ascii_lowercase().contains("chunked"));
            let clen_opt: Option<u64> = headers
                .iter()
                .find(|(k, _)| k == "content-length")
                .and_then(|(_, v)| v.parse().ok());
            if !is_chunked && clen_opt.is_some_and(|n| n > sh.cfg.stream_max) {
                send_early_json(&mut s, 413, "Payload Too Large", "{\"error\":\"stream size limit exceeded\"}")?;
                return Ok(());
            }
            // Honor `Expect: 100-continue` (sent by curl for uploads > 1 KiB) so clients don't stall 1s
            if headers.iter().any(|(k, v)| k == "expect" && v.eq_ignore_ascii_case("100-continue")) {
                s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                s.flush()?;
            }
            let data = if is_chunked {
                read_body_chunked(&mut s, &leftover, sh.cfg.stream_max, &sh.cfg.tmpdir)?
            } else {
                let clen = clen_opt.unwrap_or(leftover.len() as u64);
                read_body_fixed(&mut s, &leftover, clen, sh.cfg.stream_max, &sh.cfg.tmpdir)?
            };
            let Some(data) = data else {
                send_early_json(&mut s, 413, "Payload Too Large", "{\"error\":\"stream size limit exceeded\"}")?;
                return Ok(());
            };
            let raw = data.as_slice();

            // Support both multipart/form-data file upload AND raw binary body
            let parts = if ct.to_ascii_lowercase().starts_with("multipart/form-data") {
                extract_multipart_files(raw, ct)
            } else {
                Vec::new()
            };

            let (payload, filename) = if let Some((fname, bytes)) = parts.into_iter().next() {
                (bytes, fname)
            } else {
                (raw, None)
            };

            let (rep, blake3_hex, cached) = server::scan_slice_detailed(sh, payload, allmatch);
            let clean = rep.matches.is_empty();
            let verdict = if clean { "clean" } else { "infected" };
            let matches_json = rep.matches.iter().map(|m| json_escape(m)).collect::<Vec<_>>().join(",");
            let fname_field = match filename {
                Some(n) => format!(",\"filename\":{}", json_escape(&n)),
                None => String::new(),
            };
            let sig = &rep.signals;
            let body = format!(
                "{{\"clean\":{clean},\"verdict\":\"{verdict}\",\"matches\":[{matches_json}],\"detected_type\":{},\"size\":{},\"blake3\":\"{blake3_hex}\",\"cached\":{cached},\"scan_ms\":{:.2},\"entropy\":{:.2},\"signals\":{{\"macros\":{},\"pdf_js\":{},\"svg_script\":{},\"encrypted\":{},\"polyglot\":{},\"external_rels\":{},\"archive_entries\":{}}}{fname_field}}}",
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
                sig.archive_entries,
            );
            send_json(&mut s, 200, "OK", &body)?;
        }
        (_, "/health" | "/stats" | "/reload" | "/scan") => {
            send_json(&mut s, 405, "Method Not Allowed", "{\"error\":\"method not allowed\"}")?;
        }
        _ => {
            send_json(&mut s, 404, "Not Found", "{\"error\":\"not found\"}")?;
        }
    }
    Ok(())
}
