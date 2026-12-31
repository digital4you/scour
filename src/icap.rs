//! Pure-Rust ICAP/1.0 (RFC 3507) content adaptation server for `scour serve`.
//!
//! Enables zero-code drop-in integration with Squid, HAProxy, Envoy, enterprise web
//! proxies, and mail gateways alongside the existing HTTP REST API and `clamd` adapter.
//!
//! Supported methods & headers:
//! - `OPTIONS icap://.../scour` (announces `RESPMOD`, `REQMOD`, `Allow: 204`, `Preview: 1024`, `ISTag`)
//! - `RESPMOD` & `REQMOD` with `Encapsulated:` header parsing, `Preview` + `100 Continue`,
//!   chunked body reassembly (honoring `stream_max` & spill budget), `204 No Modification Needed`
//!   for clean payloads, and `200 OK` with `X-Infection-Found` / `X-Violations-Found` +
//!   HTTP `403 Forbidden` block page on malware detections.

use crate::server::{scan_slice_with_limits, Shared, UploadWriter};
use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;

const MAX_ICAP_HEADER_BYTES: usize = 32 * 1024;
const MAX_ICAP_LINE_BYTES: usize = 8 * 1024;
const MAX_ICAP_HEADERS: usize = 128;
const MAX_ICAP_TRAILERS: usize = 64;
const PREVIEW_SIZE: usize = 1024;

#[derive(Debug, Default)]
struct Encapsulated {
    req_hdr: Option<usize>,
    res_hdr: Option<usize>,
    req_body: Option<usize>,
    res_body: Option<usize>,
    null_body: Option<usize>,
}

impl Encapsulated {
    fn parse(val: &str) -> Self {
        let mut e = Self::default();
        for part in val.split(',') {
            let Some((k, v)) = part.trim().split_once('=') else { continue };
            let Ok(off) = v.trim().parse::<usize>() else { continue };
            match k.trim().to_ascii_lowercase().as_str() {
                "req-hdr" => e.req_hdr = Some(off),
                "res-hdr" => e.res_hdr = Some(off),
                "req-body" => e.req_body = Some(off),
                "res-body" => e.res_body = Some(off),
                "null-body" => e.null_body = Some(off),
                _ => {}
            }
        }
        e
    }

    fn body_offset(&self) -> Option<usize> {
        self.res_body.or(self.req_body)
    }

    fn has_body(&self) -> bool {
        self.body_offset().is_some() && self.null_body.is_none()
    }
}

/// Handle a single persistent ICAP/1.0 TCP connection until client EOF or error.
pub(crate) fn handle_icap(stream: TcpStream, sh: &Shared) -> Result<()> {
    let mut writer = stream.try_clone().context("clone icap stream")?;
    let mut reader = BufReader::new(stream);

    loop {
        let Some((method, uri, headers)) = read_icap_request(&mut reader)? else {
            return Ok(());
        };
        let (_, db) = sh.current();
        let (db_ver, _) = crate::server::db_version(&db);
        let istag = format!("\"scour-{}-{}\"", env!("CARGO_PKG_VERSION"), db_ver);

        match method.as_str() {
            "OPTIONS" => {
                let service = if uri.to_ascii_lowercase().contains("reqmod") {
                    "REQMOD"
                } else if uri.to_ascii_lowercase().contains("respmod") {
                    "RESPMOD"
                } else {
                    "RESPMOD, REQMOD"
                };
                let resp = format!(
                    "ICAP/1.0 200 OK\r\n\
                     Methods: {service}\r\n\
                     Service: Scour Pure-Rust ICAP Scanner {}\r\n\
                     ISTag: {istag}\r\n\
                     Options-TTL: 3600\r\n\
                     Max-Connections: 256\r\n\
                     Allow: 204\r\n\
                     Preview: {PREVIEW_SIZE}\r\n\
                     Transfer-Preview: *\r\n\
                     Encapsulated: null-body=0\r\n\r\n",
                    env!("CARGO_PKG_VERSION")
                );
                writer.write_all(resp.as_bytes())?;
                writer.flush()?;
            }
            "RESPMOD" | "REQMOD" => {
                let allow_204 = headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("allow") && v.split(',').any(|t| t.trim() == "204"));
                let has_preview = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("preview"));
                let enc_val = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("encapsulated"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let enc = Encapsulated::parse(enc_val);

                // Read encapsulated HTTP header prefix (before body or null-body)
                let hdr_len = enc.body_offset().or(enc.null_body).unwrap_or(0);
                if hdr_len > 256 * 1024 {
                    send_icap_error(&mut writer, 400, "Bad Request", &istag)?;
                    return Ok(());
                }
                let mut enc_hdrs = vec![0u8; hdr_len];
                if hdr_len > 0 {
                    reader.read_exact(&mut enc_hdrs)?;
                }

                if !enc.has_body() {
                    if allow_204 {
                        send_icap_204(&mut writer, &istag)?;
                    } else {
                        send_icap_passthrough(&mut writer, &istag, &enc, &enc_hdrs, &[])?;
                    }
                    continue;
                }

                let max_bytes = sh.spill.max_upload(sh.cfg.stream_max);
                let mut up_w = UploadWriter::new(&sh.cfg.tmpdir, &sh.spill, None)?;
                let mut total_read = 0u64;
                let mut too_large = false;

                // Read chunked body (handling ICAP `Preview` + `ieof` / `100 Continue`)
                let ieof = read_icap_chunks(&mut reader, &mut up_w, &mut total_read, max_bytes, &mut too_large)?;
                if has_preview && !ieof {
                    writer.write_all(b"ICAP/1.0 100 Continue\r\n\r\n")?;
                    writer.flush()?;
                    let _ = read_icap_chunks(&mut reader, &mut up_w, &mut total_read, max_bytes, &mut too_large)?;
                }

                if too_large {
                    send_icap_error(&mut writer, 413, "Payload Too Large", &istag)?;
                    continue;
                }
                let upload = up_w.finish()?;
                let slice = upload.data.as_slice();
                let (rep, blake3, _, _) = scan_slice_with_limits(
                    sh,
                    slice,
                    false,
                    &sh.cfg.limits,
                    false,
                    sh.cfg.url_policy,
                    sh.cfg.sim,
                    sh.cfg.ml_policy,
                );
                if rep.matches.is_empty() {
                    if allow_204 {
                        send_icap_204(&mut writer, &istag)?;
                    } else {
                        send_icap_passthrough(&mut writer, &istag, &enc, &enc_hdrs, slice)?;
                    }
                } else {
                    if let Some(sink) = &sh.audit {
                        sink.emit_detection("icap", &uri, &blake3, slice.len() as u64, &rep.matches);
                    }
                    send_icap_blocked(&mut writer, &istag, &rep.matches, &blake3)?;
                }
            }
            _ => {
                send_icap_error(&mut writer, 405, "Method Not Allowed", &istag)?;
            }
        }
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_len: usize) -> Result<Option<String>> {
    let mut line = String::new();
    let n = reader.by_ref().take((max_len + 1) as u64).read_line(&mut line)?;
    if n == 0 {
        return Ok(None);
    }
    if line.len() > max_len {
        bail!("ICAP line exceeds {max_len} bytes");
    }
    Ok(Some(line))
}

type IcapRequest = (String, String, Vec<(String, String)>);

fn read_icap_request<R: BufRead>(reader: &mut R) -> Result<Option<IcapRequest>> {
    let Some(req_line) = read_bounded_line(reader, MAX_ICAP_LINE_BYTES)? else {
        return Ok(None);
    };
    let trimmed = req_line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut parts = trimmed.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let uri = parts.next().unwrap_or("").to_string();
    let _proto = parts.next().unwrap_or("");

    let mut headers = Vec::new();
    let mut total = req_line.len();
    loop {
        let Some(line) = read_bounded_line(reader, MAX_ICAP_LINE_BYTES)? else {
            break;
        };
        total += line.len();
        if total > MAX_ICAP_HEADER_BYTES || headers.len() >= MAX_ICAP_HEADERS {
            bail!("ICAP headers exceed safety limits");
        }
        let l = line.trim_end_matches(&['\r', '\n'][..]);
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(Some((method, uri, headers)))
}

/// Read an ICAP chunked body stream until `0\r\n\r\n` or `0; ieof\r\n\r\n`.
/// Returns `true` if `ieof` extension was present on the terminating zero chunk.
fn read_icap_chunks<R: BufRead>(
    reader: &mut R,
    up_w: &mut UploadWriter<'_>,
    total_read: &mut u64,
    max_bytes: u64,
    too_large: &mut bool,
) -> Result<bool> {
    let mut buf = [0u8; 16384];
    loop {
        let Some(size_line) = read_bounded_line(reader, MAX_ICAP_LINE_BYTES)? else {
            return Ok(true);
        };
        let line = size_line.trim();
        let (hex_part, ext) = line.split_once(';').unwrap_or((line, ""));
        let chunk_len = usize::from_str_radix(hex_part.trim(), 16)
            .with_context(|| format!("invalid ICAP chunk length {hex_part:?}"))?;
        if chunk_len == 0 {
            let ieof = ext.to_ascii_lowercase().contains("ieof");
            // Consume trailing CRLF (or optional trailers until empty line)
            for _ in 0..MAX_ICAP_TRAILERS {
                let Some(tr) = read_bounded_line(reader, MAX_ICAP_LINE_BYTES)? else {
                    break;
                };
                if tr == "\r\n" || tr == "\n" {
                    break;
                }
            }
            return Ok(ieof);
        }
        let mut rem = chunk_len;
        while rem > 0 {
            let want = rem.min(buf.len());
            reader.read_exact(&mut buf[..want])?;
            *total_read = total_read.saturating_add(want as u64);
            if *total_read > max_bytes {
                *too_large = true;
                if *total_read > max_bytes.saturating_add(65536) {
                    return Ok(true);
                }
            } else if !*too_large {
                up_w.append(&buf[..want])?;
            }
            rem -= want;
        }
        // Trailing CRLF after chunk payload
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
    }
}

/// Fuzz entrypoint exercising ICAP/1.0 request headers, `Encapsulated:` parsing,
/// chunked body framing, and response serialization on untrusted bytes.
pub fn fuzz_icap_parsers(data: &[u8]) {
    let mut reader = BufReader::new(std::io::Cursor::new(data));
    if let Ok(Some((_method, _uri, headers))) = read_icap_request(&mut reader) {
        let enc_val = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("encapsulated"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let enc = Encapsulated::parse(enc_val);
        let hdr_len = enc.body_offset().or(enc.null_body).unwrap_or(0).min(64 * 1024);
        let mut enc_hdrs = vec![0u8; hdr_len];
        if hdr_len > 0 && reader.read_exact(&mut enc_hdrs).is_err() {
            return;
        }
        // Exercise chunk line parsing against bounded remaining bytes
        let mut out = Vec::new();
        for _ in 0..32 {
            let Ok(Some(sz_line)) = read_bounded_line(&mut reader, MAX_ICAP_LINE_BYTES) else {
                break;
            };
            let line = sz_line.trim();
            let (hex_part, _ext) = line.split_once(';').unwrap_or((line, ""));
            let Ok(chunk_len) = usize::from_str_radix(hex_part.trim(), 16) else {
                break;
            };
            if chunk_len == 0 || chunk_len > 65536 {
                break;
            }
            let mut chunk = vec![0u8; chunk_len];
            if reader.read_exact(&mut chunk).is_err() {
                break;
            }
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            if reader.read_exact(&mut crlf).is_err() {
                break;
            }
            if out.len() > 256 * 1024 {
                break;
            }
        }
        let mut resp = Vec::new();
        let _ = send_icap_passthrough(&mut resp, "\"scour-fuzz\"", &enc, &enc_hdrs, &out);
        let sigs = vec![String::from_utf8_lossy(&data[..data.len().min(64)]).into_owned()];
        resp.clear();
        let _ = send_icap_blocked(&mut resp, "\"scour-fuzz\"", &sigs, "0000");
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Encapsulated::parse(s);
    }
}

fn send_icap_204<W: Write>(w: &mut W, istag: &str) -> Result<()> {
    let resp = format!(
        "ICAP/1.0 204 No Modification Needed\r\n\
         ISTag: {istag}\r\n\
         Encapsulated: null-body=0\r\n\r\n"
    );
    w.write_all(resp.as_bytes())?;
    w.flush()?;
    Ok(())
}

fn send_icap_error<W: Write>(w: &mut W, code: u16, reason: &str, istag: &str) -> Result<()> {
    let resp = format!(
        "ICAP/1.0 {code} {reason}\r\n\
         ISTag: {istag}\r\n\
         Encapsulated: null-body=0\r\n\r\n"
    );
    w.write_all(resp.as_bytes())?;
    w.flush()?;
    Ok(())
}

fn send_icap_passthrough<W: Write>(
    w: &mut W,
    istag: &str,
    enc: &Encapsulated,
    enc_hdrs: &[u8],
    body: &[u8],
) -> Result<()> {
    let enc_line = if body.is_empty() {
        if enc.res_hdr.is_some() {
            format!("res-hdr=0, null-body={}", enc_hdrs.len())
        } else if enc.req_hdr.is_some() {
            format!("req-hdr=0, null-body={}", enc_hdrs.len())
        } else {
            "null-body=0".into()
        }
    } else if enc.res_hdr.is_some() {
        format!("res-hdr=0, res-body={}", enc_hdrs.len())
    } else {
        format!("req-hdr=0, req-body={}", enc_hdrs.len())
    };
    let head = format!(
        "ICAP/1.0 200 OK\r\n\
         ISTag: {istag}\r\n\
         Encapsulated: {enc_line}\r\n\r\n"
    );
    w.write_all(head.as_bytes())?;
    w.write_all(enc_hdrs)?;
    if !body.is_empty() {
        write!(w, "{:x}\r\n", body.len())?;
        w.write_all(body)?;
        w.write_all(b"\r\n0\r\n\r\n")?;
    }
    w.flush()?;
    Ok(())
}

fn send_icap_blocked<W: Write>(w: &mut W, istag: &str, matches: &[String], blake3: &str) -> Result<()> {
    let sig = matches.first().map(|s| s.as_str()).unwrap_or("Malware.Detected");
    let sig_safe: String = sig.chars().filter(|c| !c.is_control() && *c != ';').collect();
    let html = format!(
        "<!doctype html><html><head><title>Blocked by Scour</title></head>\
         <body><h1>403 Blocked by Scour Security Gateway</h1>\
         <p>Threat detected: <code>{sig_safe}</code></p>\
         <p>BLAKE3: <code>{blake3}</code></p></body></html>"
    );
    let http_res_hdr = format!(
        "HTTP/1.1 403 Forbidden\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        html.len()
    );
    let icap_hdr = format!(
        "ICAP/1.0 200 OK\r\n\
         ISTag: {istag}\r\n\
         X-Infection-Found: Type=0; Resolution=2; Threat={sig_safe};\r\n\
         X-Violations-Found: {}\r\n\
         Encapsulated: res-hdr=0, res-body={}\r\n\r\n",
        matches.len(),
        http_res_hdr.len()
    );
    w.write_all(icap_hdr.as_bytes())?;
    w.write_all(http_res_hdr.as_bytes())?;
    write!(w, "{:x}\r\n", html.len())?;
    w.write_all(html.as_bytes())?;
    w.write_all(b"\r\n0\r\n\r\n")?;
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulated_header_parses_reqmod_and_respmod() {
        let e = Encapsulated::parse("req-hdr=0, res-hdr=128, res-body=256");
        assert_eq!(e.req_hdr, Some(0));
        assert_eq!(e.res_hdr, Some(128));
        assert_eq!(e.res_body, Some(256));
        assert!(e.has_body());

        let n = Encapsulated::parse("req-hdr=0, null-body=90");
        assert!(!n.has_body());
        assert_eq!(n.null_body, Some(90));
    }

    #[test]
    fn icap_blocked_response_contains_rfc_headers_and_chunked_body() {
        let mut out = Vec::new();
        send_icap_blocked(&mut out, "\"scour-test\"", &["Eicar-Signature".into()], "deadbeef").unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("ICAP/1.0 200 OK\r\n"));
        assert!(text.contains("X-Infection-Found: Type=0; Resolution=2; Threat=Eicar-Signature;"));
        assert!(text.contains("HTTP/1.1 403 Forbidden"));
        assert!(text.ends_with("\r\n0\r\n\r\n"));
    }
}
