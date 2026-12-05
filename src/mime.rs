//! Safe MIME / email parser: extracts multipart parts, base64, quoted-printable,
//! uuencoded attachments, and nested message/rfc822 bodies under strict memory limits.

/// Maximum MIME parts extracted from a single email message.
const MAX_MIME_PARTS: usize = 256;

/// Extract decoded payloads from a MIME email message.
pub fn extract_parts(data: &[u8], max_part_size: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    visit_parts(data, max_part_size, false, |bytes, _| {
        out.push(bytes);
        true
    });
    out
}

pub(crate) struct Attachment {
    pub part: String,
    pub filename: Option<String>,
}

pub(crate) fn visit_parts(data: &[u8], max_part_size: usize, details: bool, visit: impl FnMut(Vec<u8>, Option<&Attachment>) -> bool) {
    let mut visitor = PartVisitor { remaining: MAX_MIME_PARTS, details, visit };
    parse_entity(data, max_part_size, 0, &mut Vec::new(), None, false, &mut visitor);
}

struct PartVisitor<F> {
    remaining: usize,
    details: bool,
    visit: F,
}

impl<F: FnMut(Vec<u8>, Option<&Attachment>) -> bool> PartVisitor<F> {
    fn emit(&mut self, bytes: Vec<u8>, attachment: Option<&Attachment>) {
        if self.remaining > 0 {
            self.remaining -= 1;
            if !(self.visit)(bytes, attachment) { self.remaining = 0; }
        }
    }
}

fn attachment(path: &[usize], filename: Option<String>) -> Attachment {
    let part = if path.is_empty() { "1".into() } else { path.iter().map(usize::to_string).collect::<Vec<_>>().join(".") };
    Attachment { part, filename }
}

pub(crate) fn find_header_end(data: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < data.len() {
        if i + 3 < data.len() && &data[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
        if i + 1 < data.len() && &data[i..i + 2] == b"\n\n" {
            return Some((i, i + 2));
        }
        i += 1;
    }
    None
}

/// Strip RFC-822 `(comments)` (including nested comments and escaped `\)`) outside double quotes.
fn strip_rfc822_comments(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    let mut in_quote = false;
    let mut cdepth = 0u32;
    while i < b.len() {
        let c = b[i];
        if cdepth > 0 {
            if c == b'\\' && i + 1 < b.len() {
                i += 2;
                continue;
            }
            if c == b'(' {
                cdepth += 1;
            } else if c == b')' {
                cdepth -= 1;
                if cdepth == 0 {
                    out.push(b' ');
                }
            }
            i += 1;
            continue;
        }
        if in_quote {
            if c == b'\\' && i + 1 < b.len() {
                out.push(b'\\');
                out.push(b[i + 1]);
                i += 2;
                continue;
            }
            if c == b'"' {
                in_quote = false;
            }
            out.push(c);
            i += 1;
            continue;
        }
        if c == b'"' {
            in_quote = true;
            out.push(b'"');
        } else if c == b'(' {
            cdepth = 1;
        } else {
            out.push(c);
        }
        i += 1;
    }
    String::from_utf8(out).expect("removing ASCII comments preserves UTF-8")
}

/// Unfold RFC 5322 headers into `(lowercase_name, value)` pairs, stripping comments in header names.
pub(crate) fn parse_headers(hdr_bytes: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(hdr_bytes);
    let mut headers: Vec<(String, String)> = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = headers.last_mut() {
                last.1.push(' ');
                last.1.push_str(line.trim());
            }
        } else if let Some((k, v)) = line.split_once(':') {
            let clean_k = strip_rfc822_comments(k).trim().to_ascii_lowercase();
            headers.push((clean_k, v.trim().to_string()));
        }
    }
    headers
}

/// Extract all candidate `boundary` values from a `Content-Type` header, handling
/// RFC-822 comments, quoted-pair unescaping (`\"`, `\\`), and RFC-2231 `boundary*0*=charset'lang'val`.
pub(crate) fn extract_boundaries(header_val: &str) -> Vec<String> {
    parameter_values(header_val, "boundary")
}

pub(crate) fn parameter_values(header_val: &str, parameter: &str) -> Vec<String> {
    let clean = strip_rfc822_comments(header_val);
    let bytes = clean.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut rfc2231: Vec<(u32, String)> = Vec::new();

    // Split on `;` outside double quotes (backslash only escapes inside quotes per RFC 2045)
    let mut segs: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let mut in_q = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        if in_q {
            if c == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if c == b'"' { in_q = false; }
        } else if c == b'"' {
            in_q = true;
        } else if c == b';' {
            segs.push(&clean[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    segs.push(&clean[start..]);

    let parse_val = |raw: &str| -> (String, Option<String>) {
        let r = raw.trim();
        if let Some(q) = r.strip_prefix('"') {
            let mut v = Vec::new();
            let qb = q.as_bytes();
            let mut j = 0;
            while j < qb.len() {
                if qb[j] == b'\\' && j + 1 < qb.len() {
                    v.push(qb[j + 1]);
                    j += 2;
                } else if qb[j] == b'"' {
                    break;
                } else {
                    v.push(qb[j]);
                    j += 1;
                }
            }
            (String::from_utf8_lossy(&v).into_owned(), None)
        } else {
            // Unquoted token: emit literal token up to whitespace, plus a variant
            // stripping trailing/escape backslashes to defeat MIME-client smuggling
            // discrepancies (e.g. `boundary=X\;` or `boundary=X\ name=a`).
            let raw_tok = r.split(|c: char| c.is_ascii_whitespace()).next().unwrap_or("");
            let alt = raw_tok.trim_end_matches('\\');
            let alt_opt = if !alt.is_empty() && alt != raw_tok {
                Some(alt.to_string())
            } else {
                None
            };
            (raw_tok.to_string(), alt_opt)
        }
    };

    for seg in segs {
        let Some((k, v)) = seg.split_once('=') else { continue };
        let kl = k.trim().to_ascii_lowercase();
        if kl == parameter {
            let (val, alt) = parse_val(v);
            if parameter != "boundary" {
                if !val.is_empty() { out.push(val); }
                continue;
            }
            for cand in [Some(val), alt].into_iter().flatten() {
                if !cand.is_empty() && cand.len() <= 200 && !out.contains(&cand) {
                    out.push(cand);
                }
            }
        } else if let Some(rest) = kl.strip_prefix(parameter).and_then(|k| k.strip_prefix('*')) {
            let extended = rest.ends_with('*') || (rest.is_empty() && parameter != "boundary");
            let num_s = rest.trim_end_matches('*');
            let sec: u32 = if num_s.is_empty() { 0 } else if let Ok(n) = num_s.parse() { n } else { continue };
            let (mut val, _) = parse_val(v);
            if extended && sec == 0 {
                if let Some((_, after1)) = val.split_once('\'') {
                    if let Some((_, after2)) = after1.split_once('\'') {
                        val = pct_decode(after2);
                    }
                }
            } else if extended {
                val = pct_decode(&val);
            }
            rfc2231.push((sec, val));
        }
    }
    if !rfc2231.is_empty() {
        rfc2231.sort_by_key(|(s, _)| *s);
        let joined: String = rfc2231.into_iter().map(|(_, s)| s).collect();
        if !joined.is_empty() && (parameter != "boundary" || joined.len() <= 200) && !out.contains(&joined) {
            if parameter == "boundary" { out.push(joined); } else { out.insert(0, joined); }
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(b[i + 1]), hex_nibble(b[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `cut`: `data` is a part of a multipart body without the line break before the boundary.
#[allow(clippy::too_many_arguments)]
fn parse_entity<F: FnMut(Vec<u8>, Option<&Attachment>) -> bool>(
    data: &[u8], max_part_size: usize, depth: usize, path: &mut Vec<usize>,
    enclosing: Option<&Attachment>, cut: bool, visitor: &mut PartVisitor<F>,
) {
    if depth > 8 || visitor.remaining == 0 || data.is_empty() {
        return;
    }
    let Some((hdr_end, body_start)) = find_header_end(data) else { return };
    let headers = parse_headers(&data[..hdr_end]);
    let body = &data[body_start..];

    let mut content_type = String::new();
    let mut cte = String::new();
    for (k, v) in &headers {
        if k == "content-type" && content_type.is_empty() {
            content_type = v.clone();
        } else if k == "content-transfer-encoding" && cte.is_empty() {
            cte = v.to_ascii_lowercase();
        }
    }

    let ct_lower = content_type.to_ascii_lowercase();
    let local = if visitor.details && enclosing.is_none() {
        let disposition = headers.iter().find(|(k, _)| k == "content-disposition").map_or("", |(_, v)| v.as_str());
        let filename = parameter_values(disposition, "filename").into_iter().next()
            .or_else(|| parameter_values(&content_type, "name").into_iter().next());
        let explicit = disposition.split(';').next().unwrap_or("").trim().eq_ignore_ascii_case("attachment");
        let implicit = depth > 0 && !ct_lower.is_empty() && !ct_lower.starts_with("text/") && !ct_lower.starts_with("multipart/");
        (explicit || filename.is_some() || implicit).then(|| attachment(path, filename))
    } else { None };
    let owner = enclosing.or(local.as_ref());
    if ct_lower.starts_with("multipart/") {
        let boundaries = extract_boundaries(&content_type);
        if !boundaries.is_empty() {
            for boundary in boundaries {
                let delim = format!("--{boundary}");
                let delim_bytes = delim.as_bytes();
                let mut pos = 0usize;
                let mut first = true;
                let mut index = 0;
                let mut closed = false;
                let mut from = 0usize;
                while let Some(rel) = memchr::memmem::find(&body[from..], delim_bytes) {
                    let hit = from + rel;
                    // a boundary only at the start of a line
                    if hit > 0 && !matches!(body[hit - 1], b'\n' | b'\r') {
                        from = hit + 1;
                        continue;
                    }
                    if !first {
                        index += 1;
                        let mut part = &body[pos..hit];
                        if part.ends_with(b"\r\n") {
                            part = &part[..part.len() - 2];
                        } else if part.ends_with(b"\n") {
                            part = &part[..part.len() - 1];
                        }
                        if !part.is_empty() {
                            path.push(index);
                            parse_entity(part, max_part_size, depth + 1, path, owner, true, visitor);
                            path.pop();
                            if visitor.remaining == 0 {
                                return;
                            }
                        }
                    }
                    first = false;
                    let after_delim = hit + delim_bytes.len();
                    if body.get(after_delim..after_delim + 2) == Some(b"--") {
                        closed = true;
                        break;
                    }
                    pos = match memchr::memchr(b'\n', &body[after_delim..]) {
                        Some(nl) => after_delim + nl + 1,
                        None => {
                            closed = true;
                            break;
                        }
                    };
                    from = pos;
                }
                // a last part without a closing boundary runs to the end
                if !first && !closed && pos < body.len() {
                    path.push(index + 1);
                    parse_entity(&body[pos..], max_part_size, depth + 1, path, owner, false, visitor);
                    path.pop();
                    if visitor.remaining == 0 {
                        return;
                    }
                }
            }
            return;
        }
    }

    // Decode transfer encoding
    let decoded = if cte.contains("base64") {
        Some(decode_base64(body, max_part_size))
    } else if cte.contains("quoted-printable") {
        Some(decode_quoted_printable(body, max_part_size))
    } else if !body.is_empty() && body.len() <= max_part_size {
        // also the body of a message that is not multipart: ClamAV scans it as an object of its
        // own (text or HTML), not only as part of the raw message
        if ct_lower.starts_with("message/rfc822") {
            parse_entity(body, max_part_size, depth + 1, path, owner, false, visitor);
        }
        Some(mail_text(body, cut))
    } else {
        None
    };

    if let Some(bytes) = decoded {
        if !bytes.is_empty() {
            if ct_lower.starts_with("message/rfc822") && (cte.contains("base64") || cte.contains("quoted-printable")) {
                parse_entity(&bytes, max_part_size, depth + 1, path, owner, false, visitor);
            }
            visitor.emit(bytes, owner);
        }
    }

    // Also detect inline uuencoded blocks (`begin <mode> <filename>\n...end`)
    if visitor.remaining > 0 {
        extract_uuencoded(body, max_part_size, path, owner, visitor);
    }
}

/// A body without base64 or quoted-printable encoding as ClamAV scans it: lines (ended by LF, CR LF
/// or CR) each written with LF, NUL bytes dropped, empty lines at the start dropped and a run of
/// them written once. `cut`: the line break before the boundary was removed (it ends a line).
fn mail_text(body: &[u8], cut: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 1);
    let mut blank = true;
    let mut i = 0;
    while i < body.len() {
        let e = memchr::memchr2(b'\n', b'\r', &body[i..]).map_or(body.len(), |p| i + p);
        let line = &body[i..e];
        if !(line.is_empty() && blank) {
            out.extend(line.iter().filter(|&&c| c != 0));
            out.push(b'\n');
        }
        blank = line.is_empty();
        i = if body.get(e) == Some(&b'\r') && body.get(e + 1) == Some(&b'\n') { e + 2 } else { e + 1 };
    }
    // the removed line break ended the last line: an empty one when the part ends in a line break
    if cut && !blank && body.last().is_some_and(|&c| c == b'\n' || c == b'\r') {
        out.push(b'\n');
    }
    out
}

/// Permissive RFC 2045 base64 decoder ignoring whitespace/newlines, capped at `max_out`.
pub fn decode_base64(input: &[u8], max_out: usize) -> Vec<u8> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let est = (input.len() / 4 * 3).min(max_out).min(1 << 20);
    let mut out = Vec::with_capacity(est);
    let mut buf = [0u8; 4];
    let mut n = 0usize;
    for &b in input {
        if b == b'=' {
            break;
        }
        let Some(v) = val(b) else { continue };
        buf[n] = v;
        n += 1;
        if n == 4 {
            if out.len() + 3 > max_out {
                break;
            }
            out.push((buf[0] << 2) | (buf[1] >> 4));
            out.push((buf[1] << 4) | (buf[2] >> 2));
            out.push((buf[2] << 6) | buf[3]);
            n = 0;
        }
    }
    if n >= 2 && out.len() < max_out {
        out.push((buf[0] << 2) | (buf[1] >> 4));
        if n >= 3 && out.len() < max_out {
            out.push((buf[1] << 4) | (buf[2] >> 2));
        }
    }
    out
}

/// Quoted-printable decoder (RFC 2045), capped at `max_out`.
pub fn decode_quoted_printable(input: &[u8], max_out: usize) -> Vec<u8> {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len().min(max_out).min(1 << 20));
    let mut i = 0;
    while i < input.len() && out.len() < max_out {
        if input[i] == b'=' {
            if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 1 < input.len() && input[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < input.len() {
                if let (Some(hi), Some(lo)) = (hex(input[i + 1]), hex(input[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn extract_uuencoded<F: FnMut(Vec<u8>, Option<&Attachment>) -> bool>(
    body: &[u8], max_out: usize, path: &mut Vec<usize>, owner: Option<&Attachment>, visitor: &mut PartVisitor<F>,
) {
    let mut pos = 0;
    let mut index = 0;
    while let Some(rel) = memchr::memmem::find(&body[pos..], b"begin ") {
        let hit = pos + rel;
        let at_bol = hit == 0 || body[hit - 1] == b'\n';
        pos = hit + 6;
        if !at_bol {
            continue;
        }
        // Check 3 octal digits + space
        if body.get(hit + 6..hit + 10).is_none_or(|s| !s[..3].iter().all(|c| (b'0'..=b'7').contains(c)) || s[3] != b' ') {
            continue;
        }
        let Some(nl) = memchr::memchr(b'\n', &body[hit..]) else { break };
        let mut cur = hit + nl + 1;
        let mut decoded = Vec::new();
        while cur < body.len() && decoded.len() < max_out {
            let line_end = memchr::memchr(b'\n', &body[cur..]).map_or(body.len(), |x| cur + x);
            let mut line = &body[cur..line_end];
            if line.ends_with(b"\r") {
                line = &line[..line.len() - 1];
            }
            cur = (line_end + 1).min(body.len());
            if line == b"end" || line == b"`" || line.is_empty() {
                break;
            }
            let len = ((line[0].wrapping_sub(32)) & 0x3f) as usize;
            if len == 0 {
                break;
            }
            let mut written = 0;
            for chunk in line[1..].chunks(4) {
                if chunk.len() < 4 {
                    break;
                }
                let a = (chunk[0].wrapping_sub(32)) & 0x3f;
                let b = (chunk[1].wrapping_sub(32)) & 0x3f;
                let c = (chunk[2].wrapping_sub(32)) & 0x3f;
                let d = (chunk[3].wrapping_sub(32)) & 0x3f;
                let bytes = [(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d];
                for &x in &bytes {
                    if written >= len || decoded.len() >= max_out {
                        break;
                    }
                    decoded.push(x);
                    written += 1;
                }
            }
        }
        if !decoded.is_empty() {
            index += 1;
            let local = if visitor.details && owner.is_none() {
                path.push(index);
                let name = String::from_utf8_lossy(&body[hit + 10..hit + nl]).trim().to_owned();
                let loc = attachment(path, Some(name));
                path.pop();
                Some(loc)
            } else { None };
            visitor.emit(decoded, owner.or(local.as_ref()));
            if visitor.remaining == 0 { return; }
        }
        pos = cur;
    }
}
