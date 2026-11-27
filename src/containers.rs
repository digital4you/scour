//! Pure-Rust, memory-safe container unpackers and deep payload extractors:
//! - 7-Zip (`.7z`) via `sevenz-rust2`
//! - Zstd (`.zst`) via `ruzstd`
//! - ISO-9660 & Joliet (`.iso`) optical disc images
//! - RTF (`{\rtf`) `\objdata` hex-encoded OLE 1.0 / `Ole10Native` / OLE2 payloads
//! - OneNote (`.one`) `FileDataStoreObject` embedded attachments
//! - ZIP polyglot / SFX trailing archive detector (`PK\x05\x06` EOCD scan)
//! - PE trailing overlay extractor
//! - HTML/SVG smuggling, PowerShell `-enc` UTF-16LE base64, and PHP base64/gzinflate deobfuscation
//! - Fast 1-pass Shannon entropy calculation

use std::collections::HashSet;
use std::io::{Cursor, Read};

const MAX_ITEMS: usize = 256;

pub struct ExtractedItem {
    pub name: String,
    pub data: Vec<u8>,
    pub compressed_size: u64,
    pub crc32: Option<u32>,
    pub encrypted: bool,
}

/// Result of extracting a 7z archive under strict size/count caps.
pub struct ArchiveExtract {
    pub items: Vec<ExtractedItem>,
    pub encrypted_seen: bool,
}

/// Extract files from a 7-Zip (`.7z`) archive (pure Rust, capped per-file and total bytes).
pub fn extract_7z(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> ArchiveExtract {
    let mut res = ArchiveExtract { items: Vec::new(), encrypted_seen: false };
    let mut reader = match sevenz_rust2::ArchiveReader::new(Cursor::new(data), sevenz_rust2::Password::empty()) {
        Ok(r) => r,
        Err(_) => {
            // Encrypted headers in 7z fail to open with empty password
            if data.starts_with(b"7z\xBC\xAF\x27\x1C") {
                res.encrypted_seen = true;
            }
            return res;
        }
    };
    let mut total = 0usize;
    let limit_files = max_files.min(MAX_ITEMS);
    let _ = reader.for_each_entries(|entry, r| {
        if res.items.len() >= limit_files || total >= max_total {
            return Ok(false);
        }
        if entry.is_directory() {
            return Ok(true);
        }
        let ulen = entry.size() as usize;
        let budget = max_one.min(max_total.saturating_sub(total));
        if ulen > budget {
            return Ok(true);
        }
        let mut buf = Vec::with_capacity(ulen.min(1 << 20));
        match r.take(budget as u64 + 1).read_to_end(&mut buf) {
            Ok(_) if buf.len() <= budget => {
                total += buf.len();
                res.items.push(ExtractedItem {
                    name: entry.name().to_string(),
                    data: buf,
                    compressed_size: entry.compressed_size,
                    crc32: if entry.has_crc { Some(entry.crc as u32) } else { None },
                    encrypted: false,
                });
            }
            Err(_) => {
                res.encrypted_seen = true;
            }
            _ => {}
        }
        Ok(true)
    });
    res
}

/// Decompress a Zstandard (`.zst`) stream under strict output cap.
pub fn extract_zstd(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut dec = ruzstd::decoding::StreamingDecoder::new(Cursor::new(data)).ok()?;
    let mut out = Vec::new();
    let mut limited = dec.by_ref().take(max_out as u64 + 1);
    let _ = limited.read_to_end(&mut out);
    if out.is_empty() || out.len() > max_out {
        return None;
    }
    Some(out)
}

/// Detect an ISO-9660 / Joliet disc image (`CD001` at sector 16 / offset `0x8001`).
pub fn is_iso9660(data: &[u8]) -> bool {
    data.len() >= 0x8800 && data.get(0x8001..0x8006) == Some(b"CD001")
}

/// Pure-Rust ISO-9660 & Joliet (UTF-16BE) file extractor with visited-LBA cycle guard.
pub fn extract_iso9660(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<ExtractedItem> {
    let mut out = Vec::new();
    if !is_iso9660(data) {
        return out;
    }
    const SECT: usize = 2048;

    // Scan volume descriptors starting at sector 16 (prefer Joliet SVD type 2 if present, else PVD type 1)
    let mut root_pvd: Option<(u32, u32)> = None;
    let mut root_joliet: Option<(u32, u32)> = None;
    for sec in 16..48usize {
        let off = sec * SECT;
        let Some(vd) = data.get(off..off + SECT) else { break };
        if &vd[1..6] != b"CD001" {
            break;
        }
        let vtype = vd[0];
        if vtype == 255 {
            break; // Volume Descriptor Set Terminator
        }
        if vtype == 1 || vtype == 2 {
            // Root directory record at offset 156 (34 bytes): extent LBA at +2 (u32 LE), data len at +10 (u32 LE)
            let lba = u32::from_le_bytes([vd[158], vd[159], vd[160], vd[161]]);
            let dlen = u32::from_le_bytes([vd[166], vd[167], vd[168], vd[169]]);
            if vtype == 1 {
                root_pvd = Some((lba, dlen));
            } else if vtype == 2 && vd[88] == 0x25 && vd[89] == 0x2F {
                // Joliet escape sequence `%/@`, `%/C`, `%/E`
                root_joliet = Some((lba, dlen));
            }
        }
    }

    let (start_root, is_joliet) = match root_joliet.or(root_pvd) {
        Some(r) => (r, root_joliet.is_some()),
        None => return out,
    };

    let mut visited_dirs: HashSet<u32> = HashSet::new();
    let mut stack: Vec<(String, u32, u32, u8)> = vec![(String::new(), start_root.0, start_root.1, 0)];
    let mut total = 0usize;
    let limit_files = max_files.min(MAX_ITEMS);

    while let Some((prefix, lba, dlen, depth)) = stack.pop() {
        if depth > 12 || out.len() >= limit_files || total >= max_total || !visited_dirs.insert(lba) {
            continue;
        }
        let dir_off = (lba as usize).saturating_mul(SECT);
        let dir_len = (dlen as usize).min(4 << 20);
        let Some(dir) = data.get(dir_off..dir_off.saturating_add(dir_len).min(data.len())) else { continue };

        let mut pos = 0usize;
        while pos < dir.len() && out.len() < limit_files && total < max_total {
            let rec_len = dir[pos] as usize;
            if rec_len == 0 {
                // Skip to next 2048-byte sector boundary
                pos = (pos / SECT + 1) * SECT;
                continue;
            }
            if rec_len < 34 || pos + rec_len > dir.len() {
                break;
            }
            let rec = &dir[pos..pos + rec_len];
            pos += rec_len;

            let extent = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]);
            let flen = u32::from_le_bytes([rec[10], rec[11], rec[12], rec[13]]) as usize;
            let flags = rec[25];
            let name_len = rec[32] as usize;
            if 33 + name_len > rec.len() || name_len == 0 {
                continue;
            }
            let raw_name = &rec[33..33 + name_len];
            // Skip `.` (0x00) and `..` (0x01)
            if name_len == 1 && (raw_name[0] == 0 || raw_name[0] == 1) {
                continue;
            }
            let mut name = if is_joliet {
                let u16s: Vec<u16> = raw_name.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                String::from_utf16_lossy(&u16s)
            } else {
                String::from_utf8_lossy(raw_name).into_owned()
            };
            if let Some(semi) = name.find(';') {
                name.truncate(semi);
            }
            let full_name = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };

            if (flags & 0x02) != 0 {
                // Directory
                stack.push((full_name, extent, flen as u32, depth + 1));
            } else if flen > 0 {
                let budget = max_one.min(max_total.saturating_sub(total));
                if flen <= budget {
                    let foff = (extent as usize).saturating_mul(SECT);
                    if let Some(slice) = data.get(foff..foff.saturating_add(flen)) {
                        total += slice.len();
                        out.push(ExtractedItem {
                            name: full_name,
                            data: slice.to_vec(),
                            compressed_size: flen as u64,
                            crc32: None,
                            encrypted: false,
                        });
                    }
                }
            }
        }
    }
    out
}

/// Detect RTF (`{\rtf` or `{\rt`) documents.
pub fn is_rtf(data: &[u8]) -> bool {
    let trimmed = data.iter().position(|&b| !b.is_ascii_whitespace()).map_or(&[][..], |i| &data[i..]);
    trimmed.starts_with(b"{\\rtf") || trimmed.starts_with(b"{\\rt")
}

/// Extract hex-encoded `\objdata` embedded objects (and unwrap OLE 1.0 Package / `Ole10Native` headers)
/// from RTF documents (catches `clam.exe.rtf` and real-world RTF droppers).
pub fn extract_rtf_objects(data: &[u8], max_one: usize, max_total: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut pos = 0usize;

    while pos < data.len() && out.len() < 64 && total < max_total {
        let Some(rel) = memchr::memmem::find(&data[pos..], b"\\objdata") else { break };
        let mut i = pos + rel + 8;
        // Skip optional control word parameter / whitespace
        while i < data.len() && (data[i].is_ascii_whitespace() || data[i] == b'-' || data[i].is_ascii_digit()) {
            if data[i].is_ascii_whitespace() {
                i += 1;
                break;
            }
            i += 1;
        }
        // Collect hex digits inside the enclosing `{...}` group, skipping whitespace and nested `{\*...}` control words
        let budget = max_one.min(max_total.saturating_sub(total));
        let mut raw = Vec::new();
        let mut hi: Option<u8> = None;
        let mut depth = 0i32;
        while i < data.len() && raw.len() < budget {
            let b = data[i];
            match b {
                b'{' => {
                    depth += 1;
                    i += 1;
                }
                b'}' => {
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                    depth -= 1;
                    i += 1;
                }
                b'\\' => {
                    // Skip RTF control word inside objdata (e.g. `\binN` or line continuation)
                    i += 1;
                    while i < data.len() && data[i].is_ascii_alphabetic() { i += 1; }
                    if i < data.len() && data[i] == b'-' { i += 1; }
                    while i < data.len() && data[i].is_ascii_digit() { i += 1; }
                    if i < data.len() && data[i] == b' ' { i += 1; }
                }
                _ => {
                    if let Some(nib) = hex_nib(b) {
                        if let Some(h) = hi.take() {
                            raw.push((h << 4) | nib);
                        } else {
                            hi = Some(nib);
                        }
                    }
                    i += 1;
                }
            }
        }
        pos = i;
        if raw.len() < 16 {
            continue;
        }

        // Unwrap OLE 1.0 Object Header (version 0x00000501, format 2=embedded) -> inner OLE2 or Ole10Native Package!
        if let Some(inner) = unwrap_ole10_object(&raw) {
            if !inner.is_empty() && total + inner.len() <= max_total {
                total += inner.len();
                out.push(inner);
            }
        }
        if total + raw.len() <= max_total {
            total += raw.len();
            out.push(raw);
        }
    }
    out
}

fn hex_nib(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Unwrap an OLE 1.0 Object stream (used in RTF `\objdata`):
/// `u32 version (0x00000501)`, `u32 format_id (2=Embedded)`,
/// `u32 class_len + class_name`, `u32 topic_len + topic`, `u32 item_len + item`,
/// `u32 native_size + native_bytes`. If `native_bytes` is a `Package` (Ole10Native), unwrap that too!
fn unwrap_ole10_object(b: &[u8]) -> Option<Vec<u8>> {
    let rd32 = |o: usize| b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    if rd32(0)? != 0x0000_0501 {
        return None;
    }
    let fmt = rd32(4)?;
    if fmt != 1 && fmt != 2 {
        return None;
    }
    let mut i = 8usize;
    // Skip 3 length-prefixed strings: ClassName, TopicName, ItemName
    for _ in 0..3 {
        let len = rd32(i)? as usize;
        i = i.checked_add(4)?.checked_add(len)?;
        if i > b.len() {
            return None;
        }
    }
    let native_sz = rd32(i)? as usize;
    i = i.checked_add(4)?;
    let native = b.get(i..i.checked_add(native_sz)?.min(b.len()))?;
    // If `native` starts with OLE 1.0 Package flags `0x0002`, unwrap inner file payload (like `Ole10Native`)!
    if native.len() >= 12 && native[0] == 2 && native[1] == 0 {
        let mut wrapped = Vec::with_capacity(4 + native.len());
        wrapped.extend_from_slice(&(native.len() as u32).to_le_bytes());
        wrapped.extend_from_slice(native);
        if let Some((_, payload)) = crate::ole2::extract_ole10native_pub(&wrapped) {
            return Some(payload);
        }
    }
    Some(native.to_vec())
}

/// Detect Microsoft OneNote (`.one`) files by their 16-byte `guidFileType` header.
pub fn is_onenote(data: &[u8]) -> bool {
    const ONENOTE_MAGIC: [u8; 16] = [
        0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D,
        0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3,
    ];
    data.starts_with(&ONENOTE_MAGIC)
}

/// Extract embedded files (`FileDataStoreObject` GUID) from OneNote `.one` documents.
pub fn extract_onenote_files(data: &[u8], max_one: usize, max_total: usize) -> Vec<Vec<u8>> {
    // MS-ONESTORE FileDataStoreObject header GUID: {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}
    const FDS_GUID: [u8; 16] = [
        0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45,
        0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC,
    ];
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut pos = 0usize;
    while pos + 36 <= data.len() && out.len() < 64 && total < max_total {
        let Some(rel) = memchr::memmem::find(&data[pos..], &FDS_GUID) else { break };
        let start = pos + rel;
        pos = start + 16;
        // Layout: 16-byte GUID, u64 cbLength, u32 unused, u64 reserved (total 36 bytes header), then file bytes
        let Some(len_bytes) = data.get(start + 16..start + 24) else { break };
        let cb_len = u64::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
        let payload_start = start + 36;
        let budget = max_one.min(max_total.saturating_sub(total));
        if cb_len > 0 && cb_len <= budget {
            if let Some(slice) = data.get(payload_start..payload_start.saturating_add(cb_len)) {
                total += slice.len();
                out.push(slice.to_vec());
                pos = payload_start + cb_len;
            }
        }
    }
    out
}

/// Detect a trailing ZIP archive appended to another file (SFX `.exe` or JPEG/PNG/PDF+ZIP polyglot).
/// Returns the slice starting at the embedded ZIP (ready for `zip::ZipArchive::new`) if valid.
pub fn find_trailing_zip(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 30 || data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        return None;
    }
    let tail_start = data.len().saturating_sub(65_557);
    let tail = &data[tail_start..];
    let eocd_rel = memchr::memmem::rfind(tail, b"PK\x05\x06")?;
    let eocd_off = tail_start + eocd_rel;
    if eocd_off + 22 > data.len() {
        return None;
    }
    let cd_size = u32::from_le_bytes(data[eocd_off + 12..eocd_off + 16].try_into().ok()?) as usize;
    let cd_off = u32::from_le_bytes(data[eocd_off + 16..eocd_off + 20].try_into().ok()?) as usize;
    if cd_size == 0 || cd_size > eocd_off {
        return None;
    }
    let actual_cd = eocd_off.checked_sub(cd_size)?;
    if data.get(actual_cd..actual_cd + 4) != Some(b"PK\x01\x02") {
        return None;
    }
    let zip_base = actual_cd.checked_sub(cd_off)?;
    if zip_base > 0 && data.get(zip_base..zip_base + 4) == Some(b"PK\x03\x04") {
        Some(&data[zip_base..])
    } else {
        None
    }
}

/// Extract trailing PE overlay (bytes after the last PE section, where SFX/NSIS/PyInstaller/AutoIt live).
pub fn pe_overlay<'a>(data: &'a [u8], exe: &crate::filetype::ExeInfo) -> Option<&'a [u8]> {
    let mut end = 0usize;
    for s in &exe.sections {
        end = end.max((s.raw_off as usize).saturating_add(s.raw_size as usize));
    }
    if end >= 512 && end + 64 <= data.len() {
        Some(&data[end..])
    } else {
        None
    }
}

/// Check if a buffer is an SVG document and whether it contains active scripts/event handlers.
pub fn detect_svg_script(data: &[u8]) -> (bool, bool) {
    let head = &data[..data.len().min(1024)];
    let is_svg = find_ci(head, b"<svg").is_some();
    if !is_svg {
        return (false, false);
    }
    let scan = &data[..data.len().min(512 << 10)];
    let has_script = find_ci(scan, b"<script").is_some()
        || find_ci(scan, b"javascript:").is_some()
        || find_ci(scan, b"onload=").is_some()
        || find_ci(scan, b"onerror=").is_some()
        || find_ci(scan, b"onclick=").is_some()
        || find_ci(scan, b"onmouseover=").is_some();
    (true, has_script)
}

fn find_ci(hay: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || hay.len() < needle_lower.len() {
        return None;
    }
    let b0 = needle_lower[0];
    let b0_up = b0.to_ascii_uppercase();
    let end = hay.len() - needle_lower.len() + 1;
    let mut i = 0;
    while i < end {
        let rel = if b0 != b0_up {
            memchr::memchr2(b0, b0_up, &hay[i..end])
        } else {
            memchr::memchr(b0, &hay[i..end])
        }?;
        let pos = i + rel;
        if hay[pos..pos + needle_lower.len()].eq_ignore_ascii_case(needle_lower) {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

/// Deobfuscate embedded payloads in HTML/SVG/JS/PHP/PowerShell scripts:
/// - JS HTML smuggling: `atob("...")` / `atob('...')`
/// - PHP webshells: `base64_decode("...")` (and `gzinflate(base64_decode(...))`)
/// - PowerShell encoded commands: `-enc <base64>` / `-EncodedCommand <base64>` (UTF-16LE -> UTF-8)
pub fn extract_deobfuscated_blobs(data: &[u8], max_one: usize, max_total: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut total = 0usize;
    let cap = data.len().min(4 << 20);
    let scan = &data[..cap];

    // 1. `atob("...")` and `base64_decode("...")`
    for marker in [&b"atob("[..], &b"base64_decode("[..]] {
        let mut pos = 0usize;
        while pos < scan.len() && out.len() < 16 && total < max_total {
            let Some(rel) = find_ci(&scan[pos..], marker) else { break };
            let mut i = pos + rel + marker.len();
            pos = i;
            while i < scan.len() && scan[i].is_ascii_whitespace() { i += 1; }
            let Some(&q) = scan.get(i) else { break };
            if q != b'"' && q != b'\'' { continue; }
            i += 1;
            let Some(end_rel) = memchr::memchr(q, &scan[i..]) else { break };
            let b64 = &scan[i..i + end_rel];
            pos = i + end_rel + 1;
            if b64.len() < 24 { continue; }
            let budget = max_one.min(max_total.saturating_sub(total));
            let dec = crate::mime::decode_base64(b64, budget);
            if dec.len() >= 16 {
                // Also try raw deflate (`gzinflate`) if PHP `gzinflate(base64_decode(...))`
                let mut inflated = Vec::new();
                if marker == b"base64_decode(" {
                    let mut d = flate2::read::DeflateDecoder::new(&dec[..]);
                    let _ = std::io::Read::by_ref(&mut d).take(budget as u64 + 1).read_to_end(&mut inflated);
                }
                if inflated.len() >= 16 && inflated.len() <= budget && total + inflated.len() <= max_total {
                    total += inflated.len();
                    out.push(inflated);
                }
                if total + dec.len() <= max_total {
                    total += dec.len();
                    out.push(dec);
                }
            }
        }
    }

    // 2. PowerShell `-enc <b64>` / `-encodedcommand <b64>` / `-e <b64>`
    for marker in [&b"-encodedcommand "[..], &b"-enc "[..], &b"-ec "[..]] {
        let mut pos = 0usize;
        while pos < scan.len() && out.len() < 16 && total < max_total {
            let Some(rel) = find_ci(&scan[pos..], marker) else { break };
            let mut i = pos + rel + marker.len();
            while i < scan.len() && (scan[i] == b' ' || scan[i] == b'\t' || scan[i] == b'"' || scan[i] == b'\'') {
                i += 1;
            }
            let end = scan[i..]
                .iter()
                .position(|&c| !(c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'='))
                .map_or(scan.len(), |x| i + x);
            pos = end;
            if end - i < 24 { continue; }
            let budget = max_one.min(max_total.saturating_sub(total));
            let dec = crate::mime::decode_base64(&scan[i..end], budget);
            if dec.len() >= 16 {
                // If UTF-16LE (every odd byte is NUL in ASCII PowerShell commands), also decode to UTF-8!
                let nul_odd = dec.chunks_exact(2).filter(|c| c[1] == 0).count();
                if dec.len() >= 20 && nul_odd * 4 >= dec.len() {
                    let u16s: Vec<u16> = dec.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                    let utf8 = String::from_utf16_lossy(&u16s).into_bytes();
                    if total + utf8.len() <= max_total {
                        total += utf8.len();
                        out.push(utf8);
                    }
                }
                if total + dec.len() <= max_total {
                    total += dec.len();
                    out.push(dec);
                }
            }
        }
    }

    out
}

/// Fast 1-pass Shannon entropy in bits/byte (`0.0..=8.0`). Caps sampling at 256 KiB for O(1) speed.
pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let sample = &data[..data.len().min(256 << 10)];
    let mut counts = [0u32; 256];
    for &b in sample {
        counts[b as usize] += 1;
    }
    let n = sample.len() as f64;
    let mut h = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / n;
            h -= p * p.log2();
        }
    }
    h as f32
}
