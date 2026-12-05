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

// Scanner callers borrow member bytes. Standalone extraction callers own their results.
type MemberVisitor<'a> = dyn FnMut(&str, &[u8], u64) -> bool + 'a;
pub(crate) type MemberWalker = fn(&[u8], usize, usize, usize, &mut MemberVisitor<'_>);

fn collect_members(walk: impl FnOnce(&mut MemberVisitor<'_>)) -> Vec<ExtractedItem> {
    let mut items = Vec::new();
    walk(&mut |name, bytes, compressed_size| {
        items.push(ExtractedItem { name: name.into(), data: bytes.to_vec(), compressed_size, crc32: None, encrypted: false });
        true
    });
    items
}

/// Result of extracting an archive under strict size/count caps.
#[derive(Default)]
pub struct ArchiveExtract {
    pub items: Vec<ExtractedItem>,
    pub encrypted_seen: bool,
}

/// Tiny IEEE 802.3 CRC-32 helper (avoids extra direct Cargo dependencies).
fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Strictly validate a 7z 32-byte `SignatureHeader` + `NextHeaderCRC` before handing off to
/// `sevenz-rust2`. Prevents `sevenz-rust2`'s unvalidated `try_to_locale_end_header` fallback on
/// zeroed/corrupt headers from triggering multi-GB allocations or quadratic scans.
fn valid_7z_start_header(data: &[u8]) -> bool {
    if data.len() < 32 || !data.starts_with(b"7z\xBC\xAF\x27\x1C") || data[6] != 0 {
        return false;
    }
    let start_crc = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    if ieee_crc32(&data[12..32]) != start_crc {
        return false;
    }
    let next_off = u64::from_le_bytes(data[12..20].try_into().unwrap());
    let next_sz = u64::from_le_bytes(data[20..28].try_into().unwrap());
    let next_crc = u32::from_le_bytes([data[28], data[29], data[30], data[31]]);
    if next_sz == 0 || next_sz > (4 << 20) {
        return false;
    }
    let Ok(off) = usize::try_from(next_off) else { return false };
    let Some(hdr_start) = 32usize.checked_add(off) else { return false };
    let Some(hdr_end) = hdr_start.checked_add(next_sz as usize) else { return false };
    let Some(hdr) = data.get(hdr_start..hdr_end) else { return false };
    if ieee_crc32(hdr) != next_crc {
        return false;
    }
    matches!(hdr[0], 0x01 | 0x17)
}

/// Extract files from a 7-Zip (`.7z`) archive (pure Rust, capped per-file and total bytes).
pub fn extract_7z(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> ArchiveExtract {
    let mut items = Vec::new();
    let encrypted_seen = visit_7z(data, max_one, max_total, max_files, true, |item| {
        items.push(item);
        true
    });
    ArchiveExtract { items, encrypted_seen }
}

/// Hand off one member at a time. Reports can require checking remaining streams
/// for read errors even after the scanner has reached its first match.
pub(crate) fn visit_7z(data: &[u8], max_one: usize, max_total: usize, max_files: usize,
                      finish_metadata: bool, mut visit: impl FnMut(ExtractedItem) -> bool) -> bool {
    if !valid_7z_start_header(data) {
        return false;
    }
    let mut reader = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sevenz_rust2::ArchiveReader::new(Cursor::new(data), sevenz_rust2::Password::empty())
    })) {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => {
            // Valid 7z header + CRC that fails to open with empty password => encrypted header
            return true;
        }
        Err(_) => return false,
    };
    let mut total = 0usize;
    let mut files = 0usize;
    let mut scanning = true;
    let mut encrypted_seen = false;
    let limit_files = max_files.min(MAX_ITEMS);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = reader.for_each_entries(|entry, r| {
        if files >= limit_files || total >= max_total || (!scanning && !finish_metadata) {
            // Ok(false) only stops the current solid block in sevenz-rust2.
            return Err(sevenz_rust2::Error::Other("visit complete".into()));
        }
        if entry.is_directory() {
            return Ok(true);
        }
        let ulen = entry.size();
        let budget = max_one.min(max_total.saturating_sub(total));
        if ulen > budget as u64 {
            return Ok(true);
        }
        let mut limited = r.take(budget as u64 + 1);
        if !scanning {
            match std::io::copy(&mut limited, &mut std::io::sink()) {
                Ok(n) if n <= budget as u64 => { files += 1; total += n as usize; }
                Err(_) => encrypted_seen = true,
                _ => {}
            }
            return Ok(true);
        }
        let mut buf = Vec::with_capacity((ulen as usize).min(1 << 20));
        match limited.read_to_end(&mut buf) {
            Ok(_) if buf.len() <= budget => {
                total += buf.len();
                files += 1;
                scanning = visit(ExtractedItem {
                    name: entry.name().to_string(),
                    data: buf,
                    compressed_size: entry.compressed_size,
                    crc32: if entry.has_crc { Some(entry.crc as u32) } else { None },
                    encrypted: false,
                });
            }
            Err(_) => {
                encrypted_seen = true;
            }
            _ => {}
        }
        Ok(true)
        });
    }));
    encrypted_seen
}

/// Decompress a Zstandard (`.zst`) stream under strict output cap.
pub fn extract_zstd(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut dec = ruzstd::decoding::StreamingDecoder::new(Cursor::new(data)).ok()?;
        let mut out = Vec::new();
        let mut limited = dec.by_ref().take(max_out as u64 + 1);
        let _ = limited.read_to_end(&mut out);
        if out.is_empty() || out.len() > max_out {
            return None;
        }
        Some(out)
    }))
    .ok()
    .flatten()
}

/// Detect an ISO-9660 / Joliet disc image (`CD001` at sector 16 / offset `0x8001`).
pub fn is_iso9660(data: &[u8]) -> bool {
    data.len() >= 0x8800 && data.get(0x8001..0x8006) == Some(b"CD001")
}

/// Pure-Rust ISO-9660 & Joliet (UTF-16BE) file extractor with visited-LBA cycle guard.
pub fn extract_iso9660(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<ExtractedItem> {
    collect_members(|visit| visit_iso9660(data, max_one, max_total, max_files, visit))
}

pub(crate) fn visit_iso9660(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut MemberVisitor<'_>) {
    let mut count = 0;
    if !is_iso9660(data) {
        return;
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
        None => return,
    };

    let mut visited_dirs: HashSet<u32> = HashSet::new();
    let mut stack: Vec<(String, u32, u32, u8)> = vec![(String::new(), start_root.0, start_root.1, 0)];
    let mut total = 0usize;
    let limit_files = max_files.min(MAX_ITEMS);

    while let Some((prefix, lba, dlen, depth)) = stack.pop() {
        if depth > 12 || count >= limit_files || total >= max_total || !visited_dirs.insert(lba) {
            continue;
        }
        let dir_off = (lba as usize).saturating_mul(SECT);
        let dir_len = (dlen as usize).min(4 << 20);
        let Some(dir) = data.get(dir_off..dir_off.saturating_add(dir_len).min(data.len())) else { continue };

        let mut pos = 0usize;
        while pos < dir.len() && count < limit_files && total < max_total {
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
                        count += 1;
                        if !visit(&full_name, slice, flen as u64) { return; }
                    }
                }
            }
        }
    }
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
    let rd32 = |o: usize| b.get(o..o.checked_add(4)?).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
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

/// Extract embedded files (`FileDataStoreObject` GUID & WebApp compact `FileData` records)
/// from OneNote `.one` documents.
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
    // Also handle OneNote WebApp export compact `FileData` (`\x15\x12\x00\x44` + 3-byte compact length)
    const WEBAPP_TAG: [u8; 4] = [0x15, 0x12, 0x00, 0x44];
    pos = 0;
    while pos + 7 <= data.len() && out.len() < 64 && total < max_total {
        let Some(rel) = memchr::memmem::find(&data[pos..], &WEBAPP_TAG) else { break };
        let start = pos + rel;
        pos = start + 4;
        let Some(len_hdr) = data.get(start + 4..start + 7) else { break };
        let cb_len = (u16::from_le_bytes([len_hdr[1], len_hdr[2]]) >> 2) as usize;
        let payload_start = start + 7;
        let budget = max_one.min(max_total.saturating_sub(total));
        if cb_len >= 16 && cb_len <= budget {
            if let Some(slice) = data.get(payload_start..payload_start.saturating_add(cb_len)) {
                total += slice.len();
                out.push(slice.to_vec());
                pos = payload_start + cb_len;
            }
        }
    }
    out
}

/// Lightweight plausibility check for a ZIP Local File Header (`PK\x03\x04`) at `off`.
fn zip_lfh_plausible(data: &[u8], off: usize) -> bool {
    let Some(hdr) = data.get(off..off.saturating_add(30)) else { return false };
    if &hdr[..4] != b"PK\x03\x04" {
        return false;
    }
    let ver = u16::from_le_bytes([hdr[4], hdr[5]]) & 0x00FF;
    let method = u16::from_le_bytes([hdr[8], hdr[9]]);
    let name_len = u16::from_le_bytes([hdr[26], hdr[27]]) as usize;
    let extra_len = u16::from_le_bytes([hdr[28], hdr[29]]) as usize;
    if ver > 63 || !matches!(method, 0 | 8 | 12) || name_len == 0 || name_len > 512 {
        return false;
    }
    let Some(name_bytes) = data.get(off + 30..off + 30 + name_len) else { return false };
    if !name_bytes.iter().all(|&b| b >= 0x20 && b != 0x7f) {
        return false;
    }
    off.saturating_add(30).saturating_add(name_len).saturating_add(extra_len) < data.len()
}

/// Detect a trailing ZIP archive appended to another file (SFX `.exe` or JPEG/PNG/PDF+ZIP polyglot).
/// Returns the slice starting at the embedded ZIP (ready for `zip::ZipArchive::new`) if valid.
/// When multiple ZIPs are concatenated after a non-ZIP prefix, starts at the earliest plausible
/// Local File Header so both the trailing Central Directory and earlier LFHs are scanned.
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
        // If another plausible ZIP LFH precedes `zip_base` (e.g. prefix + evil.zip + decoy.zip),
        // return from that earliest LFH so `visit_zip_orphan_lfh` inspects it too.
        let mut start = zip_base;
        let mut pos = 1usize;
        while pos + 30 <= zip_base {
            let Some(rel) = memchr::memmem::find(&data[pos..zip_base], b"PK\x03\x04") else { break };
            let cand = pos + rel;
            if zip_lfh_plausible(data, cand) {
                start = cand;
                break;
            }
            pos = cand + 4;
        }
        Some(&data[start..])
    } else {
        None
    }
}

/// Detect an archive (ZIP, GZIP, BZIP2, XZ) embedded after a short prefix (1..=512 bytes),
/// such as Linux `makeself` shell SFX scripts (`#!/bin/sh ...` + `.tar.gz`), `PK\x07\x08` + stream,
/// or prefix + EOCD-less ZIPs (closes parser-evasion gaps vs `7z`/`unzip`).
/// Picks the earliest matching archive header in `1..512` so a trailing decoy ZIP does not mask
/// an earlier embedded GZIP/BZIP2/XZ stream.
pub(crate) fn find_embedded_prefix_archive(data: &[u8]) -> Option<(crate::filetype::Archive, &[u8])> {
    if data.len() < 24 {
        return None;
    }
    let head_end = data.len().min(512);
    let head = &data[1..head_end];
    let mut best: Option<(usize, crate::filetype::Archive)> = None;
    let mut consider = |off: usize, arc: crate::filetype::Archive| {
        if best.is_none_or(|(b, _)| off < b) {
            best = Some((off, arc));
        }
    };
    // 1. Plausible ZIP Local File Header (covers EOCD-less / truncated-CD ZIPs after a prefix)
    let mut pos = 0usize;
    while pos + 4 <= head.len() {
        let Some(rel) = memchr::memmem::find(&head[pos..], b"PK\x03\x04") else { break };
        let off = 1 + pos + rel;
        if zip_lfh_plausible(data, off) {
            consider(off, crate::filetype::Archive::Zip);
            break;
        }
        pos += rel + 4;
    }
    // 2. Exact 10-byte BZip2 stream header (`BZh[1-9]1AY&SY`)
    let mut pos = 0usize;
    while pos + 10 <= head.len() {
        let Some(rel) = memchr::memmem::find(&head[pos..], b"BZh") else { break };
        let off = 1 + pos + rel;
        if let Some(hdr) = data.get(off..off + 10)
            && (b'1'..=b'9').contains(&hdr[3])
            && &hdr[4..10] == b"1AY&SY"
        {
            consider(off, crate::filetype::Archive::Bzip2);
            break;
        }
        pos += rel + 3;
    }
    // 3. Exact 6-byte XZ magic (`\xfd7zXZ\x00`)
    if let Some(rel) = memchr::memmem::find(head, b"\xfd7zXZ\x00") {
        let off = 1 + rel;
        if data.len() >= off + 12 {
            consider(off, crate::filetype::Archive::Xz);
        }
    }
    // 4. GZIP stream header (`\x1f\x8b\x08` + valid flags/xfl)
    let mut pos = 0usize;
    while pos + 3 <= head.len() {
        let Some(rel) = memchr::memmem::find(&head[pos..], b"\x1f\x8b\x08") else { break };
        let off = 1 + pos + rel;
        if let Some(hdr) = data.get(off..off + 10)
            && hdr[3] <= 0x1f
            && matches!(hdr[8], 0 | 2 | 4)
            && data.len() >= off + 18
        {
            consider(off, crate::filetype::Archive::Gzip);
            break;
        }
        pos += rel + 3;
    }
    best.map(|(off, arc)| (arc, &data[off..]))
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

/// The first occurrence of `needle_lower` in `hay`, ASCII case ignored. On x86_64 candidates are
/// found 16 positions at a time by testing the first and the last needle byte together, each folded
/// to lower case when it is a letter (the "generic SIMD" substring search described by W. Mula);
/// any occurrence passes both tests and candidates are verified in order, so the result is the same.
fn find_ci(hay: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || hay.len() < needle_lower.len() {
        return None;
    }
    let b0 = needle_lower[0];
    let b0_up = b0.to_ascii_uppercase();
    let end = hay.len() - needle_lower.len() + 1;
    let mut i = 0;
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::*;
        let last = needle_lower.len() - 1;
        let fold = |c: u8| if c.is_ascii_alphabetic() { 0x20u8 } else { 0 };
        let (c0, cl) = (b0.to_ascii_lowercase(), needle_lower[last].to_ascii_lowercase());
        while i + 16 <= end {
            // SAFETY: SSE2 is part of x86_64; `i + 16 <= end` and `end + last == hay.len()`, so both loads stay in `hay`.
            let mut m = unsafe {
                let a = _mm_or_si128(_mm_loadu_si128(hay.as_ptr().add(i).cast()), _mm_set1_epi8(fold(c0) as i8));
                let z = _mm_or_si128(_mm_loadu_si128(hay.as_ptr().add(i + last).cast()), _mm_set1_epi8(fold(cl) as i8));
                let hit = _mm_and_si128(_mm_cmpeq_epi8(a, _mm_set1_epi8(c0 as i8)), _mm_cmpeq_epi8(z, _mm_set1_epi8(cl as i8)));
                _mm_movemask_epi8(hit) as u32
            };
            while m != 0 {
                let pos = i + m.trailing_zeros() as usize;
                if hay[pos..pos + needle_lower.len()].eq_ignore_ascii_case(needle_lower) {
                    return Some(pos);
                }
                m &= m - 1;
            }
            i += 16;
        }
    }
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

/// Deobfuscate embedded payloads in HTML/SVG/JS/VBS/PHP/PowerShell scripts:
/// - JS HTML smuggling: `atob("...")` / `atob('...')`
/// - PHP webshells: `base64_decode("...")` (and `gzinflate(base64_decode(...))`)
/// - PowerShell encoded commands: `-enc <base64>` / `-EncodedCommand <base64>` (UTF-16LE -> UTF-8)
/// - PowerShell `[Convert]::FromBase64String('...')` (+ `GzipStream`/`DeflateStream` decompression)
/// - PowerShell backtick-escaped obfuscation (``I`n`v`o`k`e-E`x`p`r`e`s`s`i`o`n``)
/// - JS/VBS literal string concatenation folding (`"WSc"+"ript"` / `"WSc"&"ript"`),
///   `String.fromCharCode(...)` / `Chr(...)` sequences, and `\xHH` / `\u00HH` escape decoding
pub fn extract_deobfuscated_blobs(data: &[u8], max_one: usize, max_total: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut total = 0usize;
    let cap = data.len().min(4 << 20);
    let scan = &data[..cap];

    fn push_blob(out: &mut Vec<Vec<u8>>, total: &mut usize, max_one: usize, max_total: usize, blob: Vec<u8>) {
        if blob.len() >= 16 && blob.len() <= max_one && total.saturating_add(blob.len()) <= max_total && out.len() < 24 {
            *total += blob.len();
            out.push(blob);
        }
    }

    // Helper: decode base64 blob and also emit Gzip/Deflate/UTF-16LE inner payloads when valid.
    fn emit_decoded_b64(
        out: &mut Vec<Vec<u8>>,
        total: &mut usize,
        max_one: usize,
        max_total: usize,
        b64: &[u8],
        try_inflate: bool,
        try_utf16: bool,
    ) {
        if b64.len() < 24 || *total >= max_total || out.len() >= 24 {
            return;
        }
        let budget = max_one.min(max_total.saturating_sub(*total));
        if budget < 16 {
            return;
        }
        let dec = crate::mime::decode_base64(b64, budget);
        if dec.len() < 16 {
            return;
        }
        // GzipStream (`1f 8b`)
        if dec.starts_with(&[0x1f, 0x8b]) {
            let mut gunzip = Vec::new();
            let mut d = flate2::read::MultiGzDecoder::new(&dec[..]);
            let _ = std::io::Read::by_ref(&mut d).take(budget as u64 + 1).read_to_end(&mut gunzip);
            if gunzip.len() >= 16 && gunzip.len() <= budget {
                push_blob(out, total, max_one, max_total, gunzip);
            }
        }
        // Raw deflate (`gzinflate` / `DeflateStream`)
        if try_inflate {
            let mut inflated = Vec::new();
            let mut d = flate2::read::DeflateDecoder::new(&dec[..]);
            let _ = std::io::Read::by_ref(&mut d).take(budget as u64 + 1).read_to_end(&mut inflated);
            if inflated.len() >= 16 && inflated.len() <= budget {
                push_blob(out, total, max_one, max_total, inflated);
            }
        }
        // UTF-16LE ASCII -> UTF-8 (PowerShell)
        if try_utf16 && dec.len() >= 20 {
            let nul_odd = dec.chunks_exact(2).filter(|c| c[1] == 0).count();
            if nul_odd * 4 >= dec.len() {
                let u16s: Vec<u16> = dec.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                push_blob(out, total, max_one, max_total, String::from_utf16_lossy(&u16s).into_bytes());
            }
        }
        push_blob(out, total, max_one, max_total, dec);
    }

    // 1. `atob("...")`, `base64_decode("...")`, and PowerShell `FromBase64String('...')`
    for marker in [&b"atob("[..], &b"base64_decode("[..], &b"frombase64string("[..]] {
        let is_php = marker == b"base64_decode(";
        let is_ps = marker == b"frombase64string(";
        let mut pos = 0usize;
        while pos < scan.len() && out.len() < 24 && total < max_total {
            let Some(rel) = find_ci(&scan[pos..], marker) else { break };
            let mut i = pos + rel + marker.len();
            pos = i;
            // Collect one or more concatenated quoted strings (`'abc' + 'def'`)
            let mut b64 = Vec::new();
            for _piece in 0..64 {
                while i < scan.len() && (scan[i].is_ascii_whitespace() || scan[i] == b'(') {
                    i += 1;
                }
                let Some(&q) = scan.get(i) else { break };
                if q != b'"' && q != b'\'' {
                    break;
                }
                i += 1;
                let Some(end_rel) = memchr::memchr(q, &scan[i..]) else { break };
                let seg = &scan[i..i + end_rel];
                if b64.len().saturating_add(seg.len()) > max_one.min(2 << 20) {
                    break;
                }
                b64.extend_from_slice(seg);
                i += end_rel + 1;
                let mut j = i;
                while j < scan.len() && scan[j].is_ascii_whitespace() {
                    j += 1;
                }
                if matches!(scan.get(j), Some(b'+' | b'&')) {
                    i = j + 1;
                } else {
                    break;
                }
            }
            pos = i.max(pos);
            if b64.len() >= 24 {
                emit_decoded_b64(&mut out, &mut total, max_one, max_total, &b64, is_php || is_ps, is_ps);
            }
        }
    }

    // 1b. Variable-stored base64 payloads (`$p = "H4sI..."; [Convert]::FromBase64String($p)`)
    // When a decoder call is present in the script, also decode standalone quoted base64 literals >= 256 chars.
    if out.len() < 24
        && total < max_total
        && (find_ci(scan, b"frombase64string").is_some()
            || find_ci(scan, b"gzipstream").is_some()
            || find_ci(scan, b"deflatestream").is_some()
            || find_ci(scan, b"base64_decode").is_some()
            || find_ci(scan, b"atob(").is_some())
    {
        let mut standalone = 0usize;
        let mut i = 0usize;
        while i < scan.len() && standalone < 4 && out.len() < 24 && total < max_total {
            let Some(rel) = memchr::memchr2(b'"', b'\'', &scan[i..]) else { break };
            let q = scan[i + rel];
            let s = i + rel + 1;
            let Some(end_rel) = memchr::memchr(q, &scan[s..]) else { break };
            let lit = &scan[s..s + end_rel];
            i = s + end_rel + 1;
            if lit.len() >= 256 && lit.len() <= max_one.min(2 << 20) {
                let mut valid = 0usize;
                let mut bad = 0usize;
                for &b in lit {
                    if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_') {
                        valid += 1;
                    } else if !b.is_ascii_whitespace() {
                        bad += 1;
                        if bad > 2 {
                            break;
                        }
                    }
                }
                if bad == 0 && valid >= 256 {
                    emit_decoded_b64(&mut out, &mut total, max_one, max_total, lit, true, true);
                    standalone += 1;
                }
            }
        }
    }

    // 2. PowerShell `-enc <b64>` / `-encodedcommand <b64>` / `-ec <b64>`
    for marker in [&b"-encodedcommand "[..], &b"-enc "[..], &b"-ec "[..]] {
        let mut pos = 0usize;
        while pos < scan.len() && out.len() < 24 && total < max_total {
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
            if end - i >= 24 {
                emit_decoded_b64(&mut out, &mut total, max_one, max_total, &scan[i..end], true, true);
            }
        }
    }

    // Limit heavy text-unfolding passes to genuine text/script buffers (never binary
    // blobs/disk images whose prefix happens to look ASCII, e.g. DMG with an ASCII prefix).
    // For heavily padded scripts (> 2 MiB), inspect BOTH head (first 1 MiB) and tail (last 1 MiB)
    // so comment/junk-padding at the start cannot hide the payload at the end.
    if crate::dmg::is_dmg(data) {
        return out;
    }
    let mut windows: Vec<&[u8]> = Vec::with_capacity(2);
    windows.push(&scan[..scan.len().min(1 << 20)]);
    if data.len() > (2 << 20) {
        windows.push(&data[data.len() - (1 << 20)..]);
    }
    for tscan in windows {
        if !is_script_text(tscan) {
            continue;
        }
        // If this is a tail window past 4 MiB, also extract FromBase64String / -enc from the tail.
        if tscan.as_ptr() != scan.as_ptr() {
            for marker in [&b"frombase64string("[..], &b"atob("[..], &b"base64_decode("[..]] {
                let mut pos = 0usize;
                while pos < tscan.len() && out.len() < 24 && total < max_total {
                    let Some(rel) = find_ci(&tscan[pos..], marker) else { break };
                    let mut i = pos + rel + marker.len();
                    pos = i;
                    while i < tscan.len() && (tscan[i].is_ascii_whitespace() || tscan[i] == b'(') {
                        i += 1;
                    }
                    let Some(&q) = tscan.get(i) else { break };
                    if q != b'"' && q != b'\'' {
                        continue;
                    }
                    i += 1;
                    let Some(end_rel) = memchr::memchr(q, &tscan[i..]) else { break };
                    let seg = &tscan[i..i + end_rel];
                    pos = i + end_rel + 1;
                    if seg.len() >= 24 {
                        emit_decoded_b64(&mut out, &mut total, max_one, max_total, seg, true, marker == b"frombase64string(");
                    }
                }
            }
        }

        // 3. PowerShell backtick deobfuscation (e.g. `I`n`v`o`k`e-E`x`p`r`e`s`s`i`o`n`)
        // Only trigger when >= 6 backticks appear directly before ASCII letters inside identifiers
        // alongside basic PowerShell punctuation (`$` or `(` or `-`).
        if memchr::memchr(b'`', tscan).is_some()
            && (memchr::memchr(b'$', tscan).is_some() || memchr::memchr(b'(', tscan).is_some())
        {
            let mut bt_letters = 0usize;
            for w in tscan.windows(3) {
                if w[1] == b'`' && w[0].is_ascii_alphanumeric() && w[2].is_ascii_alphabetic() {
                    bt_letters += 1;
                    if bt_letters >= 6 {
                        break;
                    }
                }
            }
            if bt_letters >= 6 {
                let mut unfolded = Vec::with_capacity(tscan.len().min(max_one));
                let mut i = 0;
                while i < tscan.len() && unfolded.len() < max_one {
                    if tscan[i] == b'`' && i + 1 < tscan.len() && tscan[i + 1].is_ascii_alphabetic() {
                        // Preserve standard PS escapes only when not glued inside an identifier
                        let glued = i > 0 && tscan[i - 1].is_ascii_alphanumeric();
                        let std_esc = matches!(tscan[i + 1], b'n' | b'r' | b't' | b'0' | b'a' | b'b' | b'f' | b'v');
                        if glued || !std_esc {
                            i += 1;
                            continue;
                        }
                    }
                    unfolded.push(tscan[i]);
                    i += 1;
                }
                push_blob(&mut out, &mut total, max_one, max_total, unfolded);
            }
        }

        // 4. JS/VBS literal string concatenation folding (`"WSc"+"ript"` / `'WSc'+'ript'` / `"WSc"&"ript"`)
        if let Some(folded) = fold_string_concats(tscan, max_one.min(512 << 10)) {
            push_blob(&mut out, &mut total, max_one, max_total, folded);
        }

        // 5. `String.fromCharCode(n, n, ...)` and VBScript `Chr(n)`/`ChrW(n)` decoding
        if find_ci(tscan, b"fromcharcode(").is_some()
            && let Some(decoded) = decode_from_char_code(tscan, max_one.min(256 << 10))
        {
            push_blob(&mut out, &mut total, max_one, max_total, decoded);
        }
        if (find_ci(tscan, b"chr(").is_some() || find_ci(tscan, b"chrw(").is_some())
            && let Some(decoded) = decode_vb_chr_runs(tscan, max_one.min(256 << 10))
        {
            push_blob(&mut out, &mut total, max_one, max_total, decoded);
        }

        // 6. JS `\xHH` / `\u00HH` escape decoding when >= 16 escapes occur
        if let Some(unescaped) = decode_js_hex_escapes(tscan, max_one.min(256 << 10)) {
            push_blob(&mut out, &mut total, max_one, max_total, unescaped);
        }
    }

    out
}

/// Fold repeated literal string concatenations (`"a"+"b"`, `'a'+'b'`, `"a"&"b"`).
/// Emits a folded copy only when at least 8 joins are collapsed (skips clean scripts).
fn fold_string_concats(src: &[u8], cap: usize) -> Option<Vec<u8>> {
    // Fast zero-allocation pre-check: must have >= 8 quote-followed-by-(+/&) candidates.
    let mut cand = 0usize;
    let mut p = 0usize;
    while p < src.len() {
        let Some(rel) = memchr::memchr2(b'+', b'&', &src[p..]) else { break };
        let idx = p + rel;
        p = idx + 1;
        let mut l = idx;
        while l > 0 && matches!(src[l - 1], b' ' | b'\t' | b'\r' | b'\n' | b'_') {
            l -= 1;
        }
        if l == 0 || !matches!(src[l - 1], b'"' | b'\'') {
            continue;
        }
        let q = src[l - 1];
        let mut r = idx + 1;
        while r < src.len() && matches!(src[r], b' ' | b'\t' | b'\r' | b'\n' | b'_') {
            r += 1;
        }
        if src.get(r) == Some(&q) {
            cand += 1;
            if cand >= 8 {
                break;
            }
        }
    }
    if cand < 8 {
        return None;
    }
    let mut joins = 0usize;
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < src.len() && out.len() < cap {
        let b = src[i];
        if b == b'"' || b == b'\'' {
            let q = b;
            let mut j = i + 1;
            let start_lit = j;
            while j < src.len() && src[j] != q && src[j] != b'\n' && src[j] != b'\r' {
                if src[j] == b'\\' && j + 1 < src.len() {
                    j += 2;
                } else {
                    j += 1;
                }
            }
            if j < src.len() && src[j] == q {
                // Look ahead for `+` or `&` followed by another literal with the same quote
                let mut k = j + 1;
                while k < src.len() && matches!(src[k], b' ' | b'\t' | b'\r' | b'\n' | b'_') {
                    k += 1;
                }
                if matches!(src.get(k), Some(b'+' | b'&')) {
                    let mut m = k + 1;
                    while m < src.len() && matches!(src[m], b' ' | b'\t' | b'\r' | b'\n' | b'_') {
                        m += 1;
                    }
                    if src.get(m) == Some(&q) {
                        if out.is_empty() {
                            out.reserve(src.len().min(cap));
                            out.extend_from_slice(&src[..i.min(cap)]);
                        }
                        out.push(q);
                        let mut cur_s = start_lit;
                        let mut cur_e = j;
                        loop {
                            let take = (cur_e - cur_s).min(cap.saturating_sub(out.len()));
                            out.extend_from_slice(&src[cur_s..cur_s + take]);
                            // Advance past `+`/`&` and next quote
                            let mut p = cur_e + 1;
                            while p < src.len() && matches!(src[p], b' ' | b'\t' | b'\r' | b'\n' | b'_') {
                                p += 1;
                            }
                            if !matches!(src.get(p), Some(b'+' | b'&')) {
                                i = cur_e + 1;
                                break;
                            }
                            p += 1;
                            while p < src.len() && matches!(src[p], b' ' | b'\t' | b'\r' | b'\n' | b'_') {
                                p += 1;
                            }
                            if src.get(p) != Some(&q) {
                                i = cur_e + 1;
                                break;
                            }
                            let ns = p + 1;
                            let mut ne = ns;
                            while ne < src.len() && src[ne] != q && src[ne] != b'\n' && src[ne] != b'\r' {
                                if src[ne] == b'\\' && ne + 1 < src.len() {
                                    ne += 2;
                                } else {
                                    ne += 1;
                                }
                            }
                            if ne >= src.len() || src[ne] != q {
                                i = cur_e + 1;
                                break;
                            }
                            joins += 1;
                            cur_s = ns;
                            cur_e = ne;
                        }
                        if out.len() < cap {
                            out.push(q);
                        }
                        continue;
                    }
                }
            }
        }
        if !out.is_empty() {
            out.push(b);
        }
        i += 1;
    }
    (joins >= 8 && out.len() >= 16).then_some(out)
}

/// Decode `fromCharCode(65, 66, ...)` sequences with >= 12 integer character codes.
fn decode_from_char_code(src: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < src.len() && out.len() < cap {
        let Some(rel) = find_ci(&src[pos..], b"fromcharcode(") else { break };
        let start = pos + rel + b"fromcharcode(".len();
        let Some(end_rel) = memchr::memchr(b')', &src[start..src.len().min(start + 131_072)]) else {
            pos = start;
            continue;
        };
        let args = &src[start..start + end_rel];
        pos = start + end_rel + 1;
        let mut chunk = Vec::new();
        for part in args.split(|&b| b == b',') {
            let Ok(s) = std::str::from_utf8(part) else { continue };
            if let Some(v) = eval_simple_int(s.trim())
                && (1..=127).contains(&v)
            {
                chunk.push(v as u8);
            }
        }
        if chunk.len() >= 12 {
            let take = chunk.len().min(cap.saturating_sub(out.len()));
            out.extend_from_slice(&chunk[..take]);
            if out.len() < cap {
                out.push(b'\n');
            }
        }
    }
    (out.len() >= 16).then_some(out)
}

/// Decode runs of VBScript `Chr(n)` / `ChrW(n)` (supporting simple `a+b` / `a-b` expressions).
fn decode_vb_chr_runs(src: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut decoded = 0usize;
    while pos < src.len() && out.len() < cap {
        let Some(rel) = find_ci(&src[pos..], b"chr") else { break };
        let i = pos + rel;
        pos = i + 3;
        if i > 0 && (src[i - 1].is_ascii_alphanumeric() || src[i - 1] == b'_') {
            continue;
        }
        let mut j = i + 3;
        if matches!(src.get(j), Some(b'w' | b'W' | b'b' | b'B')) {
            j += 1;
        }
        while j < src.len() && src[j] == b' ' {
            j += 1;
        }
        if src.get(j) != Some(&b'(') {
            continue;
        }
        j += 1;
        let Some(end_rel) = memchr::memchr(b')', &src[j..src.len().min(j + 48)]) else { continue };
        let inner = std::str::from_utf8(&src[j..j + end_rel]).unwrap_or("").trim();
        pos = j + end_rel + 1;
        if let Some(v) = eval_simple_int(inner)
            && (9..=126).contains(&v)
        {
            out.push(v as u8);
            decoded += 1;
        }
    }
    (decoded >= 16).then_some(out)
}

/// Evaluate a constant integer or `a + b` / `a - b` expression (decimal or `0x` / `&H` hex).
fn eval_simple_int(s: &str) -> Option<i64> {
    let parse_one = |tok: &str| -> Option<i64> {
        let t = tok.trim();
        if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).or_else(|| t.strip_prefix("&h")).or_else(|| t.strip_prefix("&H")) {
            i64::from_str_radix(h, 16).ok()
        } else {
            t.parse::<i64>().ok()
        }
    };
    if let Some((a, b)) = s.split_once('+') {
        return parse_one(a)?.checked_add(parse_one(b)?);
    }
    if let Some((a, b)) = s.rsplit_once('-') {
        if !a.trim().is_empty() {
            return parse_one(a)?.checked_sub(parse_one(b)?);
        }
    }
    parse_one(s)
}

/// Unescape JS `\xHH` / `\u00HH` sequences when at least 16 escapes occur.
fn decode_js_hex_escapes(src: &[u8], cap: usize) -> Option<Vec<u8>> {
    if memchr::memchr(b'\\', src).is_none() {
        return None;
    }
    let hex2 = |a: u8, b: u8| -> Option<u8> {
        let hi = (a as char).to_digit(16)? as u8;
        let lo = (b as char).to_digit(16)? as u8;
        Some((hi << 4) | lo)
    };
    let mut count = 0usize;
    let mut i = 0usize;
    while i + 3 < src.len() {
        if src[i] == b'\\' {
            if src[i + 1] == b'x' && hex2(src[i + 2], src[i + 3]).is_some() {
                count += 1;
                i += 4;
                if count >= 16 { break; }
                continue;
            } else if src[i + 1] == b'u' && i + 5 < src.len() && src[i + 2] == b'0' && src[i + 3] == b'0' && hex2(src[i + 4], src[i + 5]).is_some() {
                count += 1;
                i += 6;
                if count >= 16 { break; }
                continue;
            }
        }
        i += 1;
    }
    if count < 16 {
        return None;
    }
    let mut out = Vec::with_capacity(src.len().min(cap));
    let mut i = 0usize;
    while i < src.len() && out.len() < cap {
        if src[i] == b'\\' && i + 3 < src.len() && src[i + 1] == b'x' {
            if let Some(v) = hex2(src[i + 2], src[i + 3]) {
                out.push(v);
                i += 4;
                continue;
            }
        } else if src[i] == b'\\' && i + 5 < src.len() && src[i + 1] == b'u' && src[i + 2] == b'0' && src[i + 3] == b'0' {
            if let Some(v) = hex2(src[i + 4], src[i + 5]) {
                out.push(v);
                i += 6;
                continue;
            }
        }
        out.push(src[i]);
        i += 1;
    }
    (out.len() >= 16).then_some(out)
}

/// True if `src` looks like a text/script buffer rather than a binary or compressed container
/// (rejects any NUL byte or > 0.5% non-whitespace ASCII control bytes).
fn is_script_text(src: &[u8]) -> bool {
    if src.len() < 16 || memchr::memchr(0, src).is_some() {
        return false;
    }
    let mut ctrl = 0usize;
    let limit = src.len() / 200;
    for &b in src {
        if b < 0x09 || (b > 0x0d && b < 0x20) || b == 0x7f {
            ctrl += 1;
            if ctrl > limit {
                return false;
            }
        }
    }
    true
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

/// Extract generic `data:<mime>;base64,<payload>` URIs from HTML/SVG/text (catches `clam.exe.html`
/// and HTML smuggling `data:application/octet-stream;base64,...` / `data:image/...;base64,...`).
pub fn extract_data_uris(data: &[u8], max_one: usize, max_total: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut pos = 0usize;
    while pos < data.len() && out.len() < 32 && total < max_total {
        let Some(rel) = find_ci(&data[pos..], b"data:") else { break };
        let start = pos + rel + 5;
        pos = start;
        let window = &data[start..data.len().min(start + 96)];
        let Some(b64_rel) = find_ci(window, b";base64,") else { continue };
        let b64_start = start + b64_rel + 8;
        let end = data[b64_start..]
            .iter()
            .position(|&c| matches!(c, b'"' | b'\'' | b')' | b'>' | b'<' | b';'))
            .map_or(data.len(), |x| b64_start + x);
        pos = end;
        if end > b64_start + 16 {
            let budget = max_one.min(max_total.saturating_sub(total));
            let dec = crate::mime::decode_base64(&data[b64_start..end], budget);
            if dec.len() >= 16 {
                total += dec.len();
                out.push(dec);
            }
        }
    }
    out
}

/// Detect all 4 CPIO archive formats (`070701`/`070702` newc, `070707` odc, `0x71c7` bin-le, `0xc771` bin-be).
pub fn is_cpio(b: &[u8]) -> bool {
    (b.len() >= 110 && (b.starts_with(b"070701") || b.starts_with(b"070702")))
        || (b.len() >= 76 && b.starts_with(b"070707"))
        || (b.len() >= 26 && (b.starts_with(&[0xC7, 0x71]) || b.starts_with(&[0x71, 0xC7])))
}

/// Pure-Rust CPIO extractor supporting `newc`/`crc`, `odc`, `bin-le`, and `bin-be`.
pub fn extract_cpio(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<ExtractedItem> {
    collect_members(|visit| visit_cpio(data, max_one, max_total, max_files, visit))
}

pub(crate) fn visit_cpio(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut MemberVisitor<'_>) {
    let mut count = 0;
    let mut total = 0usize;
    let mut off = 0usize;
    let limit = max_files.min(MAX_ITEMS);

    while off < data.len() && count < limit && total < max_total {
        if data[off..].starts_with(b"070701") || data[off..].starts_with(b"070702") {
            if off + 110 > data.len() { break; }
            let hex8 = |o: usize| std::str::from_utf8(&data[off + o..off + o + 8]).ok().and_then(|s| usize::from_str_radix(s, 16).ok());
            let (Some(fsize), Some(nsize)) = (hex8(54), hex8(94)) else { break };
            let name_start = off + 110;
            let Some(name_end) = name_start.checked_add(nsize) else { break };
            if name_end > data.len() || nsize == 0 { break; }
            let name = String::from_utf8_lossy(&data[name_start..name_end]).trim_end_matches('\0').to_string();
            if name == "TRAILER!!!" { break; }
            let data_start = (name_end + 3) & !3;
            let Some(data_end) = data_start.checked_add(fsize) else { break };
            if data_end > data.len() { break; }
            let budget = max_one.min(max_total.saturating_sub(total));
            if fsize > 0 && fsize <= budget {
                total += fsize;
                count += 1;
                if !visit(&name, &data[data_start..data_end], fsize as u64) { return; }
            }
            let next = (data_end + 3) & !3;
            if next <= off { break; }
            off = next;
        } else if data[off..].starts_with(b"070707") {
            if off + 76 > data.len() { break; }
            let oct = |o: usize, n: usize| std::str::from_utf8(&data[off + o..off + o + n]).ok().and_then(|s| usize::from_str_radix(s, 8).ok());
            let (Some(nsize), Some(fsize)) = (oct(59, 6), oct(65, 11)) else { break };
            let name_start = off + 76;
            let Some(name_end) = name_start.checked_add(nsize) else { break };
            if name_end > data.len() || nsize == 0 { break; }
            let name = String::from_utf8_lossy(&data[name_start..name_end]).trim_end_matches('\0').to_string();
            if name == "TRAILER!!!" { break; }
            let Some(data_end) = name_end.checked_add(fsize) else { break };
            if data_end > data.len() { break; }
            let budget = max_one.min(max_total.saturating_sub(total));
            if fsize > 0 && fsize <= budget {
                total += fsize;
                count += 1;
                if !visit(&name, &data[name_end..data_end], fsize as u64) { return; }
            }
            if data_end <= off { break; }
            off = data_end;
        } else if data[off..].len() >= 26 && (data[off..].starts_with(&[0xC7, 0x71]) || data[off..].starts_with(&[0x71, 0xC7])) {
            let le = data[off] == 0xC7;
            let r16 = |o: usize| {
                let b = &data[off + o..off + o + 2];
                if le { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) }
            };
            let nsize = r16(20) as usize;
            let fsize = ((r16(22) as usize) << 16) | (r16(24) as usize);
            let name_start = off + 26;
            let Some(name_end) = name_start.checked_add(nsize) else { break };
            if name_end > data.len() || nsize == 0 { break; }
            let name = String::from_utf8_lossy(&data[name_start..name_end]).trim_end_matches('\0').to_string();
            if name == "TRAILER!!!" { break; }
            let data_start = (name_end + 1) & !1;
            let Some(data_end) = data_start.checked_add(fsize) else { break };
            if data_end > data.len() { break; }
            let budget = max_one.min(max_total.saturating_sub(total));
            if fsize > 0 && fsize <= budget {
                total += fsize;
                count += 1;
                if !visit(&name, &data[data_start..data_end], fsize as u64) { return; }
            }
            let next = (data_end + 1) & !1;
            if next <= off { break; }
            off = next;
        } else {
            break;
        }
    }
}

/// Pure-Rust Microsoft Cabinet (`.cab`, `MSCF`) extractor supporting Uncompressed (0), MSZIP (1) and LZX (3).
pub fn extract_cab(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<ExtractedItem> {
    collect_members(|visit| visit_cab(data, max_one, max_total, max_files, visit))
}

pub(crate) fn visit_cab(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut MemberVisitor<'_>) {
    if data.len() < 36 || !data.starts_with(b"MSCF\0\0\0\0") {
        return;
    }
    let rd16 = |o: usize| data.get(o..o.checked_add(2)?).map(|s| u16::from_le_bytes([s[0], s[1]]));
    let rd32 = |o: usize| data.get(o..o.checked_add(4)?).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    let (Some(coff_files), Some(cfolders), Some(cfiles), Some(flags)) = (rd32(16), rd16(26), rd16(28), rd16(30)) else {
        return;
    };
    let mut off = 36usize;
    let mut cb_cfdata = 0usize;
    let mut cb_cffolder = 0usize;
    if (flags & 0x0004) != 0 {
        let (Some(h), Some(f), Some(d)) = (rd16(off), data.get(off + 2).copied(), data.get(off + 3).copied()) else { return };
        cb_cffolder = f as usize;
        cb_cfdata = d as usize;
        off = off.saturating_add(4 + h as usize);
    }
    if (flags & 0x0001) != 0 {
        // skip szCabinetPrev + szDiskPrev
        for _ in 0..2 {
            let Some(rel) = data.get(off..).and_then(|s| memchr::memchr(0, s)) else { return };
            off += rel + 1;
        }
    }
    if (flags & 0x0002) != 0 {
        for _ in 0..2 {
            let Some(rel) = data.get(off..).and_then(|s| memchr::memchr(0, s)) else { return };
            off += rel + 1;
        }
    }

    // Parse CFFOLDER table
    let mut folders: Vec<(usize, u16, u16)> = Vec::new();
    for _ in 0..(cfolders as usize).min(64) {
        let (Some(cs), Some(nd), Some(tc)) = (rd32(off), rd16(off + 4), rd16(off + 6)) else { break };
        folders.push((cs as usize, nd, tc));
        off = off.saturating_add(8 + cb_cffolder);
    }

    // Parse CFFILE table
    struct CabFile { name: String, uoff: usize, usize_: usize, ifolder: usize }
    let mut files: Vec<CabFile> = Vec::new();
    let mut foff = coff_files as usize;
    for _ in 0..(cfiles as usize).min(max_files).min(MAX_ITEMS) {
        let (Some(cb_file), Some(uoff), Some(ifolder)) = (rd32(foff), rd32(foff + 4), rd16(foff + 8)) else { break };
        let name_start = foff + 16;
        let Some(rel) = data.get(name_start..).and_then(|s| memchr::memchr(0, s)) else { break };
        let name = String::from_utf8_lossy(&data[name_start..name_start + rel]).into_owned();
        files.push(CabFile { name, uoff: uoff as usize, usize_: cb_file as usize, ifolder: ifolder as usize });
        foff = name_start + rel + 1;
    }

    // Decompress each needed folder (Uncompressed=0, MSZIP=1 or LZX=3 with a window of 2^15 to 2^21 bytes)
    let mut total = 0usize;
    for (fidx, &(start, ndata, comp)) in folders.iter().enumerate() {
        let (comp, wbits) = (comp & 0x0F, (comp >> 8) as u32 & 0x1F);
        if comp > 1 && (comp != 3 || !(15..=21).contains(&wbits)) { continue; }
        let mut fbuf = Vec::new();
        let mut lzx_in = Vec::new();
        let mut doff = start;
        let mut cut_off = false;
        let fbudget = max_total.saturating_sub(total).min(32 << 20);
        for _ in 0..(ndata as usize).min(4096) {
            let (Some(cb_data), Some(cb_uncomp)) = (rd16(doff + 4), rd16(doff + 6)) else { break };
            let blk_start = doff + 8 + cb_cfdata;
            // a data block cut off by the end of the file is used as far as it goes, and is the last one
            let Some(blk) = data.get(blk_start..blk_start.saturating_add(cb_data as usize).min(data.len())) else { break };
            let cut = blk.len() < cb_data as usize;
            doff = blk_start + cb_data as usize;
            if fbuf.len() + cb_uncomp as usize > fbudget { break; }
            if comp == 3 {
                // one LZX stream across the data blocks, 32 KiB of output per block: decoded below
                lzx_in.extend_from_slice(blk);
                fbuf.resize(fbuf.len() + cb_uncomp as usize, 0);
            } else if comp == 0 {
                fbuf.extend_from_slice(blk);
            } else if comp == 1 {
                // Each block is a raw deflate stream ("CK" first) whose matches may reach into the folder's
                // previous 32 KiB: a stored block with that history goes in front, and its bytes are dropped
                // again. A block that does not decode to its full size is filled up with zero bytes, so that
                // the members after it keep their offsets and the damaged one is still scanned.
                let mut part = if !blk.starts_with(b"CK") { Vec::new() } else {
                    let hist = &fbuf[fbuf.len().saturating_sub(32768)..];
                    let n = hist.len() as u16;
                    let head = [0u8, n as u8, (n >> 8) as u8, !n as u8, (!n >> 8) as u8];
                    let mut dec = flate2::read::DeflateDecoder::new(head.chain(hist).chain(&blk[2..]));
                    let mut part = Vec::new();
                    let _ = dec.by_ref().take(hist.len() as u64 + cb_uncomp as u64 + 64).read_to_end(&mut part);
                    part.split_off(hist.len().min(part.len()))
                };
                part.resize(cb_uncomp as usize, 0);
                fbuf.extend_from_slice(&part);
            }
            if cut { cut_off = true; break; }
        }
        if comp == 3 {
            // After an error the bytes decoded before it are kept. Data that is all there but does not decode
            // is filled up with zero bytes, as for MSZIP; data cut off by the end of the file is not.
            let want = fbuf.len();
            fbuf = crate::lzx::decompress(&lzx_in, wbits, want, 0, &[]).0;
            if !cut_off { fbuf.resize(want, 0); }
        }
        for cf in &files {
            if cf.ifolder != fidx || cf.usize_ == 0 || cf.usize_ > max_one { continue; }
            if let Some(slice) = fbuf.get(cf.uoff..cf.uoff.saturating_add(cf.usize_)) {
                if total + slice.len() <= max_total {
                    total += slice.len();
                    if !visit(&cf.name, slice, slice.len() as u64) { return; }
                }
            }
        }
    }
}

/// Pure-Rust Microsoft Outlook TNEF (`winmail.dat`, magic `0x223E9F78`) attachment extractor.
pub fn extract_tnef(data: &[u8], max_one: usize, max_total: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    visit_tnef(data, max_one, max_total, |bytes| { out.push(bytes.to_vec()); true });
    out
}

pub(crate) fn visit_tnef(data: &[u8], max_one: usize, max_total: usize, mut visit: impl FnMut(&[u8]) -> bool) {
    let mut count = 0;
    if data.len() < 16 || !data.starts_with(&[0x78, 0x9F, 0x3E, 0x22]) {
        return;
    }
    let mut pos = 6usize; // 4-byte signature + 2-byte legacy key
    let mut total = 0usize;
    while pos + 9 <= data.len() && count < 64 && total < max_total {
        let lvl = data[pos];
        if lvl != 1 && lvl != 2 { break; }
        let attr = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap());
        let len = u32::from_le_bytes(data[pos + 5..pos + 9].try_into().unwrap()) as usize;
        let val_start = pos + 9;
        let Some(val_end) = val_start.checked_add(len) else { break };
        if val_end > data.len() { break; }
        // `attAttachData` (0x0006800F) carries the raw attachment bytes!
        if attr == 0x0006_800F && len > 0 {
            let budget = max_one.min(max_total.saturating_sub(total));
            if len <= budget {
                total += len;
                count += 1;
                if !visit(&data[val_start..val_end]) { return; }
            }
        }
        pos = val_end.saturating_add(2); // skip 2-byte checksum
    }
}

/// Pure-Rust MS-DOS `COMPRESS.EXE` (`SZDD\x88\xF0\x27\x33`) LZSS decompressor.
pub fn extract_szdd(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if data.len() < 14 || !data.starts_with(b"SZDD\x88\xF0\x27\x33") || data[8] != b'A' {
        return None;
    }
    let exp_len = u32::from_le_bytes(data[10..14].try_into().ok()?) as usize;
    let lim = exp_len.min(max_out);
    let mut out = Vec::with_capacity(lim.min(1 << 20));
    let mut win = [0x20u8; 4096];
    let mut wpos = 4096 - 16usize;
    let mut i = 14usize;
    while i < data.len() && out.len() < lim {
        let flags = data[i];
        i += 1;
        for bit in 0..8 {
            if i >= data.len() || out.len() >= lim { break; }
            if (flags & (1 << bit)) != 0 {
                let b = data[i];
                i += 1;
                out.push(b);
                win[wpos] = b;
                wpos = (wpos + 1) & 4095;
            } else {
                if i + 1 >= data.len() { break; }
                let lo = data[i] as usize;
                let hi = data[i + 1] as usize;
                i += 2;
                let mut src = lo | ((hi & 0xF0) << 4);
                let cnt = (hi & 0x0F) + 3;
                for _ in 0..cnt {
                    if out.len() >= lim { break; }
                    let b = win[src & 4095];
                    src += 1;
                    out.push(b);
                    win[wpos] = b;
                    wpos = (wpos + 1) & 4095;
                }
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Detect BinHex 4.0 (`.hqx`) archives.
pub fn is_binhex(data: &[u8]) -> bool {
    let head = &data[..data.len().min(512)];
    memchr::memmem::find(head, b"(This file must be converted with BinHex").is_some()
}

/// Pure-Rust BinHex 4.0 decoder (6-bit alphabet -> `0x90` RLE -> data fork extraction).
pub fn extract_binhex(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    const ALPH: &[u8; 64] = b"!\"#$%&'()*+,-012345689@ABCDEFGHIJKLMNPQRSTUVXYZ[`abcdefhijklmpqr";
    let mut lut = [0xFFu8; 256];
    for (idx, &ch) in ALPH.iter().enumerate() {
        lut[ch as usize] = idx as u8;
    }
    let hdr_pos = memchr::memmem::find(&data[..data.len().min(512)], b"BinHex")?;
    let colon = memchr::memchr(b':', &data[hdr_pos..])? + hdr_pos + 1;
    let mut raw = Vec::new();
    let mut bit_buf = 0u32;
    let mut bits = 0u32;
    for &b in &data[colon..] {
        if b == b':' { break; }
        if b.is_ascii_whitespace() { continue; }
        let v = lut[b as usize];
        if v == 0xFF { continue; }
        bit_buf = (bit_buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            raw.push((bit_buf >> bits) as u8);
            if raw.len() > max_out.saturating_add(4096) { break; }
        }
    }
    // Expand BinHex `0x90` RLE
    let mut exp = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    let mut prev = 0u8;
    while i < raw.len() && exp.len() < max_out.saturating_add(4096) {
        let b = raw[i];
        i += 1;
        if b == 0x90 {
            if i >= raw.len() { break; }
            let cnt = raw[i] as usize;
            i += 1;
            if cnt == 0 {
                exp.push(0x90);
                prev = 0x90;
            } else {
                for _ in 1..cnt {
                    if exp.len() >= max_out.saturating_add(4096) { break; }
                    exp.push(prev);
                }
            }
        } else {
            exp.push(b);
            prev = b;
        }
    }
    // BinHex header: 1-byte name_len, name[name_len], 1-byte 0x00, 4-byte type, 4-byte creator,
    // 2-byte flags, 4-byte data_fork_len, 4-byte rsrc_fork_len, 2-byte header_crc, then data_fork!
    let nlen = *exp.first()? as usize;
    let meta_off = 1 + nlen + 1 + 4 + 4 + 2;
    if meta_off + 10 > exp.len() { return None; }
    let dlen = u32::from_be_bytes(exp[meta_off..meta_off + 4].try_into().ok()?) as usize;
    let data_start = meta_off + 10;
    let slice = exp.get(data_start..data_start.checked_add(dlen)?)?;
    (!slice.is_empty() && slice.len() <= max_out).then(|| slice.to_vec())
}

/// Read the filename stored in a ZIP Local File Header (`PK\x03\x04`) at byte offset `off`.
pub(crate) fn zip_lfh_name(data: &[u8], off: usize) -> Option<&str> {
    let hdr = data.get(off..off.checked_add(30)?)?;
    if &hdr[..4] != b"PK\x03\x04" {
        return None;
    }
    let name_len = u16::from_le_bytes([hdr[26], hdr[27]]) as usize;
    let raw = data.get(off + 30..off + 30 + name_len)?;
    std::str::from_utf8(raw).ok()
}

/// Fallback scanner for ZIP Local File Headers (`PK\x03\x04`) that are not covered by any
/// Central Directory entry's byte range `covered` (catches truncated/corrupt EOCD ZIPs and
/// hidden orphaned-LFH evasion payloads).
pub(crate) fn visit_zip_orphan_lfh(
    data: &[u8],
    covered: &[(usize, usize)],
    max_one: usize,
    max_total: usize,
    max_files: usize,
    mut visit: impl FnMut(&str, &[u8]) -> bool,
) {
    let mut total = 0usize;
    let mut count = 0usize;
    let limit_files = max_files.min(MAX_ITEMS);
    let mut pos = 0usize;
    while pos + 30 <= data.len() && count < limit_files && total < max_total {
        let Some(rel) = memchr::memmem::find(&data[pos..], b"PK\x03\x04") else { break };
        let off = pos + rel;
        pos = off + 4;
        if covered.iter().any(|&(s, e)| off >= s && off < e) {
            continue;
        }
        if off + 30 > data.len() {
            break;
        }
        let flags = u16::from_le_bytes([data[off + 6], data[off + 7]]);
        let method = u16::from_le_bytes([data[off + 8], data[off + 9]]);
        let comp_sz = u32::from_le_bytes([data[off + 18], data[off + 19], data[off + 20], data[off + 21]]) as usize;
        let uncomp_sz = u32::from_le_bytes([data[off + 22], data[off + 23], data[off + 24], data[off + 25]]) as usize;
        let name_len = u16::from_le_bytes([data[off + 26], data[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[off + 28], data[off + 29]]) as usize;
        let Some(dstart) = off.checked_add(30).and_then(|x| x.checked_add(name_len)).and_then(|x| x.checked_add(extra_len)) else {
            continue;
        };
        if dstart >= data.len() || (flags & 1) != 0 {
            continue;
        }
        let name = String::from_utf8_lossy(&data[off + 30..off + 30 + name_len]).into_owned();
        if name.ends_with('/') {
            continue;
        }
        let budget = max_one.min(max_total.saturating_sub(total));
        if budget == 0 {
            break;
        }
        let has_dd = (flags & 8) != 0 && comp_sz == 0;
        let has_valid_comp = !has_dd && comp_sz > 0 && dstart.saturating_add(comp_sz) <= data.len();
        let stream_slice = &data[dstart..data.len().min(dstart.saturating_add(budget.min(16 << 20)))];
        let cslice = if has_valid_comp {
            &data[dstart..dstart + comp_sz]
        } else if matches!(method, 8 | 12) {
            // Deflate and BZip2 are self-delimiting: handle both data descriptors and
            // corrupted/tampered `comp_sz` headers (evasion gap caught by diff-fuzzing vs 7z).
            stream_slice
        } else {
            continue;
        };
        if method == 0 && uncomp_sz > budget {
            continue;
        }
        let try_deflate = |src: &[u8]| -> Option<Vec<u8>> {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut dec = Vec::new();
                let mut r = flate2::read::DeflateDecoder::new(src).take(budget as u64 + 1);
                if r.read_to_end(&mut dec).is_ok() && !dec.is_empty() && dec.len() <= budget {
                    Some(dec)
                } else {
                    None
                }
            }))
            .ok()
            .flatten()
        };
        let out: Option<Vec<u8>> = match method {
            0 if has_valid_comp && cslice.len() <= budget => Some(cslice.to_vec()),
            8 => try_deflate(cslice).or_else(|| if has_valid_comp { try_deflate(stream_slice) } else { None }),
            12 => std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut dec = Vec::new();
                let mut r = crate::unpack::Bz2Reader::new(cslice).take(budget as u64 + 1);
                if r.read_to_end(&mut dec).is_ok() && !dec.is_empty() && dec.len() <= budget {
                    Some(dec)
                } else {
                    None
                }
            }))
            .ok()
            .flatten(),
            _ => None,
        };
        if let Some(bytes) = out {
            total += bytes.len();
            count += 1;
            if has_valid_comp {
                pos = (dstart + comp_sz).max(pos);
            }
            if !visit(&name, &bytes) {
                break;
            }
        }
    }
}

/// Extract BZip2-compressed (method 12) entries directly from ZIP local file headers (`PK\x03\x04`)
/// using the pure-Rust `unpack::Bz2Reader` (catches `clam.bz2.zip` without requiring C `libbz2`).
pub fn extract_zip_bzip2_entries(data: &[u8], max_one: usize, max_total: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    visit_zip_bzip2(data, max_one, max_total, |bytes| { out.push(bytes); true });
    out
}

pub(crate) fn visit_zip_bzip2(data: &[u8], max_one: usize, max_total: usize, mut visit: impl FnMut(Vec<u8>) -> bool) {
    let mut count = 0;
    let mut total = 0usize;
    let mut pos = 0usize;
    while pos + 30 <= data.len() && count < 64 && total < max_total {
        let Some(rel) = memchr::memmem::find(&data[pos..], b"PK\x03\x04") else { break };
        let h = pos + rel;
        pos = h + 4;
        if h + 30 > data.len() { break; }
        let method = u16::from_le_bytes([data[h + 8], data[h + 9]]);
        let csize = u32::from_le_bytes(data[h + 18..h + 22].try_into().unwrap()) as usize;
        let nlen = u16::from_le_bytes([data[h + 26], data[h + 27]]) as usize;
        let xlen = u16::from_le_bytes([data[h + 28], data[h + 29]]) as usize;
        if method != 12 { continue; }
        let dstart = h + 30 + nlen + xlen;
        let Some(comp) = data.get(dstart..dstart.saturating_add(csize).min(data.len())) else { continue };
        if !comp.starts_with(b"BZh") { continue; }
        let budget = max_one.min(max_total.saturating_sub(total));
        let mut buf = Vec::new();
        let _ = crate::unpack::Bz2Reader::new(comp).take(budget as u64 + 1).read_to_end(&mut buf);
        if !buf.is_empty() && buf.len() <= budget {
            total += buf.len();
            count += 1;
            if !visit(buf) { return; }
        }
    }
}

/// Extract files from a macOS XAR / `.pkg` archive (`xar!` magic, big-endian header + zlib XML TOC).
pub fn extract_xar(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<ExtractedItem> {
    collect_members(|visit| visit_xar(data, max_one, max_total, max_files, visit))
}

pub(crate) fn visit_xar(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut MemberVisitor<'_>) {
    let mut count = 0;
    if data.len() < 28 || &data[..4] != b"xar!" {
        return;
    }
    let hdr_sz = u16::from_be_bytes([data[4], data[5]]) as usize;
    let toc_comp = u64::from_be_bytes([data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15]]) as usize;
    let toc_uncomp = u64::from_be_bytes([data[16], data[17], data[18], data[19], data[20], data[21], data[22], data[23]]) as usize;
    if hdr_sz < 28 || toc_comp == 0 || toc_uncomp == 0 || toc_uncomp > (4 << 20) {
        return;
    }
    let Some(heap_start) = hdr_sz.checked_add(toc_comp) else { return };
    if heap_start > data.len() {
        return;
    }
    let mut toc_buf = Vec::new();
    let dec = flate2::read::ZlibDecoder::new(&data[hdr_sz..heap_start]);
    if dec.take((4 << 20) as u64).read_to_end(&mut toc_buf).is_err() {
        return;
    }
    let toc = String::from_utf8_lossy(&toc_buf);

    fn tag_val<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let s = xml.find(&open)? + open.len();
        let e = xml[s..].find(&close)?;
        Some(xml[s..s + e].trim())
    }

    let mut total = 0usize;
    let mut pos = 0usize;
    let cap_files = max_files.min(MAX_ITEMS);
    while count < cap_files && total < max_total {
        let Some(rel) = toc[pos..].find("<file") else { break };
        let fstart = pos + rel;
        let Some(fend_rel) = toc[fstart..].find("</file>") else { break };
        let fblock = &toc[fstart..fstart + fend_rel];
        pos = fstart + fend_rel + 7;

        let Some(dstart) = fblock.find("<data>") else { continue };
        let Some(dend) = fblock[dstart..].find("</data>") else { continue };
        let dblock = &fblock[dstart..dstart + dend];

        let name = tag_val(fblock, "name").unwrap_or("").to_string();
        let Some(off) = tag_val(dblock, "offset").and_then(|s| s.parse::<usize>().ok()) else { continue };
        let Some(len) = tag_val(dblock, "length").and_then(|s| s.parse::<usize>().ok()) else { continue };
        if len == 0 { continue; }
        let Some(s_off) = heap_start.checked_add(off) else { continue };
        let Some(e_off) = s_off.checked_add(len) else { continue };
        if e_off > data.len() { continue; }

        let budget = max_one.min(max_total.saturating_sub(total));
        if budget == 0 { break; }
        let raw = &data[s_off..e_off];
        let mut v = Vec::new();
        let payload = if dblock.contains("application/x-gzip") {
            let zd = flate2::read::ZlibDecoder::new(raw);
            let _ = zd.take(budget as u64).read_to_end(&mut v);
            &v[..]
        } else if dblock.contains("application/x-bzip2") {
            let _ = crate::unpack::Bz2Reader::new(raw).take(budget as u64).read_to_end(&mut v);
            &v[..]
        } else if raw.len() <= budget {
            raw
        } else {
            continue;
        };
        if !payload.is_empty() {
            total += payload.len();
            count += 1;
            if !visit(&name, payload, len as u64) { return; }
        }
    }
}

// ============================================================================
// Windows Shell Link (`.lnk`) Parser (MS-SHLLINK)
// ============================================================================

const LNK_MAGIC: &[u8; 20] = &[
    0x4C, 0x00, 0x00, 0x00, // HeaderSize = 76
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46, // CLSID_ShellLink
];

pub fn is_lnk(data: &[u8]) -> bool {
    data.len() >= 76 && data.starts_with(LNK_MAGIC)
}

/// What [`extract_lnk_info`] read from a Windows `.lnk` file (MS-SHLLINK).
#[derive(Default, Debug)]
pub struct LnkInfo {
    /// Target path, string data and environment-variable blocks, each trimmed, joined by spaces.
    pub text: String,
    /// `text` names a command interpreter or a system binary used to proxy execution.
    pub suspicious: bool,
    /// LinkInfo local base path, relative path and environment-variable target, joined by spaces.
    pub target: String,
    /// NAME_STRING (the description shown as tooltip).
    pub name: String,
    /// COMMAND_LINE_ARGUMENTS as stored (not trimmed: leading whitespace is kept).
    pub args: String,
    /// ICON_LOCATION.
    pub icon: String,
}

/// Extract target paths, arguments, and environment-variable command blocks from a Windows `.lnk`
/// file, with the string fields kept apart for the file heuristics (`heur`).
pub fn extract_lnk_info(data: &[u8], max_out: usize) -> LnkInfo {
    let mut info = LnkInfo::default();
    if !is_lnk(data) {
        return info;
    }
    let flags = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let has_idlist = (flags & 0x01) != 0;
    let has_linkinfo = (flags & 0x02) != 0;
    let has_name = (flags & 0x04) != 0;
    let has_relpath = (flags & 0x08) != 0;
    let has_workdir = (flags & 0x10) != 0;
    let has_args = (flags & 0x20) != 0;
    let has_icon = (flags & 0x40) != 0;
    let is_unicode = (flags & 0x80) != 0;

    let mut pos = 76usize;
    let mut parts: Vec<String> = Vec::new();
    let mut total_chars = 0usize;

    let mut push_part = |s: String| {
        let t = s.trim();
        if !t.is_empty() && total_chars < max_out {
            total_chars += t.len() + 1;
            parts.push(t.to_string());
        }
    };

    if has_idlist && pos + 2 <= data.len() {
        let sz = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos = pos.saturating_add(2).saturating_add(sz).min(data.len());
    }

    if has_linkinfo && pos + 4 <= data.len() {
        let li_sz = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        if li_sz >= 28 && pos + li_sz <= data.len() {
            let li = &data[pos..pos + li_sz];
            let li_flags = u32::from_le_bytes([li[8], li[9], li[10], li[11]]);
            if (li_flags & 1) != 0 {
                let base_off = u32::from_le_bytes([li[16], li[17], li[18], li[19]]) as usize;
                if base_off < li.len() {
                    let end = memchr::memchr(0, &li[base_off..]).map_or(li.len(), |x| base_off + x);
                    let base = String::from_utf8_lossy(&li[base_off..end]).into_owned();
                    info.target.push_str(&base);
                    push_part(base);
                }
            }
            pos += li_sz;
        } else {
            pos = data.len();
        }
    }

    // StringData section: counted strings (u16 char count; UTF-16LE if IsUnicode else ANSI)
    for (field, present) in [has_name, has_relpath, has_workdir, has_args, has_icon].into_iter().enumerate() {
        if !present {
            continue;
        }
        if pos + 2 > data.len() {
            break;
        }
        let count = u16::from_le_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;
        if is_unicode {
            let blen = count.saturating_mul(2);
            if pos + blen > data.len() {
                break;
            }
            let u16s: Vec<u16> = data[pos..pos + blen]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let v = String::from_utf16_lossy(&u16s);
            keep_field(&mut info, field, &v);
            push_part(v);
            pos += blen;
        } else {
            if pos + count > data.len() {
                break;
            }
            let v = String::from_utf8_lossy(&data[pos..pos + count]).into_owned();
            keep_field(&mut info, field, &v);
            push_part(v);
            pos += count;
        }
    }

    // ExtraData blocks: look for EnvironmentVariableDataBlock (0xA0000001)
    while pos + 8 <= data.len() {
        let bsz = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        if bsz < 8 || pos + bsz > data.len() {
            break;
        }
        let sig = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        if sig == 0xA000_0001 && bsz >= 268 {
            let ansi = &data[pos + 8..pos + 268];
            let end = memchr::memchr(0, ansi).unwrap_or(ansi.len());
            let env = String::from_utf8_lossy(&ansi[..end]).into_owned();
            if !info.target.is_empty() { info.target.push(' '); }
            info.target.push_str(&env);
            push_part(env);
        }
        pos += bsz;
    }

    let joined = parts.join(" ");
    let lower = joined.to_ascii_lowercase();
    const LOLBINS: &[&str] = &[
        "powershell", "pwsh", "cmd.exe", "cmd /c", "cmd /k", "mshta",
        "wscript", "cscript", "rundll32", "regsvr32", "certutil",
        "bitsadmin", "msiexec", "forfiles", "conhost", "wmic", "curl ", "wget ",
    ];
    info.suspicious = LOLBINS.iter().any(|k| lower.contains(k));
    info.text = joined;
    info
}

/// Keep one StringData field of a `.lnk` (in MS-SHLLINK order: name, relative path, working
/// directory, arguments, icon location); the relative path is part of the target.
fn keep_field(info: &mut LnkInfo, field: usize, v: &str) {
    match field {
        0 => info.name = v.to_string(),
        1 => {
            if !info.target.is_empty() { info.target.push(' '); }
            info.target.push_str(v);
        }
        3 => info.args = v.to_string(),
        4 => info.icon = v.to_string(),
        _ => {}
    }
}

// ============================================================================
// Linux / Unix cloud package & archive unpackers: `ar`/`.deb`, `.rpm`, `.lz4`
// ============================================================================

/// Visit members of a Unix `ar` archive (`.deb` packages, `.a` static libraries).
/// Handles standard, GNU long-name (`//` + `/offset`), and BSD (`#1/len`) headers.
pub fn visit_ar(
    data: &[u8],
    max_one: usize,
    max_total: usize,
    max_files: usize,
    mut visit: impl FnMut(&str, &[u8], u64) -> bool,
) {
    if data.len() < 8 || !data.starts_with(b"!<arch>\n") {
        return;
    }
    let mut pos = 8usize;
    let mut total = 0usize;
    let mut count = 0usize;
    let mut gnu_names: &[u8] = &[];
    while pos.saturating_add(60) <= data.len() && count < max_files {
        let hdr = &data[pos..pos + 60];
        if &hdr[58..60] != b"`\n" {
            break;
        }
        let Ok(sz_str) = std::str::from_utf8(&hdr[48..58]) else { break };
        let Ok(sz) = sz_str.trim().parse::<usize>() else { break };
        pos += 60;
        let Some(end) = pos.checked_add(sz) else { break };
        if end > data.len() {
            break;
        }
        let mut payload = &data[pos..end];
        let raw_name = std::str::from_utf8(&hdr[..16]).unwrap_or("").trim_end();
        let name: String = if raw_name == "//" {
            gnu_names = payload;
            pos = end.saturating_add(sz & 1);
            continue;
        } else if raw_name == "/" || raw_name == "/SYM64/" || raw_name == "__.SYMDEF" || raw_name == "__.SYMDEF SORTED" {
            pos = end.saturating_add(sz & 1);
            continue;
        } else if let Some(off_s) = raw_name.strip_prefix('/') {
            let off = off_s.trim_end_matches('/').parse::<usize>().ok();
            match off.and_then(|o| gnu_names.get(o..)) {
                Some(tail) => {
                    let cut = tail.iter().position(|&b| b == b'\n' || b == b'/').unwrap_or(tail.len());
                    String::from_utf8_lossy(&tail[..cut.min(256)]).into_owned()
                }
                None => raw_name.to_string(),
            }
        } else if let Some(nlen_s) = raw_name.strip_prefix("#1/") {
            if let Ok(nlen) = nlen_s.trim().parse::<usize>() {
                if nlen <= payload.len() {
                    let n = String::from_utf8_lossy(&payload[..nlen.min(256)]).trim_end_matches('\0').to_string();
                    payload = &payload[nlen..];
                    n
                } else {
                    break;
                }
            } else {
                raw_name.to_string()
            }
        } else {
            raw_name.trim_end_matches('/').to_string()
        };
        if !payload.is_empty() && payload.len() <= max_one && total.saturating_add(payload.len()) <= max_total {
            total += payload.len();
            count += 1;
            if !visit(&name, payload, payload.len() as u64) {
                break;
            }
        }
        pos = end.saturating_add(sz & 1);
    }
}

pub fn extract_ar(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<ExtractedItem> {
    let mut out = Vec::new();
    visit_ar(data, max_one, max_total, max_files, |name, bytes, csz| {
        out.push(ExtractedItem { name: name.to_string(), data: bytes.to_vec(), compressed_size: csz, encrypted: false, crc32: None });
        true
    });
    out
}

/// Return the compressed CPIO payload slice of an RPM v3/v4 package (`\xed\xab\xee\xdb`),
/// skipping the 96-byte lead, 8-byte-aligned Signature header, and Main header.
pub fn extract_rpm_payload(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 96 + 16 || !data.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
        return None;
    }
    if !matches!(data[4], 3 | 4) {
        return None;
    }
    let skip_header = |off: usize, align8: bool| -> Option<usize> {
        let hdr = data.get(off..off.checked_add(16)?)?;
        if &hdr[..8] != b"\x8e\xad\xe8\x01\x00\x00\x00\x00" {
            return None;
        }
        let nindex = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
        let hsize = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
        let body = nindex.checked_mul(16)?.checked_add(hsize)?;
        let mut next = off.checked_add(16)?.checked_add(body)?;
        if align8 {
            let rem = body & 7;
            if rem != 0 {
                next = next.checked_add(8 - rem)?;
            }
        }
        (next <= data.len()).then_some(next)
    };
    let main_off = skip_header(96, true)?;
    let payload_off = skip_header(main_off, false)?;
    let payload = &data[payload_off..];
    (!payload.is_empty()).then_some(payload)
}

/// Decompress an LZ4 Frame Format stream (`04 22 4D 18`, concatenated frames supported)
/// up to `max_out` bytes, in pure safe Rust.
pub fn extract_lz4(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if data.len() < 7 || !data.starts_with(&[0x04, 0x22, 0x4D, 0x18]) || max_out == 0 {
        return None;
    }
    let mut pos = 0usize;
    let mut out = Vec::new();
    for _frame in 0..64 {
        let Some(magic) = data.get(pos..pos.checked_add(4)?) else { break };
        let m = u32::from_le_bytes([magic[0], magic[1], magic[2], magic[3]]);
        // Skippable frame: 0x184D2A50..=0x184D2A5F
        if (0x184D_2A50..=0x184D_2A5F).contains(&m) {
            let sz_b = data.get(pos + 4..pos + 8)?;
            let sz = u32::from_le_bytes([sz_b[0], sz_b[1], sz_b[2], sz_b[3]]) as usize;
            pos = pos.checked_add(8)?.checked_add(sz)?;
            continue;
        }
        if m != 0x184D_2204 {
            break;
        }
        pos += 4;
        let flg = *data.get(pos)?;
        let _bd = *data.get(pos + 1)?;
        if (flg >> 6) != 1 || (flg & 0x02) != 0 {
            break;
        }
        let b_indep = (flg & 0x20) != 0;
        let b_cksum = (flg & 0x10) != 0;
        let c_size = (flg & 0x08) != 0;
        let c_cksum = (flg & 0x04) != 0;
        let has_dict = (flg & 0x01) != 0;
        pos += 2;
        if c_size {
            pos = pos.checked_add(8)?;
        }
        if has_dict {
            pos = pos.checked_add(4)?;
        }
        // Header checksum byte
        pos = pos.checked_add(1)?;
        if pos > data.len() {
            break;
        }
        let frame_start = out.len();
        for _blk in 0..4096 {
            let Some(bs_b) = data.get(pos..pos.checked_add(4)?) else { break };
            pos += 4;
            let raw_sz = u32::from_le_bytes([bs_b[0], bs_b[1], bs_b[2], bs_b[3]]);
            if raw_sz == 0 {
                if c_cksum {
                    pos = pos.saturating_add(4);
                }
                break;
            }
            let uncomp = (raw_sz & 0x8000_0000) != 0;
            let bsz = (raw_sz & 0x7FFF_FFFF) as usize;
            let Some(block) = data.get(pos..pos.checked_add(bsz)?) else { break };
            pos += bsz;
            if b_cksum {
                pos = pos.saturating_add(4);
            }
            if uncomp {
                let take = bsz.min(max_out.saturating_sub(out.len()));
                out.extend_from_slice(&block[..take]);
                if take < bsz {
                    return Some(out);
                }
            } else {
                let win_floor = if b_indep { out.len() } else { frame_start };
                if !decode_lz4_block(block, &mut out, win_floor, max_out) {
                    break;
                }
                if out.len() >= max_out {
                    return Some(out);
                }
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

fn decode_lz4_block(src: &[u8], out: &mut Vec<u8>, win_floor: usize, max_out: usize) -> bool {
    let mut i = 0usize;
    while i < src.len() {
        let token = src[i];
        i += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let Some(&b) = src.get(i) else { return false };
                i += 1;
                lit_len = lit_len.saturating_add(b as usize);
                if b != 255 {
                    break;
                }
                if lit_len > max_out {
                    return false;
                }
            }
        }
        let Some(lits) = src.get(i..i.checked_add(lit_len).unwrap_or(usize::MAX)) else { return false };
        i += lit_len;
        let take = lits.len().min(max_out.saturating_sub(out.len()));
        out.extend_from_slice(&lits[..take]);
        if take < lits.len() {
            return true;
        }
        if i == src.len() {
            return true;
        }
        let Some(off_b) = src.get(i..i + 2) else { return false };
        i += 2;
        let off = u16::from_le_bytes([off_b[0], off_b[1]]) as usize;
        if off == 0 || off > out.len().saturating_sub(win_floor) {
            return false;
        }
        let mut match_len = ((token & 0x0f) as usize) + 4;
        if (token & 0x0f) == 15 {
            loop {
                let Some(&b) = src.get(i) else { return false };
                i += 1;
                match_len = match_len.saturating_add(b as usize);
                if b != 255 {
                    break;
                }
                if match_len > max_out {
                    return false;
                }
            }
        }
        let copy = match_len.min(max_out.saturating_sub(out.len()));
        for _ in 0..copy {
            let b = out[out.len() - off];
            out.push(b);
        }
        if copy < match_len {
            return true;
        }
    }
    true
}
