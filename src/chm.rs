//! Compiled HTML help (`.chm`, `ITSF`) unpacker, written from the public format descriptions.
//!
//! The `ITSF` header gives the directory (`ITSP` header, then fixed-size chunks) and, from version 3, the
//! offset of content section 0. The `PMGL` chunks list the entries: name, content section, offset, length,
//! each number an ENCINT (7 bits per byte, high bit set on all but the last byte). Section 0 is stored at its
//! offset; section 1 (`MSCompressed`) is one LZX stream, kept in section 0 as
//! `::DataSpace/Storage/MSCompressed/Content`, whose `ControlData` (`LZXC`) gives the window and the reset
//! interval and whose `ResetTable` gives the uncompressed length. Every directory entry that is not a
//! directory (name ending in `/`) and not a system entry (name starting with `::`) is a member, in directory
//! order, as ClamAV scans them.

use crate::lzx;

/// `ITSF` with a header long enough for the directory location (ClamAV types `ITSF` of any version as CHM).
pub fn is_chm(b: &[u8]) -> bool {
    b.len() >= 0x58 && b.starts_with(b"ITSF")
}

pub fn extract_chm(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::new();
    visit_chm(data, max_one, max_total, max_files, &mut |name, bytes, _| {
        items.push((name.to_string(), bytes.to_vec()));
        true
    });
    items
}

/// An ENCINT at `*i` in `c`, at most 9 bytes.
fn encint(c: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for _ in 0..9 {
        let b = *c.get(*i)?;
        *i += 1;
        v = (v << 7) | (b & 0x7F) as u64;
        if b < 0x80 {
            return Some(v);
        }
    }
    None
}

struct Entry {
    name: String,
    section: u64,
    off: u64,
    len: u64,
}

const MAX_ENTRIES: usize = 1 << 16;

pub(crate) fn visit_chm(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut (dyn FnMut(&str, &[u8], u64) -> bool + '_)) {
    if !is_chm(data) {
        return;
    }
    let rd32 = |o: usize| data.get(o..o.checked_add(4)?).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    let rd64 = |o: usize| data.get(o..o.checked_add(8)?).map(|s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8])));
    let (Some(ver), Some(hlen), Some(dir_off), Some(dir_len)) = (rd32(4), rd32(8), rd64(0x48), rd64(0x50)) else { return };
    let content_off = if ver >= 3 && hlen >= 0x60 { rd64(0x58) } else { dir_off.checked_add(dir_len) };
    let (Ok(dir), Some(Ok(content_off))) = (usize::try_from(dir_off), content_off.map(usize::try_from)) else { return };
    if data.get(dir..dir.saturating_add(4)) != Some(b"ITSP") {
        return;
    }
    let (Some(dhl), Some(cs), Some(first), Some(last), Some(nchunks)) =
        (rd32(dir + 8), rd32(dir + 0x10), rd32(dir + 0x20), rd32(dir + 0x24), rd32(dir + 0x2C))
    else {
        return;
    };
    let cs = cs as usize;
    if !(0x20..=1 << 20).contains(&cs) {
        return;
    }
    let chunks0 = dir.saturating_add(dhl as usize);
    // PMGL chunks from the first to the last listing chunk (all chunks if those numbers are unusable)
    let avail = data.len().saturating_sub(chunks0) / cs;
    let (lo, hi) = if first <= last && (last as usize) < avail { (first as usize, last as usize + 1) } else { (0, (nchunks as usize).min(avail)) };
    let mut entries: Vec<Entry> = Vec::new();
    'chunks: for k in lo..hi {
        let Some(c) = data.get(chunks0 + k * cs..chunks0 + (k + 1) * cs) else { break };
        if !c.starts_with(b"PMGL") {
            continue;
        }
        let free = u32::from_le_bytes([c[4], c[5], c[6], c[7]]) as usize;
        let end = cs.saturating_sub(free).max(0x14);
        let mut i = 0x14;
        while i < end {
            let Some(nlen) = encint(c, &mut i) else { break };
            let Some(name) = usize::try_from(nlen).ok().and_then(|n| c.get(i..i.checked_add(n)?)) else { break };
            i += name.len();
            let (Some(section), Some(off), Some(len)) = (encint(c, &mut i), encint(c, &mut i), encint(c, &mut i)) else { break };
            if entries.len() >= MAX_ENTRIES {
                break 'chunks;
            }
            entries.push(Entry { name: String::from_utf8_lossy(name).into_owned(), section, off, len });
        }
    }

    let sys = |n: &str| entries.iter().find(|e| e.name == n);
    let sec0 = |e: &Entry| -> Option<&[u8]> {
        let s = content_off.checked_add(usize::try_from(e.off).ok()?)?;
        data.get(s..s.checked_add(usize::try_from(e.len).ok()?)?)
    };
    let members = || entries.iter().filter(|e| !e.name.starts_with("::") && !e.name.ends_with('/') && e.section <= 1);
    // the end of the section 1 data the members need, within the limits
    let need = members()
        .filter(|e| e.section == 1 && e.len != 0 && e.len <= max_one as u64)
        .filter_map(|e| e.off.checked_add(e.len))
        .max()
        .unwrap_or(0);

    let mut content: Vec<u8> = Vec::new();
    let mut bad: Vec<(usize, usize)> = Vec::new();
    if need > 0 {
        // the compressed stream as far as the file holds it
        let stream = sys("::DataSpace/Storage/MSCompressed/Content").and_then(|e| {
            let s = content_off.checked_add(usize::try_from(e.off).ok()?)?;
            data.get(s..s.checked_add(usize::try_from(e.len).ok()?)?.min(data.len()))
        });
        let ctl = sys("::DataSpace/Storage/MSCompressed/ControlData").and_then(sec0);
        let rtab = entries.iter().find(|e| e.name.starts_with("::DataSpace/Storage/MSCompressed/Transform/") && e.name.ends_with("/InstanceData/ResetTable")).and_then(sec0);
        let span = sys("::DataSpace/Storage/MSCompressed/SpanInfo").and_then(sec0);
        let total = rtab.and_then(|r| r.get(16..24)).or_else(|| span.and_then(|s| s.get(..8))).map(|s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8])));
        if let (Some(stream), Some(ctl), Some(total)) = (stream, ctl, total) {
            let c32 = |o: usize| ctl.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
            if let (true, Some(v), Some(reset), Some(window)) = (ctl.get(4..8) == Some(&b"LZXC"[..]), c32(8), c32(12), c32(16)) {
                let (reset, window) = if v == 2 { (reset as u64 * 32768, window as u64 * 32768) } else { (reset as u64, window as u64) };
                let wbits = window.trailing_zeros();
                let out_len = total.min(need).min(max_total as u64) as usize;
                // the reset table: version, entries, entry size 8, header size, lengths, then a compressed
                // offset per 32 KiB frame
                let frames: Vec<u64> = rtab
                    .and_then(|r| {
                        let n = u32::from_le_bytes(r.get(4..8)?.try_into().ok()?) as usize;
                        let h = u32::from_le_bytes(r.get(12..16)?.try_into().ok()?) as usize;
                        let t = r.get(h..)?;
                        Some(t.chunks_exact(8).take(n).map(|c| u64::from_le_bytes(c.try_into().unwrap_or([0; 8]))).collect())
                    })
                    .unwrap_or_default();
                if window.is_power_of_two() && (15..=21).contains(&wbits) && reset % lzx::FRAME as u64 == 0 {
                    (content, bad) = lzx::decompress(stream, wbits, out_len, (reset / lzx::FRAME as u64) as usize, &frames);
                }
            }
        }
    }

    let mut total = 0usize;
    let mut count = 0usize;
    for e in members() {
        if count >= max_files {
            return;
        }
        let bytes = if e.section == 0 {
            sec0(e)
        } else {
            // A member running into data that failed to decode keeps the part before it (ClamAV scans what
            // was extracted up to the failing frame); one starting inside it is lost.
            usize::try_from(e.off).ok().zip(usize::try_from(e.len).ok()).and_then(|(o, l)| {
                let end = o.checked_add(l)?;
                let end = bad.iter().filter(|&&(s, t)| o < t && end > s).map(|&(s, _)| s).min().map_or(end, |s| s.min(end));
                content.get(o..end).filter(|_| end > o)
            })
        };
        let Some(bytes) = bytes else { continue };
        if bytes.is_empty() || bytes.len() > max_one || total + bytes.len() > max_total {
            continue;
        }
        total += bytes.len();
        count += 1;
        if !visit(&e.name, bytes, bytes.len() as u64) {
            return;
        }
    }
}
