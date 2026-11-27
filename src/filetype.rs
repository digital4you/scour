//! File type detection (mapped to ClamAV signature target numbers) and the
//! executable header parsing needed for EP/section-relative offsets.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Any = 0,
    Pe = 1,
    Ole2 = 2,
    Html = 3,
    Mail = 4,
    Graphics = 5,
    Elf = 6,
    Text = 7,
    MachO = 9,
    Pdf = 10,
    Flash = 11,
    Java = 12,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Archive {
    Zip,
    Gzip,
    Tar,
}

pub fn archive(b: &[u8]) -> Option<Archive> {
    if b.starts_with(b"PK\x03\x04") || b.starts_with(b"PK\x05\x06") {
        Some(Archive::Zip)
    } else if b.starts_with(&[0x1f, 0x8b]) {
        Some(Archive::Gzip)
    } else if b.len() >= 512 && &b[257..262] == b"ustar" {
        Some(Archive::Tar)
    } else {
        None
    }
}

fn find_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

pub fn detect(b: &[u8]) -> Kind {
    let head = &b[..b.len().min(4096)];
    if b.starts_with(b"MZ") && pe_offset(b).is_some() {
        return Kind::Pe;
    }
    if b.starts_with(b"\x7fELF") {
        return Kind::Elf;
    }
    if b.len() >= 8 && b.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        // Java class files have major version >= 45; Mach-O fat binaries have a small arch count.
        let n = u32::from_be_bytes(b[4..8].try_into().unwrap());
        return if n < 45 { Kind::MachO } else { Kind::Java };
    }
    if b.len() >= 4 {
        let m = u32::from_le_bytes(b[..4].try_into().unwrap());
        if matches!(m, 0xFEEDFACE | 0xFEEDFACF | 0xCEFAEDFE | 0xCFFAEDFE) {
            return Kind::MachO;
        }
    }
    if b.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Kind::Ole2;
    }
    if memchr::memmem::find(&b[..b.len().min(1024)], b"%PDF-").is_some() {
        return Kind::Pdf;
    }
    if b.starts_with(b"FWS") || b.starts_with(b"CWS") || b.starts_with(b"ZWS") {
        return Kind::Flash;
    }
    if b.starts_with(b"\x89PNG") || b.starts_with(&[0xFF, 0xD8, 0xFF]) || b.starts_with(b"GIF8") || b.starts_with(b"BM") && b.len() > 14 {
        return Kind::Graphics;
    }
    let printable = head.iter().filter(|&&c| c == b'\n' || c == b'\r' || c == b'\t' || c >= 0x20).count();
    if !head.is_empty() && !head.contains(&0) && printable * 100 >= head.len() * 75 {
        let mail_headers: [&[u8]; 6] = [b"received:", b"return-path:", b"from:", b"delivered-to:", b"mime-version:", b"message-id:"];
        if mail_headers.iter().any(|h| head.len() >= h.len() && head[..h.len()].eq_ignore_ascii_case(h)) {
            return Kind::Mail;
        }
        for m in [&b"<html"[..], b"<!doctype html", b"<script", b"<body", b"<iframe", b"<head"] {
            if find_ci(head, m) {
                return Kind::Html;
            }
        }
        return Kind::Text;
    }
    Kind::Any
}

/// Lowercase and collapse whitespace runs to one space (approximation of
/// ClamAV's text normalization used for HTML/mail/ASCII-text signatures).
pub fn normalize_text(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut in_ws = false;
    for &c in b {
        if c == 0 {
            continue;
        }
        if c.is_ascii_whitespace() || c == 0x0b {
            if !in_ws {
                out.push(b' ');
                in_ws = true;
            }
        } else {
            out.push(c.to_ascii_lowercase());
            in_ws = false;
        }
    }
    out
}

#[derive(Clone, Copy, Debug)]
pub struct Section {
    pub raw_off: u32,
    pub raw_size: u32,
}

#[derive(Default, Debug)]
pub struct ExeInfo {
    pub ep: Option<u64>,
    pub sections: Vec<Section>,
}

fn rd16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes(s.try_into().unwrap()))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}

fn pe_offset(b: &[u8]) -> Option<usize> {
    let off = rd32(b, 0x3c)? as usize;
    (b.get(off..off + 4)? == b"PE\0\0").then_some(off)
}

pub fn pe_info(b: &[u8]) -> Option<ExeInfo> {
    let pe = pe_offset(b)?;
    let nsect = rd16(b, pe + 6)? as usize;
    let opt_size = rd16(b, pe + 20)? as usize;
    let opt = pe + 24;
    let ep_rva = rd32(b, opt + 16)?;
    let file_align = rd32(b, opt + 36).unwrap_or(0x200).max(1);
    let st = opt + opt_size;
    let mut sections = Vec::with_capacity(nsect.min(96));
    let mut ep = None;
    for i in 0..nsect.min(96) {
        let s = st + i * 40;
        let (vsize, va, rsize, mut roff) = (rd32(b, s + 8)?, rd32(b, s + 12)?, rd32(b, s + 16)?, rd32(b, s + 20)?);
        if file_align >= 0x200 {
            // the loader rounds raw offsets down to 512 bytes
            roff &= !0x1ff;
        }
        sections.push(Section { raw_off: roff, raw_size: rsize });
        let span = vsize.max(rsize);
        if ep.is_none() && ep_rva >= va && ep_rva < va.saturating_add(span) {
            ep = Some(roff as u64 + (ep_rva - va) as u64);
        }
    }
    if ep.is_none() {
        ep = Some(ep_rva as u64);
    }
    Some(ExeInfo { ep, sections })
}

pub fn elf_info(b: &[u8]) -> Option<ExeInfo> {
    let class64 = *b.get(4)? == 2;
    if *b.get(5)? != 1 {
        return None; // big-endian ELF: not handled
    }
    let (entry, phoff, phentsize, phnum) = if class64 {
        (rd64(b, 24)?, rd64(b, 32)? as usize, rd16(b, 54)? as usize, rd16(b, 56)? as usize)
    } else {
        (rd32(b, 24)? as u64, rd32(b, 28)? as usize, rd16(b, 42)? as usize, rd16(b, 44)? as usize)
    };
    for i in 0..phnum.min(256) {
        let p = phoff + i * phentsize;
        if rd32(b, p)? != 1 {
            continue; // PT_LOAD only
        }
        let (off, vaddr, filesz) = if class64 {
            (rd64(b, p + 8)?, rd64(b, p + 16)?, rd64(b, p + 32)?)
        } else {
            (rd32(b, p + 4)? as u64, rd32(b, p + 8)? as u64, rd32(b, p + 16)? as u64)
        };
        if entry >= vaddr && entry < vaddr + filesz {
            return Some(ExeInfo { ep: Some(off + entry - vaddr), sections: Vec::new() });
        }
    }
    Some(ExeInfo::default())
}
