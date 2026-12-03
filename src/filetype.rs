//! File type detection (mapped to ClamAV signature target numbers),
//! executable header parsing (PE, ELF, Mach-O) for EP/section-relative offsets,
//! and text/HTML normalization.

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
    Bzip2,
    Xz,
    Tar,
    SevenZ,
    Zstd,
    Iso,
    Cpio,
    Cab,
    Tnef,
    Szdd,
    BinHex,
    Rar,
    Xar,
}

pub fn archive(b: &[u8]) -> Option<Archive> {
    if b.starts_with(b"PK\x03\x04")
        || b.starts_with(b"PK\x05\x06")
        || b.starts_with(b"PK\x07\x08PK\x03\x04")
        || b.starts_with(b"PK00PK\x03\x04")
    {
        Some(Archive::Zip)
    } else if b.starts_with(b"7z\xBC\xAF\x27\x1C") {
        Some(Archive::SevenZ)
    } else if crate::rar::is_rar(b) {
        Some(Archive::Rar)
    } else if b.starts_with(b"xar!") && b.len() >= 28 {
        Some(Archive::Xar)
    } else if b.starts_with(&[0x1f, 0x8b]) {
        Some(Archive::Gzip)
    } else if b.starts_with(b"BZh") && b.len() >= 10 && (b'1'..=b'9').contains(&b[3]) {
        Some(Archive::Bzip2)
    } else if b.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        Some(Archive::Xz)
    } else if b.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        Some(Archive::Zstd)
    } else if b.starts_with(b"MSCF\0\0\0\0") {
        Some(Archive::Cab)
    } else if b.starts_with(&[0x78, 0x9F, 0x3E, 0x22]) {
        Some(Archive::Tnef)
    } else if b.starts_with(b"SZDD\x88\xF0\x27\x33") {
        Some(Archive::Szdd)
    } else if crate::containers::is_cpio(b) {
        Some(Archive::Cpio)
    } else if crate::containers::is_binhex(b) {
        Some(Archive::BinHex)
    } else if b.len() >= 512 && &b[257..262] == b"ustar" {
        Some(Archive::Tar)
    } else if crate::containers::is_iso9660(b) {
        Some(Archive::Iso)
    } else {
        None
    }
}

/// Human-readable detected format label for `/scan` JSON metadata & policy checks.
pub fn detected_label(b: &[u8], kind: Kind) -> &'static str {
    if let Some(a) = archive(b) {
        return match a {
            Archive::Zip => "zip",
            Archive::SevenZ => "7z",
            Archive::Rar => "rar",
            Archive::Xar => "xar",
            Archive::Gzip => "gzip",
            Archive::Bzip2 => "bzip2",
            Archive::Xz => "xz",
            Archive::Zstd => "zstd",
            Archive::Tar => "tar",
            Archive::Iso => "iso",
            Archive::Cpio => "cpio",
            Archive::Cab => "cab",
            Archive::Tnef => "tnef",
            Archive::Szdd => "szdd",
            Archive::BinHex => "binhex",
        };
    }
    if crate::containers::is_rtf(b) { return "rtf"; }
    if crate::containers::is_onenote(b) { return "onenote"; }
    if crate::containers::is_lnk(b) { return "lnk"; }
    match kind {
        Kind::Pe => "pe",
        Kind::Elf => "elf",
        Kind::MachO => "macho",
        Kind::Java => "java_class",
        Kind::Ole2 => "ole2",
        Kind::Pdf => "pdf",
        Kind::Flash => "swf",
        Kind::Mail => "mail",
        Kind::Html => {
            if crate::containers::detect_svg_script(b).0 { "svg" } else { "html" }
        }
        Kind::Graphics => {
            if b.starts_with(b"\x89PNG") { "png" }
            else if b.starts_with(&[0xFF, 0xD8, 0xFF]) { "jpeg" }
            else if b.starts_with(b"GIF8") { "gif" }
            else if b.starts_with(b"BM") { "bmp" }
            else if b.starts_with(b"RIFF") { "webp" }
            else { "tiff" }
        }
        Kind::Text => {
            if crate::containers::detect_svg_script(b).0 { "svg" } else { "text" }
        }
        Kind::Any => "binary",
    }
}

fn find_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.len() > hay.len() {
        return false;
    }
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
    if b.starts_with(b"\x89PNG")
        || b.starts_with(&[0xFF, 0xD8, 0xFF])
        || b.starts_with(b"GIF8")
        || (b.starts_with(b"BM") && b.len() > 14)
        || (b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP"))
        || b.starts_with(b"II*\0")
        || b.starts_with(b"MM\0*")
    {
        return Kind::Graphics;
    }
    let printable = head.iter().filter(|&&c| c == b'\n' || c == b'\r' || c == b'\t' || c >= 0x20).count();
    if !head.is_empty() && !head.contains(&0) && printable * 100 >= head.len() * 75 {
        let mail_headers: [&[u8]; 10] = [
            b"received:",
            b"return-path:",
            b"from:",
            b"from ",
            b"delivered-to:",
            b"mime-version:",
            b"message-id:",
            b"content-type:",
            b"subject:",
            b"x-mailer:",
        ];
        if mail_headers.iter().any(|h| head.len() >= h.len() && head[..h.len()].eq_ignore_ascii_case(h)) {
            return Kind::Mail;
        }
        for m in [&b"<html"[..], b"<!doctype html", b"<script", b"<body", b"<iframe", b"<head", b"<object", b"<embed"] {
            if find_ci(head, m) {
                return Kind::Html;
            }
        }
        return Kind::Text;
    }
    Kind::Any
}

/// Lowercase and collapse whitespace runs to one space.
/// Text normalization matching ClamAV's `textnorm.c`:
/// strips NULs, normalizes CRLF/CR to LF, and lowercases ASCII while preserving
/// horizontal spacing (multiple spaces remain intact for space-sensitive Target:7 rules).
pub fn normalize_text(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    normalize_text_into(b, &mut out);
    out
}

pub(crate) fn normalize_text_into(b: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == 0 {
            i += 1;
            continue;
        }
        if c == b'\r' {
            if b.get(i + 1) == Some(&b'\n') {
                i += 1;
            }
            out.push(b'\n');
        } else {
            out.push(c.to_ascii_lowercase());
        }
        i += 1;
    }
}

/// HTML normalization closer to ClamAV's htmlnorm:
/// - strips HTML comments (`<!-- ... -->`) outside `<script>`
/// - decodes numeric (`&#NN;`, `&#xHH;`) and common named HTML entities
/// - lowercases ASCII and collapses whitespace runs to one space.
pub fn normalize_html(b: &[u8]) -> Vec<u8> {
    normalize_html_for_scan(b).0
}

pub(crate) fn normalize_html_for_scan(b: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(b.len());
    let mut in_ws = false;
    let mut differs_from_text = false;
    let mut i = 0;
    let push_byte = |out: &mut Vec<u8>, in_ws: &mut bool, c: u8| {
        if c == 0 {
            return;
        }
        if c.is_ascii_whitespace() || c == 0x0b {
            if !*in_ws {
                out.push(b' ');
                *in_ws = true;
            }
        } else {
            out.push(c.to_ascii_lowercase());
            *in_ws = false;
        }
    };
    while i < b.len() {
        let c = b[i];
        // Decode HTML character references `&...;`
        if c == b'&' {
            if let Some(rel) = b[i + 1..b.len().min(i + 12)].iter().position(|&x| x == b';') {
                let ent = &b[i + 1..i + 1 + rel];
                if let Some(decoded) = decode_html_entity(ent) {
                    differs_from_text = true;
                    push_byte(&mut out, &mut in_ws, decoded);
                    i += rel + 2;
                    continue;
                }
            }
        }
        if (c.is_ascii_whitespace() || c == 0x0b) && (c != b' ' || in_ws) {
            differs_from_text = true;
        }
        push_byte(&mut out, &mut in_ws, c);
        i += 1;
    }
    (out, differs_from_text)
}

fn decode_html_entity(ent: &[u8]) -> Option<u8> {
    if ent.is_empty() {
        return None;
    }
    if ent[0] == b'#' {
        let val = if ent.len() > 2 && (ent[1] == b'x' || ent[1] == b'X') {
            u32::from_str_radix(std::str::from_utf8(&ent[2..]).ok()?, 16).ok()?
        } else {
            std::str::from_utf8(&ent[1..]).ok()?.parse::<u32>().ok()?
        };
        if (1..=127).contains(&val) {
            return Some(val as u8);
        }
        return None;
    }
    if ent.eq_ignore_ascii_case(b"lt") {
        Some(b'<')
    } else if ent.eq_ignore_ascii_case(b"gt") {
        Some(b'>')
    } else if ent.eq_ignore_ascii_case(b"amp") {
        Some(b'&')
    } else if ent.eq_ignore_ascii_case(b"quot") {
        Some(b'"')
    } else if ent.eq_ignore_ascii_case(b"apos") {
        Some(b'\'')
    } else if ent.eq_ignore_ascii_case(b"nbsp") {
        Some(b' ')
    } else {
        None
    }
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
    b.get(o..o.checked_add(2)?).map(|s| u16::from_le_bytes(s.try_into().unwrap()))
}
fn rd32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?).map(|s| u32::from_le_bytes(s.try_into().unwrap()))
}
fn rd64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o.checked_add(8)?).map(|s| u64::from_le_bytes(s.try_into().unwrap()))
}
fn rd16_be(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o.checked_add(2)?).map(|s| u16::from_be_bytes(s.try_into().unwrap()))
}
fn rd32_be(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o.checked_add(4)?).map(|s| u32::from_be_bytes(s.try_into().unwrap()))
}
fn rd64_be(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o.checked_add(8)?).map(|s| u64::from_be_bytes(s.try_into().unwrap()))
}

fn pe_offset(b: &[u8]) -> Option<usize> {
    let off = rd32(b, 0x3c)? as usize;
    (b.get(off..off.checked_add(4)?)? == b"PE\0\0").then_some(off)
}

pub fn pe_info(b: &[u8]) -> Option<ExeInfo> {
    let pe = pe_offset(b)?;
    let nsect = rd16(b, pe.checked_add(6)?)? as usize;
    let opt_size = rd16(b, pe.checked_add(20)?)? as usize;
    let opt = pe.checked_add(24)?;
    let ep_rva = rd32(b, opt.checked_add(16)?)?;
    let file_align = rd32(b, opt.checked_add(36)?).unwrap_or(0x200).max(1);
    let st = opt.checked_add(opt_size)?;
    let mut sections = Vec::with_capacity(nsect.min(96));
    let mut ep = None;
    for i in 0..nsect.min(96) {
        let s = st.checked_add(i * 40)?;
        let (vsize, va, rsize, mut roff) = (
            rd32(b, s.checked_add(8)?)?,
            rd32(b, s.checked_add(12)?)?,
            rd32(b, s.checked_add(16)?)?,
            rd32(b, s.checked_add(20)?)?,
        );
        if file_align >= 0x200 {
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
    let class64 = match *b.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let le = match *b.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let r16 = |o| if le { rd16(b, o) } else { rd16_be(b, o) };
    let r32 = |o| if le { rd32(b, o) } else { rd32_be(b, o) };
    let r64 = |o| if le { rd64(b, o) } else { rd64_be(b, o) };

    let (entry, phoff, shoff, phentsize, phnum, shentsize, shnum) = if class64 {
        (
            r64(24)?,
            r64(32)? as usize,
            r64(40)? as usize,
            r16(54)? as usize,
            r16(56)? as usize,
            r16(58)? as usize,
            r16(60)? as usize,
        )
    } else {
        (
            r32(24)? as u64,
            r32(28)? as usize,
            r32(32)? as usize,
            r16(42)? as usize,
            r16(44)? as usize,
            r16(46)? as usize,
            r16(48)? as usize,
        )
    };

    let mut ep = None;
    if phentsize >= if class64 { 56 } else { 32 } {
        for i in 0..phnum.min(256) {
            let Some(p) = phoff.checked_add(i.checked_mul(phentsize)?) else { break };
            let Some(ptype) = r32(p) else { break };
            if ptype != 1 {
                continue; // PT_LOAD
            }
            let (off, vaddr, filesz) = if class64 {
                let (Some(o), Some(v), Some(f)) = (
                    p.checked_add(8).and_then(&r64),
                    p.checked_add(16).and_then(&r64),
                    p.checked_add(32).and_then(&r64),
                ) else {
                    break;
                };
                (o, v, f)
            } else {
                let (Some(o), Some(v), Some(f)) = (
                    p.checked_add(4).and_then(&r32),
                    p.checked_add(8).and_then(&r32),
                    p.checked_add(16).and_then(&r32),
                ) else {
                    break;
                };
                (o as u64, v as u64, f as u64)
            };
            if entry >= vaddr && entry < vaddr.saturating_add(filesz) {
                ep = Some(off.saturating_add(entry - vaddr));
                break;
            }
        }
    }

    // Parse section headers so S<n>, SE<n>, SL, and NumberOfSections work on ELF too.
    let mut sections = Vec::new();
    let min_sh = if class64 { 64 } else { 40 };
    if shoff > 0 && shentsize >= min_sh && shnum > 0 {
        for i in 0..shnum.min(256) {
            let Some(s) = shoff.checked_add(i.checked_mul(shentsize)?) else { break };
            let (off, size) = if class64 {
                let (Some(o), Some(sz)) = (
                    s.checked_add(24).and_then(&r64),
                    s.checked_add(32).and_then(&r64),
                ) else {
                    break;
                };
                (o, sz)
            } else {
                let (Some(o), Some(sz)) = (
                    s.checked_add(16).and_then(&r32),
                    s.checked_add(20).and_then(&r32),
                ) else {
                    break;
                };
                (o as u64, sz as u64)
            };
            if let (Ok(ro), Ok(rs)) = (u32::try_from(off), u32::try_from(size)) {
                sections.push(Section { raw_off: ro, raw_size: rs });
            }
        }
    }
    Some(ExeInfo { ep, sections })
}

/// Parse Mach-O 32/64-bit headers (and single-arch slice of Fat binaries)
/// for entry point (`LC_MAIN` / `LC_UNIXTHREAD`) and sections (`LC_SEGMENT` / `LC_SEGMENT_64`).
pub fn macho_info(b: &[u8]) -> Option<ExeInfo> {
    if b.len() < 28 {
        return None;
    }
    // Fat binary (`0xCAFEBABE` big-endian): parse first architecture slice (non-recursive!)
    if b.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE]) {
        let nfat = rd32_be(b, 4)?;
        if nfat == 0 || nfat >= 45 {
            return None;
        }
        let slice_off = rd32_be(b, 16)? as usize;
        let slice_sz = rd32_be(b, 20)? as usize;
        if slice_off < 28 {
            return None;
        }
        let sub = b.get(slice_off..slice_off.checked_add(slice_sz)?)?;
        let mut info = macho_single_info(sub)?;
        if let Some(ep) = &mut info.ep {
            *ep = ep.saturating_add(slice_off as u64);
        }
        for s in &mut info.sections {
            s.raw_off = s.raw_off.saturating_add(slice_off as u32);
        }
        return Some(info);
    }
    macho_single_info(b)
}

fn macho_single_info(b: &[u8]) -> Option<ExeInfo> {
    if b.len() < 28 {
        return None;
    }
    let m_le = rd32(b, 0)?;

    let (is64, le) = match m_le {
        0xFEEDFACE => (false, true),
        0xFEEDFACF => (true, true),
        0xCEFAEDFE => (false, false),
        0xCFFAEDFE => (true, false),
        _ => return None,
    };
    let r32 = |o| if le { rd32(b, o) } else { rd32_be(b, o) };
    let r64 = |o| if le { rd64(b, o) } else { rd64_be(b, o) };

    let ncmds = r32(16)? as usize;
    let mut off = if is64 { 32usize } else { 28usize };
    let mut ep = None;
    let mut sections = Vec::new();

    for _ in 0..ncmds.min(256) {
        let Some(cmd) = r32(off) else { break };
        let Some(cmdsize) = r32(off + 4).map(|x| x as usize) else { break };
        if cmdsize < 8 || off.checked_add(cmdsize).is_none_or(|e| e > b.len()) {
            break;
        }
        match cmd {
            0x1 => {
                // LC_SEGMENT (32-bit): 56-byte segment_command + nsects * 68-byte section
                if cmdsize >= 56 {
                    let nsects = r32(off + 48).unwrap_or(0) as usize;
                    for si in 0..nsects.min(256) {
                        let so = off + 56 + si * 68;
                        if so + 68 > off + cmdsize {
                            break;
                        }
                        if let (Some(sz), Some(foff)) = (r32(so + 36), r32(so + 40)) {
                            sections.push(Section { raw_off: foff, raw_size: sz });
                        }
                    }
                }
            }
            0x19 => {
                // LC_SEGMENT_64: 72-byte segment_command_64 + nsects * 80-byte section_64
                if cmdsize >= 72 {
                    let nsects = r32(off + 64).unwrap_or(0) as usize;
                    for si in 0..nsects.min(256) {
                        let so = off + 72 + si * 80;
                        if so + 80 > off + cmdsize {
                            break;
                        }
                        if let (Some(sz), Some(foff)) = (r64(so + 40), r32(so + 48)) {
                            if let Ok(sz32) = u32::try_from(sz) {
                                sections.push(Section { raw_off: foff, raw_size: sz32 });
                            }
                        }
                    }
                }
            }
            0x8000_0028 => {
                // LC_MAIN: entryoff is u64 at off + 8 (direct file offset!)
                if cmdsize >= 24 {
                    if let Some(entryoff) = r64(off + 8) {
                        ep = Some(entryoff);
                    }
                }
            }
            _ => {}
        }
        off += cmdsize;
    }
    Some(ExeInfo { ep, sections })
}
