//! The text ClamAV 1.5.4 writes for a VBA project and scans as an object of its own.
//!
//! For the storage of an OLE2 file that holds a `dir` stream ([MS-OVBA] 2.3.4.2) the reference scanner
//! writes one text: a fixed header, one `REM` line per record of the project information, then per
//! module its records and its source code. With more than one such storage (a project in an embedded
//! object under `ObjectPool`, say) it writes a text for only one of them; which one was not determined,
//! so a text is made here for each. That text is scanned as an object of its own inside the OLE2
//! file (container `CL_TYPE_MSOLE2`, also when the OLE2 file is the `vbaProject.bin` of an OOXML
//! document): whole-file hashes, `FileSize`, offsets and Target 0 signatures apply, no other target,
//! and no text normalisation. Everything below describes behaviour observed with the reference tool:
//!
//! * Project records are read in any order; each one is written when it is met, missing ones are left
//!   out, unknown ones (references, constants, compatibility version) are skipped. The first
//!   `MODULENAME` starts the modules; from there every module record is required in the order of the
//!   specification (`MODULEREADONLY` and `MODULEPRIVATE` optional). A missing or misplaced module
//!   record, an empty project name or an odd-sized UTF-16 string abandons the text: it is not scanned.
//! * The text is scanned only when the OLE2 file has a stream named `_VBA_PROJECT`, `WordDocument` or
//!   `PowerPoint Document`, and only when `dir` decompresses.
//! * Project lines end with a newline; module lines start with one, and each module starts with one
//!   more. The source follows a line of 50 `#`, without a newline of its own.
//! * Strings are converted from the project code page (`PROJECTCODEPAGE`, 1252 until one is read) or
//!   from UTF-16LE to UTF-8; a string that does not convert is written as `<error decoding string>`.
//! * The module stream is looked up by `MODULESTREAMNAMEUNICODE`, ignoring ASCII case. A missing
//!   stream, an offset past its end or source that does not decompress adds nothing; source that does
//!   not convert from the code page is replaced by `\n<Error decoding module data>\n`.
//! * The source is then normalised: outside double-quoted strings ASCII letters are lowercased and runs
//!   of spaces and tabs become one space (CR and LF neither end nor start a run); inside strings
//!   (a `"` toggles, across lines) only tabs become spaces.
//! * Decompression ([MS-OVBA] 2.4.1) differs from the specification: the signature byte and the chunk
//!   flag are not checked (every chunk is decoded as compressed), and the module (or the whole text,
//!   for `dir`) is dropped when the data ends right after a chunk of 4096 decompressed bytes. When such
//!   a chunk ends with a complete group of eight tokens and more data follows, the reference loses
//!   that chunk and decodes the rest misaligned; only the output before that chunk is kept here.

use crate::ole2::OleStream;

const HEADER: &[u8] = b"REM VBA project extracted from Microsoft Office document\n\n";
const ERROR_STRING: &[u8] = b"<error decoding string>";
const ERROR_MODULE: &[u8] = b"\n<Error decoding module data>\n";
const CHUNK: usize = 4096;

/// The texts of the VBA projects among `streams` (one per storage holding a `dir` stream), each cut
/// at `max_out` bytes.
pub fn project_texts(streams: &[OleStream], max_out: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let marked = streams.iter().any(|s| {
        s.storage != u32::MAX && ["_VBA_PROJECT", "WordDocument", "PowerPoint Document"].iter().any(|m| s.name.eq_ignore_ascii_case(m))
    });
    if !marked {
        return out;
    }
    for dir in streams.iter().filter(|s| s.storage != u32::MAX && s.name.eq_ignore_ascii_case("dir")) {
        let module = |name: &[u8]| {
            streams
                .iter()
                .find(|s| s.storage == dir.storage && s.name.as_bytes().eq_ignore_ascii_case(name))
                .map(|s| s.data.as_slice())
        };
        if let Some(text) = project_text(&dir.data, module, max_out) {
            out.push(text);
        }
    }
    out
}

/// The text for one project from its compressed `dir` stream; `module` returns the module stream with
/// the given (UTF-8) name. None when `dir` does not decompress or the text is abandoned.
pub fn project_text<'a>(dir: &[u8], module: impl Fn(&[u8]) -> Option<&'a [u8]>, max_out: usize) -> Option<Vec<u8>> {
    let dir = decompress(dir, max_out)?;
    let mut w = Writer { out: HEADER.to_vec(), max: max_out, codepage: 1252 };
    let mut r = Records { data: &dir, pos: 0 };
    project(&mut w, &mut r, &module)?;
    w.out.truncate(max_out);
    Some(w.out)
}

struct Writer {
    out: Vec<u8>,
    max: usize,
    codepage: u16,
}

impl Writer {
    fn full(&self) -> bool {
        self.out.len() >= self.max
    }
    fn put(&mut self, parts: &[&[u8]]) {
        for p in parts {
            self.out.extend_from_slice(p);
        }
    }
    fn text(&self, raw: &[u8]) -> Option<Vec<u8>> {
        decode(self.codepage, raw)
    }
}

struct Records<'d> {
    data: &'d [u8],
    pos: usize,
}

impl<'d> Records<'d> {
    /// The next record (id, payload); PROJECTVERSION carries 6 bytes after its 4-byte reserved size.
    fn next(&mut self) -> Option<(u16, &'d [u8])> {
        let d = self.data;
        let id = u16::from_le_bytes(d.get(self.pos..self.pos + 2)?.try_into().ok()?);
        let size = u32::from_le_bytes(d.get(self.pos + 2..self.pos + 6)?.try_into().ok()?) as usize;
        let (start, len) = if id == 0x09 { (self.pos + 6, 6) } else { (self.pos + 6, size) };
        let payload = d.get(start..start.checked_add(len)?)?;
        self.pos = start + len;
        Some((id, payload))
    }
    fn peek(&self) -> Option<u16> {
        Some(u16::from_le_bytes(self.data.get(self.pos..self.pos + 2)?.try_into().ok()?))
    }
    /// The next record if it has this id.
    fn expect(&mut self, id: u16) -> Option<&'d [u8]> {
        if self.peek()? != id {
            return None;
        }
        self.next().map(|(_, p)| p)
    }
}

fn u32_at(p: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(p.get(..4)?.try_into().ok()?))
}
fn u16_at(p: &[u8]) -> Option<u16> {
    Some(u16::from_le_bytes(p.get(..2)?.try_into().ok()?))
}

fn utf16(raw: &[u8]) -> Option<Vec<u8>> {
    let units = raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    let s: Result<String, _> = char::decode_utf16(units).collect();
    s.ok().map(String::into_bytes)
}

/// Project information records, then the modules; None when the text is abandoned.
fn project<'a>(w: &mut Writer, r: &mut Records, module: &impl Fn(&[u8]) -> Option<&'a [u8]>) -> Option<()> {
    loop {
        match r.peek() {
            Some(0x19) => break,
            Some(0x10) | None => return Some(()),
            _ if w.full() => return Some(()),
            _ => {}
        }
        let Some((id, p)) = r.next() else { return Some(()) };
        match id {
            0x01 => {
                let kind = u32_at(p)?;
                let name = match kind {
                    0 => "Windows 16 bit".to_string(),
                    1 => "Windows 32 bit".to_string(),
                    2 => "Macintosh".to_string(),
                    3 => "Windows 64 bit".to_string(),
                    k => format!("Unknown (0x{k:x})"),
                };
                w.put(&[b"REM PROJECTSYSKIND: ", name.as_bytes(), b"\n"]);
            }
            0x02 => w.put(&[format!("REM PROJECTLCID: 0x{:08x}\n", u32_at(p)?).as_bytes()]),
            0x14 => w.put(&[format!("REM PROJECTLCIDINVOKE: 0x{:08x}\n", u32_at(p)?).as_bytes()]),
            0x03 => {
                w.codepage = u16_at(p)?;
                w.put(&[format!("REM PROJECTCODEPAGE: 0x{:04x}\n", w.codepage).as_bytes()]);
            }
            0x04 => {
                if p.is_empty() {
                    return None;
                }
                let s = w.text(p);
                w.put(&[b"REM PROJECTNAME: ", s.as_deref().unwrap_or(ERROR_STRING), b"\n"]);
            }
            0x05 => {
                let s = w.text(p);
                w.put(&[b"REM PROJECTDOCSTRING: ", s.as_deref().unwrap_or(ERROR_STRING), b"\n"]);
            }
            0x40 => {
                if !p.len().is_multiple_of(2) {
                    return None;
                }
                let s = utf16(p);
                w.put(&[b"REM PROJECTDOCSTRINGUNICODE: ", s.as_deref().unwrap_or(ERROR_STRING), b"\n"]);
            }
            0x06 => {
                let s = w.text(p);
                w.put(&[b"REM PROJECTHELPFILEPATH: ", s.as_deref().unwrap_or(ERROR_STRING), b"\n"]);
                match r.expect(0x3D) {
                    Some(p2) => {
                        if p2.len() != p.len() {
                            w.put(&[b"REM WARNING: PROJECTHELPFILEPATH and PROJECTHELPFILEPATH2 record sizes differ\n"]);
                        } else if p2 != p {
                            w.put(&[b"REM WARNING: PROJECTHELPFILEPATH and PROJECTHELPFILEPATH2 contents differ\n"]);
                        }
                        let s2 = if p2.len().is_multiple_of(2) { utf16(p2) } else { None };
                        w.put(&[b"REM PROJECTHELPFILEPATH2: ", s2.as_deref().unwrap_or(ERROR_STRING), b"\n"]);
                    }
                    None => w.put(&[b"REM WARNING: PROJECTHELPFILEPATH is not followed by PROJECTHELPFILEPATH2\n"]),
                }
            }
            0x07 => w.put(&[format!("REM PROJECTHELPCONTEXT: 0x{:04x}\n", u32_at(p)?).as_bytes()]),
            0x08 => w.put(&[format!("REM PROJECTLIBFLAGS: 0x{:04x}\n", u32_at(p)?).as_bytes()]),
            0x09 => {
                let major = u32_at(p)?;
                let minor = u16_at(&p[4..])?;
                w.put(&[format!("REM PROJECTVERSION: {major}.{minor}\n").as_bytes()]);
            }
            0x0F => w.put(&[format!("REM PROJECTMODULES: {}\n", u16_at(p)?).as_bytes()]),
            0x13 => w.put(&[format!("REM PROJECTCOOKIE: 0x{:04x}\n", u16_at(p)?).as_bytes()]),
            _ => {}
        }
    }
    while r.peek() == Some(0x19) && !w.full() {
        module_record(w, r, module)?;
    }
    Some(())
}

/// A pair of an MBCS string record and its UTF-16 twin; the warning when both convert and differ.
fn string_pair(w: &mut Writer, r: &mut Records, ids: (u16, u16), label: &str) -> Option<()> {
    let p = r.expect(ids.0)?;
    let s = w.text(p);
    w.put(&[b"\nREM ", label.as_bytes(), b": ", s.as_deref().unwrap_or(ERROR_STRING)]);
    let pu = r.expect(ids.1)?;
    if !pu.len().is_multiple_of(2) {
        return None;
    }
    let su = utf16(pu);
    w.put(&[b"\nREM ", label.as_bytes(), b"UNICODE: ", su.as_deref().unwrap_or(ERROR_STRING)]);
    if s.is_some() && su.is_some() && s != su {
        w.put(&[format!("\nREM WARNING: {label} and {label}UNICODE differ").as_bytes()]);
    }
    Some(())
}

fn module_record<'a>(w: &mut Writer, r: &mut Records, module: &impl Fn(&[u8]) -> Option<&'a [u8]>) -> Option<()> {
    w.put(&[b"\n"]);
    string_pair(w, r, (0x19, 0x47), "MODULENAME")?;
    let stream_name = {
        let p = r.expect(0x1A)?;
        let s = w.text(p);
        w.put(&[b"\nREM MODULESTREAMNAME: ", s.as_deref().unwrap_or(ERROR_STRING)]);
        let pu = r.expect(0x32)?;
        if !pu.len().is_multiple_of(2) {
            return None;
        }
        let su = utf16(pu);
        w.put(&[b"\nREM MODULESTREAMNAMEUNICODE: ", su.as_deref().unwrap_or(ERROR_STRING)]);
        if s.is_some() && su.is_some() && s != su {
            w.put(&[b"\nREM WARNING: MODULESTREAMNAME and MODULESTREAMNAMEUNICODE differ"]);
        }
        su
    };
    string_pair(w, r, (0x1C, 0x48), "MODULEDOCSTRING")?;
    let offset = u32_at(r.expect(0x31)?)?;
    w.put(&[format!("\nREM MODULEOFFSET: 0x{offset:08x}").as_bytes()]);
    w.put(&[format!("\nREM MODULEHELPCONTEXT: 0x{:08x}", u32_at(r.expect(0x1E)?)?).as_bytes()]);
    w.put(&[format!("\nREM MODULECOOKIE: 0x{:04x}", u16_at(r.expect(0x2C)?)?).as_bytes()]);
    match r.next()? {
        (0x21, _) => w.put(&[b"\nREM MODULETYPE: Procedural"]),
        (0x22, _) => w.put(&[b"\nREM MODULETYPE: Class"]),
        _ => return None,
    }
    if r.expect(0x25).is_some() {
        w.put(&[b"\nREM MODULEREADONLY"]);
    }
    if r.expect(0x28).is_some() {
        w.put(&[b"\nREM MODULEPRIVATE"]);
    }
    r.expect(0x2B)?;
    w.put(&[b"\nREM ##################################################\n"]);
    let room = w.max.saturating_sub(w.out.len());
    let source = stream_name
        .and_then(|n| module(&n))
        .and_then(|s| s.get(offset as usize..))
        .filter(|s| !s.is_empty())
        .and_then(|s| decompress(s, room));
    if let Some(src) = source {
        match decode(w.codepage, &src) {
            Some(text) => normalise(&text, &mut w.out),
            None => w.put(&[ERROR_MODULE]),
        }
    }
    Some(())
}

/// Lowercase ASCII and squeeze spaces and tabs outside strings; tabs become spaces inside them.
fn normalise(src: &[u8], out: &mut Vec<u8>) {
    out.reserve(src.len());
    let (mut in_string, mut space) = (false, false);
    for &c in src {
        match c {
            b'"' => {
                in_string = !in_string;
                space = false;
                out.push(c);
            }
            b'\t' if in_string => out.push(b' '),
            _ if in_string => out.push(c),
            b' ' | b'\t' => {
                if !space {
                    out.push(b' ');
                }
                space = true;
            }
            b'\r' | b'\n' => out.push(c),
            _ => {
                space = false;
                out.push(c.to_ascii_lowercase());
            }
        }
    }
}

/// [MS-OVBA] 2.4.1 decompression with the reference's deviations (see the module comment); None when
/// it fails. At most `max_out` bytes.
fn decompress(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len().saturating_mul(2).min(max_out).min(1 << 20));
    let mut pos = 1usize;
    let mut full_last = false;
    while pos + 2 <= input.len() {
        if out.len() >= max_out {
            return Some(out);
        }
        let hdr = u16::from_le_bytes([input[pos], input[pos + 1]]);
        let end = pos + 2 + (hdr & 0x0FFF) as usize + 1;
        if end > input.len() {
            return None;
        }
        pos += 2;
        let start = out.len();
        let mut complete_group = false;
        while pos < end {
            let flags = input[pos];
            pos += 1;
            complete_group = false;
            for bit in 0..8 {
                if pos >= end {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    out.push(input[pos]);
                    pos += 1;
                } else {
                    if pos + 2 > end {
                        return None;
                    }
                    let token = u16::from_le_bytes([input[pos], input[pos + 1]]);
                    pos += 2;
                    let diff = out.len() - start;
                    let bits = (usize::BITS - diff.saturating_sub(1).leading_zeros()).max(4);
                    let len = (token & (0xFFFF >> bits)) as usize + 3;
                    let off = (token >> (16 - bits)) as usize + 1;
                    if off > diff || diff + len > CHUNK {
                        return None;
                    }
                    for _ in 0..len {
                        out.push(out[out.len() - off]);
                    }
                }
                if out.len() - start > CHUNK {
                    return None;
                }
                complete_group = bit == 7;
            }
        }
        full_last = out.len() - start == CHUNK;
        if full_last && complete_group && pos + 2 <= input.len() {
            out.truncate(start.min(max_out));
            return Some(out);
        }
    }
    if full_last {
        return None;
    }
    out.truncate(max_out);
    Some(out)
}

/// Text in code page `cp` as UTF-8; None where the reference's conversion fails.
fn decode(cp: u16, raw: &[u8]) -> Option<Vec<u8>> {
    crate::vbaproject_cp::decode(cp, raw)
}
