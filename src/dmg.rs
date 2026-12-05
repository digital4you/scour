//! Apple disk images (UDIF, `.dmg`), unpacked the way ClamAV does it (observed with
//! `clamscan --debug --leave-temps` on real and constructed images):
//! - an image is recognised by `koly` at the start of the last 512 bytes (the UDIF trailer),
//!   whatever the file starts with; the trailer gives the offset and length of an XML property list;
//! - the property list is scanned as a file of its own;
//! - every `<data>` element of the array under the key `blkx` is a base64 `mish` block table
//!   (one whose chunk count does not fit is skipped); the list is read like a stream, so a
//!   well-formedness error drops the tables not yet confirmed by the next `<data>` start tag
//!   (see `blkx_tables`); each table
//!   gives one partition: its chunks, sorted by first sector, are decoded one after the other and
//!   concatenated (sector numbers are not used to place them, gaps are not filled);
//! - chunk types: zero fill (0) and free space (2) give `sectors × 512` zero bytes, raw (1) the
//!   bytes at the chunk's offset (an absolute file offset, the trailer's data fork offset and the
//!   table's data offset are not added), and zlib (0x80000005), bzip2 (0x80000006) and ADC
//!   (0x80000004) data decompress to at most `sectors × 512` bytes; every other type (LZFSE
//!   0x80000007, LZMA 0x80000008, comments, the terminator) is left out;
//! - a table without a raw, zlib, bzip2 or ADC chunk gives no partition; a table whose declared
//!   size (`sectors × 512`) exceeds the limits is skipped;
//! - a chunk outside the file, corrupt compressed data or output beyond the declared size ends the
//!   whole image (no further partitions); a compressed chunk whose input ends early keeps what was
//!   decoded (bzip2: only whole 8 KiB pieces).
//!
//! What is done with a partition (HFS+ volumes, raw scan) is up to the caller (see `crate::hfs`).

use std::io::Read;

const TRAILER: usize = 512;
const SECTOR: u64 = 512;

const CHUNK_ZERO: u32 = 0;
const CHUNK_RAW: u32 = 1;
const CHUNK_FREE: u32 = 2;
const CHUNK_ADC: u32 = 0x8000_0004;
const CHUNK_ZLIB: u32 = 0x8000_0005;
const CHUNK_BZIP2: u32 = 0x8000_0006;

/// Whether `data` ends with a UDIF trailer.
pub fn is_dmg(data: &[u8]) -> bool {
    data.len() >= TRAILER && data[data.len() - TRAILER..].starts_with(b"koly")
}

/// What `visit_dmg` hands to its visitor.
pub(crate) enum Item<'a> {
    /// the XML property list
    Xml(&'a [u8]),
    /// before decoding a partition: its declared size; the visitor answers whether it fits the limits
    Fits(u64),
    /// a decoded partition
    Partition(&'a [u8]),
}

/// Why a partition was not decoded.
enum Stop {
    /// over `max_part`: skip this partition
    Limit,
    /// corrupt image: no further partitions
    Abort,
}

fn be32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn be64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8).map_or(0, |s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}

/// The property list of an image, if the trailer's offset and length lie inside the file.
fn plist(data: &[u8]) -> Option<&[u8]> {
    if !is_dmg(data) {
        return None;
    }
    let k = &data[data.len() - TRAILER..];
    let (off, len) = (be64(k, 216), be64(k, 224));
    let end = off.checked_add(len)?;
    if len == 0 || end > data.len() as u64 {
        return None;
    }
    Some(&data[off as usize..end as usize])
}

fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    memchr::memmem::find(hay.get(from..)?, needle).map(|p| p + from)
}

/// The base64 contents of the `<data>` elements of the dictionaries in the array that follows
/// `<key>blkx</key>` in the second-level dictionary (plist / dict / dict / array / dict / data),
/// as far as a streaming XML reader gets: the document is checked for well-formedness (tag
/// syntax and nesting, not entities) and a table counts only once the next `<data>` start tag
/// after it, or the end of a complete document, has been reached without an error.
fn blkx_tables(xml: &[u8]) -> Vec<&[u8]> {
    const PATH: [&[u8]; 5] = [b"plist", b"dict", b"dict", b"array", b"dict"];
    let mut done = Vec::new();
    let mut pending = Vec::new();
    let mut stack: Vec<&[u8]> = Vec::new();
    let (mut key, mut key_at, mut text_from) = (&b""[..], 0usize, 0usize);
    let mut blkx_at: Option<usize> = None;
    let mut data_from: Option<usize> = None;
    let mut pos = 0;
    while let Some(lt) = memchr::memchr(b'<', &xml[pos..]).map(|p| p + pos) {
        let rest = &xml[lt + 1..];
        let close = |pat: &[u8]| find(xml, pat, lt + 1).map(|e| e + pat.len());
        let end = if rest.starts_with(b"?") {
            close(b"?>")
        } else if rest.starts_with(b"!--") {
            close(b"-->")
        } else if rest.starts_with(b"![CDATA[") {
            close(b"]]>")
        } else if rest.starts_with(b"!") {
            close(b">")
        } else if let Some(name) = rest.strip_prefix(b"/") {
            let Some(gt) = memchr::memchr(b'>', name) else { return done };
            let name = name[..gt].trim_ascii_end();
            if stack.pop() != Some(name) {
                return done;
            }
            if stack.len() == key_at && name == b"key" {
                key = xml[text_from..lt].trim_ascii();
            } else if stack.len() == 5 && name == b"data" {
                if let Some(from) = data_from.take() {
                    pending.push(&xml[from..lt]);
                }
            } else if blkx_at == Some(stack.len()) {
                blkx_at = None;
            }
            Some(lt + 2 + gt + 1)
        } else {
            let n = rest.iter().position(|&b| b.is_ascii_whitespace() || b == b'/' || b == b'>').unwrap_or(rest.len());
            if n == 0 || !(rest[0].is_ascii_alphabetic() || rest[0] == b'_' || rest[0] == b':' || rest[0] >= 0x80) {
                return done;
            }
            let name = &rest[..n];
            let mut quote = None;
            let Some(gt) = rest[n..].iter().position(|&b| {
                match quote {
                    Some(q) if b == q => quote = None,
                    Some(_) => {}
                    None if b == b'"' || b == b'\'' => quote = Some(b),
                    None => return b == b'>',
                }
                false
            }) else {
                return done;
            };
            let end = lt + 1 + n + gt + 1;
            if name == b"data" {
                done.append(&mut pending);
            }
            if xml[end - 2] != b'/' {
                if name == b"key" {
                    (key_at, text_from) = (stack.len(), end);
                } else if name == b"array" && stack == PATH[..3] && key == b"blkx" && key_at == 3 {
                    blkx_at = Some(3);
                } else if name == b"data" && blkx_at.is_some() && stack == PATH {
                    data_from = Some(end);
                }
                stack.push(name);
            }
            Some(end)
        };
        let Some(end) = end else { return done };
        pos = end;
    }
    if stack.is_empty() {
        done.append(&mut pending);
    }
    done
}

/// One chunk of a block table: type, first sector, sectors, file offset, length.
type Chunk = (u32, u64, u64, u64, u64);

fn chunks(mish: &[u8]) -> Option<(u64, Vec<Chunk>)> {
    if mish.len() < 204 || &mish[..4] != b"mish" {
        return None;
    }
    let n = be32(mish, 200) as usize;
    if n > (mish.len() - 204) / 40 {
        return None;
    }
    let mut v: Vec<Chunk> = (0..n)
        .map(|i| {
            let c = 204 + 40 * i;
            (be32(mish, c), be64(mish, c + 8), be64(mish, c + 16), be64(mish, c + 24), be64(mish, c + 32))
        })
        .collect();
    v.sort_by_key(|c| c.1);
    Some((be64(mish, 16), v))
}

/// zlib data into `out`: at most `expected` bytes, partial output kept if the input ends early.
fn inflate(src: &[u8], expected: u64, max: usize, out: &mut Vec<u8>) -> Result<(), Stop> {
    let mut d = flate2::Decompress::new(true);
    let start = out.len();
    let mut buf = [0u8; 32 << 10];
    loop {
        let (i0, o0) = (d.total_in(), d.total_out());
        let st = d.decompress(&src[i0 as usize..], &mut buf, flate2::FlushDecompress::None).map_err(|_| Stop::Abort)?;
        let n = (d.total_out() - o0) as usize;
        if (out.len() - start + n) as u64 > expected {
            return Err(Stop::Abort);
        }
        if out.len() + n > max {
            return Err(Stop::Limit);
        }
        out.extend_from_slice(&buf[..n]);
        if st == flate2::Status::StreamEnd || (n == 0 && d.total_in() == i0) {
            return Ok(());
        }
    }
}

/// bzip2 data into `out`: at most `expected` bytes; if the input ends early, the whole 8 KiB
/// pieces decoded so far.
fn bunzip(src: &[u8], expected: u64, max: usize, out: &mut Vec<u8>) -> Result<(), Stop> {
    let mut r = crate::unpack::Bz2Reader::new(src);
    let start = out.len();
    let mut buf = [0u8; 8 << 10];
    loop {
        let mut n = 0;
        let mut failed = false;
        while n < buf.len() {
            match r.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            return if r.input_exhausted() { Ok(()) } else { Err(Stop::Abort) };
        }
        if (out.len() - start + n) as u64 > expected {
            return Err(Stop::Abort);
        }
        if out.len() + n > max {
            return Err(Stop::Limit);
        }
        out.extend_from_slice(&buf[..n]);
        if n < buf.len() {
            return Ok(());
        }
    }
}

/// Apple Data Compression: a byte with the high bit set starts `(b & 0x7f) + 1` literal bytes;
/// `01LLLLLL OOOOOOOO OOOOOOOO` copies `L + 4` bytes from `O + 1` back, `0LLLLLOO OOOOOOOO`
/// copies `L + 3` bytes from `O + 1` back (within this chunk's output). At most `expected`
/// bytes; partial output kept if the input ends early.
fn adc(src: &[u8], expected: u64, max: usize, out: &mut Vec<u8>) -> Result<(), Stop> {
    let start = out.len();
    let mut i = 0;
    while i < src.len() {
        let b = src[i];
        let (n, back) = if b & 0x80 != 0 {
            let n = usize::from(b & 0x7f) + 1;
            let lit = &src[i + 1..(i + 1 + n).min(src.len())];
            if (out.len() - start + lit.len()) as u64 > expected {
                return Err(Stop::Abort);
            }
            if out.len() + lit.len() > max {
                return Err(Stop::Limit);
            }
            out.extend_from_slice(lit);
            i += 1 + n;
            continue;
        } else if b & 0x40 != 0 {
            let (Some(&h), Some(&l)) = (src.get(i + 1), src.get(i + 2)) else { break };
            i += 3;
            (usize::from(b & 0x3f) + 4, (usize::from(h) << 8 | usize::from(l)) + 1)
        } else {
            let Some(&l) = src.get(i + 1) else { break };
            i += 2;
            (usize::from((b >> 2) & 0x0f) + 3, (usize::from(b & 3) << 8 | usize::from(l)) + 1)
        };
        if back > out.len() - start || (out.len() - start + n) as u64 > expected {
            return Err(Stop::Abort);
        }
        if out.len() + n > max {
            return Err(Stop::Limit);
        }
        for _ in 0..n {
            out.push(out[out.len() - back]);
        }
    }
    Ok(())
}

/// Decode one partition (at most `max` bytes); `Ok(None)` when it has no data chunk.
fn partition(data: &[u8], chunks: &[Chunk], max: usize) -> Result<Option<Vec<u8>>, Stop> {
    if !chunks.iter().any(|c| matches!(c.0, CHUNK_RAW | CHUNK_ADC | CHUNK_ZLIB | CHUNK_BZIP2)) {
        return Ok(None);
    }
    let mut out = Vec::new();
    for &(kind, _, sectors, off, len) in chunks {
        let expected = sectors.saturating_mul(SECTOR);
        let src = || {
            let end = off.checked_add(len).filter(|&e| e <= data.len() as u64).ok_or(Stop::Abort)?;
            Ok::<_, Stop>(&data[off as usize..end as usize])
        };
        match kind {
            CHUNK_ZERO | CHUNK_FREE => {
                if (out.len() as u64).saturating_add(expected) > max as u64 {
                    return Err(Stop::Limit);
                }
                out.resize(out.len() + expected as usize, 0);
            }
            CHUNK_RAW => {
                let s = src()?;
                if out.len() + s.len() > max {
                    return Err(Stop::Limit);
                }
                out.extend_from_slice(s);
            }
            CHUNK_ZLIB => inflate(src()?, expected, max, &mut out)?,
            CHUNK_BZIP2 => bunzip(src()?, expected, max, &mut out)?,
            CHUNK_ADC => adc(src()?, expected, max, &mut out)?,
            _ => {}
        }
    }
    Ok((!out.is_empty()).then_some(out))
}

/// Walk an image: the property list, then each partition that fits (`max_part` bytes at most,
/// `max_total` for all partitions together, and `Item::Fits` answered true). The visitor returns
/// false to stop.
pub(crate) fn visit_dmg(data: &[u8], max_part: usize, max_total: usize, visit: &mut dyn FnMut(Item<'_>) -> bool) {
    let Some(xml) = plist(data) else { return };
    if !visit(Item::Xml(xml)) {
        return;
    }
    let mut left = max_total;
    for b64 in blkx_tables(xml) {
        let mish = crate::mime::decode_base64(b64, 1 << 20);
        let Some((sectors, chunks)) = chunks(&mish) else { continue };
        let declared = sectors.saturating_mul(SECTOR);
        if declared > max_part.min(left) as u64 || !visit(Item::Fits(declared)) {
            continue;
        }
        match partition(data, &chunks, max_part.min(left)) {
            Ok(Some(p)) => {
                left = left.saturating_sub(p.len());
                if !visit(Item::Partition(&p)) {
                    return;
                }
            }
            Ok(None) | Err(Stop::Limit) => {}
            Err(Stop::Abort) => return,
        }
    }
}

/// The objects of an image (the property list, the partitions, and the files of HFS+ volumes
/// in them), for standalone use and fuzzing.
pub fn extract_dmg(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut total = 0usize;
    visit_dmg(data, max_one, max_total, &mut |item| {
        match item {
            Item::Xml(x) => out.push(x.to_vec()),
            Item::Fits(n) => return (total as u64).saturating_add(n) <= max_total as u64,
            Item::Partition(p) => {
                total += p.len();
                for f in crate::hfs::extract_hfsplus(p, max_one, max_total.saturating_sub(total), max_files.saturating_sub(out.len())) {
                    total += f.len();
                    out.push(f);
                }
                out.push(p.to_vec());
            }
        }
        out.len() < max_files && total < max_total
    });
    out
}
