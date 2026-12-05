//! Pure-Rust executable unpackers:
//! - UPX (PE32/PE64 + ELF): NRV2B, NRV2D, NRV2E, LZMA + x86 E8/E9 unfilter + PE rebuild
//! - NSIS (Nullsoft Scriptable Install System): solid & non-solid LZMA, Deflate, and BZip2
//! - BZip2: every block of every concatenated stream (standalone `.bz2`, ZIP method 12, NSIS, MIME)
//!
//! All parsers use checked arithmetic and strict output/file caps with zero C dependencies.

use flate2::read::DeflateDecoder;
use std::io::{Cursor, Read, Write};

const MAX_NSIS_BLOCKS: usize = 512;

/// Bounded writer that rejects decompression bombs cleanly.
struct CapWriter {
    buf: Vec<u8>,
    cap: usize,
    overflowed: bool,
}

impl CapWriter {
    fn new(cap: usize) -> Self {
        Self { buf: Vec::with_capacity(cap.min(64 << 10)), cap, overflowed: false }
    }
}

impl Write for CapWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let rem = self.cap.saturating_sub(self.buf.len());
        if rem == 0 {
            self.overflowed = true;
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "cap exceeded"));
        }
        let take = data.len().min(rem);
        self.buf.extend_from_slice(&data[..take]);
        if take < data.len() {
            self.overflowed = true;
            return Err(std::io::Error::new(std::io::ErrorKind::WriteZero, "cap exceeded"));
        }
        Ok(take)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ============================================================================
// UPX Unpacker (NRV2B, NRV2D, NRV2E, LZMA + x86 unfilter + PE/ELF support)
// ============================================================================

struct BitReader32<'a> {
    src: &'a [u8],
    pos: usize,
    bb: u32,
    be: bool,
}

impl<'a> BitReader32<'a> {
    fn new(src: &'a [u8], be: bool) -> Self {
        Self { src, pos: 0, bb: 0, be }
    }
    #[inline]
    fn bit(&mut self) -> Option<u32> {
        let b = self.bb >> 31;
        self.bb <<= 1;
        if self.bb == 0 {
            if self.pos + 4 > self.src.len() {
                return None;
            }
            let bytes = [
                self.src[self.pos],
                self.src[self.pos + 1],
                self.src[self.pos + 2],
                self.src[self.pos + 3],
            ];
            let w = if self.be { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) };
            self.pos += 4;
            let top = w >> 31;
            self.bb = (w << 1) | 1;
            return Some(top);
        }
        Some(b)
    }
    #[inline]
    fn byte(&mut self) -> Option<u8> {
        let b = *self.src.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
}

/// Decompress UPX NRV2B (`method=2`), NRV2D (`method=5`), or NRV2E (`method=8`) with LE32 bit buffer.
pub fn decompress_nrv(src: &[u8], method: u8, max_out: usize) -> Option<Vec<u8>> {
    decompress_nrv_endian(src, method, false, max_out)
}

/// Decompress UPX NRV2B/2D/2E with configurable 32-bit word endianness (big-endian for MIPS/PPC/SPARC ELFs).
pub fn decompress_nrv_endian(src: &[u8], method: u8, be: bool, max_out: usize) -> Option<Vec<u8>> {
    let mut br = BitReader32::new(src, be);
    let mut dst: Vec<u8> = Vec::with_capacity(max_out.min(256 << 10));
    let mut last_m_off: u32 = 1;

    loop {
        while br.bit()? != 0 {
            if dst.len() >= max_out {
                return None;
            }
            dst.push(br.byte()?);
        }

        let mut m_off: u32 = 1;
        let mut m_len: u32;

        match method {
            2 => {
                // NRV2B
                loop {
                    m_off = m_off.checked_mul(2)?.checked_add(br.bit()?)?;
                    if m_off > 0x0200_0000 { return None; }
                    if br.bit()? != 0 { break; }
                }
                if m_off == 2 {
                    m_off = last_m_off;
                } else {
                    m_off = (m_off - 3).checked_mul(256)?.checked_add(br.byte()? as u32)?;
                    if m_off == u32::MAX {
                        break; // End of stream
                    }
                    m_off = m_off.checked_add(1)?;
                    last_m_off = m_off;
                }
                m_len = br.bit()?;
                m_len = m_len * 2 + br.bit()?;
                if m_len == 0 {
                    m_len = 1;
                    loop {
                        m_len = m_len.checked_mul(2)?.checked_add(br.bit()?)?;
                        if m_len > max_out as u32 { return None; }
                        if br.bit()? != 0 { break; }
                    }
                    m_len = m_len.checked_add(2)?;
                }
                if m_off > 0x0d00 {
                    m_len = m_len.checked_add(1)?;
                }
            }
            5 => {
                // NRV2D
                loop {
                    m_off = m_off.checked_mul(2)?.checked_add(br.bit()?)?;
                    if m_off > 0x0200_0000 { return None; }
                    if br.bit()? != 0 { break; }
                    m_off = (m_off - 1).checked_mul(2)?.checked_add(br.bit()?)?;
                }
                let t: u32;
                if m_off == 2 {
                    m_off = last_m_off;
                    t = br.bit()?;
                } else {
                    m_off = (m_off - 3).checked_mul(256)?.checked_add(br.byte()? as u32)?;
                    if m_off == u32::MAX {
                        break;
                    }
                    t = (m_off ^ 0xFFFF_FFFF) & 1;
                    m_off = (m_off >> 1).checked_add(1)?;
                    last_m_off = m_off;
                }
                m_len = t;
                m_len = m_len * 2 + br.bit()?;
                if m_len == 0 {
                    m_len = 1;
                    loop {
                        m_len = m_len.checked_mul(2)?.checked_add(br.bit()?)?;
                        if m_len > max_out as u32 { return None; }
                        if br.bit()? != 0 { break; }
                    }
                    m_len = m_len.checked_add(2)?;
                }
                if m_off > 0x0500 {
                    m_len = m_len.checked_add(1)?;
                }
            }
            8 => {
                // NRV2E
                loop {
                    m_off = m_off.checked_mul(2)?.checked_add(br.bit()?)?;
                    if m_off > 0x0200_0000 { return None; }
                    if br.bit()? != 0 { break; }
                    m_off = (m_off - 1).checked_mul(2)?.checked_add(br.bit()?)?;
                }
                if m_off == 2 {
                    m_off = last_m_off;
                    m_len = br.bit()?;
                } else {
                    m_off = (m_off - 3).checked_mul(256)?.checked_add(br.byte()? as u32)?;
                    if m_off == u32::MAX {
                        break;
                    }
                    m_len = (m_off ^ 0xFFFF_FFFF) & 1;
                    m_off = (m_off >> 1).checked_add(1)?;
                    last_m_off = m_off;
                }
                if m_len != 0 {
                    m_len = 1 + br.bit()?;
                } else if br.bit()? != 0 {
                    m_len = 3 + br.bit()?;
                } else {
                    m_len = 1;
                    loop {
                        m_len = m_len.checked_mul(2)?.checked_add(br.bit()?)?;
                        if m_len > max_out as u32 { return None; }
                        if br.bit()? != 0 { break; }
                    }
                    m_len = m_len.checked_add(3)?;
                }
                if m_off > 0x0500 {
                    m_len = m_len.checked_add(1)?;
                }
            }
            _ => return None,
        }

        let copy_len = (m_len as usize).checked_add(1)?;
        let off = m_off as usize;
        if off == 0 || off > dst.len() || dst.len().saturating_add(copy_len) > max_out {
            return None;
        }
        for _ in 0..copy_len {
            let b = dst[dst.len() - off];
            dst.push(b);
        }
    }

    if dst.is_empty() { None } else { Some(dst) }
}

/// Decompress UPX LZMA (`method=14`): UPX encodes a 2-byte header `(pos_bits/lit_pos/lit_ctx)`
/// before the raw LZMA1 stream (which already starts with the standard range-coder `0x00` byte).
fn decompress_upx_lzma(src: &[u8], expected_len: usize, max_out: usize) -> Option<Vec<u8>> {
    if src.len() < 4 || expected_len == 0 || expected_len > max_out {
        return None;
    }
    // UPX LZMA header: byte 0 = ((lc + lp) << 3) | pb, byte 1 = (lp << 4) | lc
    let b0 = src[0];
    let b1 = src[1];
    let pb = b0 & 7;
    let lc = b1 & 0x0f;
    let lp = (b1 >> 4) & 0x0f;
    if pb > 4 || lc > 8 || lp > 4 {
        return None;
    }
    let prop_byte = pb * 45 + lp * 9 + lc;
    let dict_sz: u32 = (expected_len as u32).clamp(4096, 8 << 20);
    let mut hdr = Vec::with_capacity(13 + src.len() - 2);
    hdr.push(prop_byte);
    hdr.extend_from_slice(&dict_sz.to_le_bytes());
    hdr.extend_from_slice(&(expected_len as u64).to_le_bytes());
    hdr.extend_from_slice(&src[2..]);
    let mut cw = CapWriter::new(max_out);
    let mut cur = Cursor::new(&hdr);
    let opts = lzma_rs::decompress::Options {
        unpacked_size: lzma_rs::decompress::UnpackedSize::ReadFromHeader,
        memlimit: Some(max_out.min(32 << 20)),
        allow_incomplete: true,
    };
    let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        lzma_rs::lzma_decompress_with_options(&mut cur, &mut cw, &opts).is_ok()
    }))
    .unwrap_or(false);
    if ok && !cw.buf.is_empty() {
        Some(cw.buf)
    } else {
        None
    }
}

/// Reverse UPX x86 E8/E9 call/jump address filtering (`filter` 0x16/0x24/0x26/0x46/0x49).
fn unfilter_x86(buf: &mut [u8], filter: u8, cto: u8) {
    if buf.len() < 5 {
        return;
    }
    let check_e9 = matches!(filter, 0x24 | 0x26 | 0x46 | 0x49);
    let use_cto = matches!(filter, 0x26 | 0x46 | 0x49);
    let be_addr = matches!(filter, 0x26 | 0x46 | 0x49);
    let mut i = 0usize;
    while i + 5 <= buf.len() {
        let op = buf[i];
        if op == 0xE8 || (check_e9 && op == 0xE9) {
            if !use_cto || buf[i + 1] == cto {
                let raw = if be_addr {
                    u32::from_be_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]) & 0x00FF_FFFF
                } else {
                    u32::from_le_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]])
                };
                let rel = raw.wrapping_sub(i as u32);
                buf[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
                i += 5;
                continue;
            }
        }
        i += 1;
    }
}

/// Reverse UPX architecture call/branch filters (x86, ARM LE/BE, ARM64, PowerPC BE).
fn unfilter_block(buf: &mut [u8], filter: u8, cto: u8) {
    match filter {
        0 => {}
        0x16 | 0x24 | 0x26 | 0x46 | 0x49 => unfilter_x86(buf, filter, cto),
        // ARM little-endian BL (0x50) and big-endian BL (0x51): 24-bit signed word offset
        0x50 | 0x51 => {
            let be = filter == 0x51;
            let mut i = 0usize;
            while i + 4 <= buf.len() {
                let w = if be {
                    u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]])
                } else {
                    u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]])
                };
                if (w & 0x0F00_0000) == 0x0B00_0000 {
                    let imm = (w & 0x00FF_FFFF).wrapping_sub((i >> 2) as u32) & 0x00FF_FFFF;
                    let nw = (w & 0xFF00_0000) | imm;
                    let bytes = if be { nw.to_be_bytes() } else { nw.to_le_bytes() };
                    buf[i..i + 4].copy_from_slice(&bytes);
                }
                i += 4;
            }
        }
        // ARM64 B/BL (0x52): 26-bit word offset
        0x52 => {
            let mut i = 0usize;
            while i + 4 <= buf.len() {
                let w = u32::from_le_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
                if (w & 0x7C00_0000) == 0x1400_0000 {
                    let imm = (w & 0x03FF_FFFF).wrapping_sub((i >> 2) as u32) & 0x03FF_FFFF;
                    let nw = (w & 0xFC00_0000) | imm;
                    buf[i..i + 4].copy_from_slice(&nw.to_le_bytes());
                }
                i += 4;
            }
        }
        // PowerPC32 big-endian BL (0xD0): 24-bit byte-aligned offset in bits 2..26
        0xD0 => {
            let mut i = 0usize;
            while i + 4 <= buf.len() {
                let w = u32::from_be_bytes([buf[i], buf[i + 1], buf[i + 2], buf[i + 3]]);
                if (w & 0xFC00_0003) == 0x4800_0001 {
                    let imm = (w & 0x03FF_FFFC).wrapping_sub(i as u32) & 0x03FF_FFFC;
                    let nw = (w & 0xFC00_0003) | imm;
                    buf[i..i + 4].copy_from_slice(&nw.to_be_bytes());
                }
                i += 4;
            }
        }
        _ => {}
    }
}

/// Attempt to rebuild a valid flat PE file from an unpacked UPX PE virtual image.
fn rebuild_pe_from_upx(orig_file: &[u8], unpacked: &[u8], upx0_va: u32, max_out: usize) -> Option<Vec<u8>> {
    // UPX appends the original PE header (`PE\0\0`) near the end of the decompressed virtual buffer
    // (or stores it at the end after sections). Scan backwards for a valid `PE\0\0` signature.
    let mut pe_pos = None;
    let mut search_end = unpacked.len();
    while let Some(p) = memchr::memmem::rfind(&unpacked[..search_end], b"PE\0\0") {
        if p + 24 <= unpacked.len() {
            let nsecs = u16::from_le_bytes([unpacked[p + 6], unpacked[p + 7]]) as usize;
            let opt_sz = u16::from_le_bytes([unpacked[p + 20], unpacked[p + 21]]) as usize;
            let magic = unpacked.get(p + 24..p + 26).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0);
            if (magic == 0x010b || magic == 0x020b)
                && nsecs > 0
                && nsecs <= 96
                && opt_sz >= 96
                && p + 24 + opt_sz + nsecs * 40 <= unpacked.len()
            {
                pe_pos = Some(p);
                break;
            }
        }
        if p == 0 { break; }
        search_end = p;
    }
    let p = pe_pos?;
    let nsecs = u16::from_le_bytes([unpacked[p + 6], unpacked[p + 7]]) as usize;
    let opt_sz = u16::from_le_bytes([unpacked[p + 20], unpacked[p + 21]]) as usize;
    let hdr_bytes = &unpacked[p..p + 24 + opt_sz + nsecs * 40];

    let dos_stub_len = if orig_file.len() >= 0x40 && &orig_file[..2] == b"MZ" {
        let orig_pe = u32::from_le_bytes([orig_file[0x3c], orig_file[0x3d], orig_file[0x3e], orig_file[0x3f]]) as usize;
        if orig_pe >= 0x40 && orig_pe <= 0x200 && orig_pe < orig_file.len() { orig_pe } else { 0x80 }
    } else {
        0x80
    };

    // Determine output size from section table
    let mut out_len = dos_stub_len + hdr_bytes.len();
    let sec_off = 24 + opt_sz;
    for i in 0..nsecs {
        let s = &hdr_bytes[sec_off + i * 40..sec_off + (i + 1) * 40];
        let raw_sz = u32::from_le_bytes([s[16], s[17], s[18], s[19]]) as usize;
        let raw_off = u32::from_le_bytes([s[20], s[21], s[22], s[23]]) as usize;
        if let Some(end) = raw_off.checked_add(raw_sz) {
            if end > out_len {
                out_len = end;
            }
        }
    }
    if out_len == 0 || out_len > max_out {
        return None;
    }

    let mut pe = vec![0u8; out_len];
    if orig_file.len() >= dos_stub_len && &orig_file[..2] == b"MZ" {
        pe[..dos_stub_len].copy_from_slice(&orig_file[..dos_stub_len]);
    } else {
        pe[0] = b'M';
        pe[1] = b'Z';
    }
    pe[0x3c..0x40].copy_from_slice(&(dos_stub_len as u32).to_le_bytes());
    pe[dos_stub_len..dos_stub_len + hdr_bytes.len()].copy_from_slice(hdr_bytes);

    for i in 0..nsecs {
        let s = &hdr_bytes[sec_off + i * 40..sec_off + (i + 1) * 40];
        let va = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
        let raw_sz = u32::from_le_bytes([s[16], s[17], s[18], s[19]]) as usize;
        let raw_off = u32::from_le_bytes([s[20], s[21], s[22], s[23]]) as usize;
        if raw_sz == 0 || raw_off + raw_sz > pe.len() {
            continue;
        }
        let Some(rel_va) = va.checked_sub(upx0_va) else { continue };
        let src_start = rel_va as usize;
        if src_start < unpacked.len() {
            let copy_n = raw_sz.min(unpacked.len() - src_start);
            pe[raw_off..raw_off + copy_n].copy_from_slice(&unpacked[src_start..src_start + copy_n]);
        }
    }
    Some(pe)
}

fn rd_u32_end(data: &[u8], off: usize, be: bool) -> Option<u32> {
    let s = data.get(off..off.checked_add(4)?)?;
    let bytes = [s[0], s[1], s[2], s[3]];
    Some(if be { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) })
}

fn rd_u16_end(data: &[u8], off: usize, be: bool) -> Option<u16> {
    let s = data.get(off..off.checked_add(2)?)?;
    Some(if be { u16::from_be_bytes([s[0], s[1]]) } else { u16::from_le_bytes([s[0], s[1]]) })
}

/// Decompress a UPX ELF `b_info` block chain starting at `start` (immediately after `l_info` + `p_info`).
fn unpack_upx_elf_blocks(data: &[u8], start: usize, be: bool, max_out: usize) -> Option<Vec<u8>> {
    let mut pos = start;
    let mut elf_blocks = Vec::new();
    let mut tot = 0usize;
    for blk in 0..64 {
        let Some(b_u) = rd_u32_end(data, pos, be).map(|v| v as usize) else { break };
        let Some(b_c) = rd_u32_end(data, pos + 4, be).map(|v| v as usize) else { break };
        let Some(&b_m) = data.get(pos + 8) else { break };
        let Some(&b_f) = data.get(pos + 9) else { break };
        let Some(&b_cto) = data.get(pos + 10) else { break };
        pos += 12;
        if b_c == 0 || b_u == 0 || b_u > max_out || b_c > data.len().saturating_sub(pos) {
            break;
        }
        if !matches!(b_m, 0 | 2 | 5 | 8 | 14) {
            break;
        }
        let raw = &data[pos..pos + b_c];
        pos += b_c;
        let dec = if b_c == b_u && b_m == 0 {
            Some(raw.to_vec())
        } else if matches!(b_m, 2 | 5 | 8) {
            decompress_nrv_endian(raw, b_m, be, max_out.min(b_u.saturating_add(4096)))
        } else if b_m == 14 {
            decompress_upx_lzma(raw, b_u, max_out)
        } else {
            None
        };
        match dec {
            Some(mut d) => {
                if b_f != 0 {
                    unfilter_block(&mut d, b_f, b_cto);
                }
                if tot.saturating_add(d.len()) <= max_out {
                    tot += d.len();
                    elf_blocks.extend_from_slice(&d);
                } else {
                    break;
                }
            }
            None => {
                if blk == 0 {
                    return None;
                }
                break;
            }
        }
    }
    if elf_blocks.is_empty() { None } else { Some(elf_blocks) }
}

/// Extract UPX-packed ELF binaries (little- and big-endian, NRV2B/2D/2E and LZMA, including
/// patched-magic `l_info` where `UPX!` was overwritten on sectionless ELFs).
fn extract_upx_elf(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if !data.starts_with(b"\x7fELF") || data.len() < 64 {
        return None;
    }
    let cls = data[4];
    let ei_data = data[5];
    if !matches!(cls, 1 | 2) || !matches!(ei_data, 1 | 2) {
        return None;
    }
    let be = ei_data == 2;

    // Standard UPX ELF layout: `l_info` has 4-byte checksum then `b"UPX!"` at `ph`,
    // followed by 4 bytes (`l_lsize`, `l_version`, `l_format`), then 12-byte `p_info`
    // (`p_progid`, `p_filesize`, `p_blocksize`), then the `b_info` block chain at `ph + 20`.
    let mut saw_magic = false;
    for ph in memchr::memmem::find_iter(data, b"UPX!").take(8) {
        saw_magic = true;
        if ph.saturating_add(20 + 12) > data.len() {
            continue;
        }
        let Some(p_fsize) = rd_u32_end(data, ph + 12, be).map(|v| v as usize) else { continue };
        let Some(p_bsize) = rd_u32_end(data, ph + 16, be).map(|v| v as usize) else { continue };
        if p_fsize == 0 || p_fsize > max_out || p_bsize == 0 || p_bsize > max_out {
            continue;
        }
        if let Some(unpacked) = unpack_upx_elf_blocks(data, ph + 20, be, max_out) {
            return Some(unpacked);
        }
    }

    // Fallback for magic-patched UPX ELFs (e.g. Mirai/Gafgyt overwriting "UPX!" with zeroes):
    // only probe sectionless ELFs with few program headers, and require block 0 to unpack to `\x7fELF`.
    if !saw_magic {
        let (phoff, phent, phnum, shnum) = if cls == 1 {
            (
                rd_u32_end(data, 28, be)? as usize,
                rd_u16_end(data, 42, be)? as usize,
                rd_u16_end(data, 44, be)? as usize,
                rd_u16_end(data, 48, be)?,
            )
        } else {
            let phoff_lo = rd_u32_end(data, if be { 36 } else { 32 }, be)? as usize;
            let phoff_hi = rd_u32_end(data, if be { 32 } else { 36 }, be)?;
            if phoff_hi != 0 {
                return None;
            }
            (
                phoff_lo,
                rd_u16_end(data, 54, be)? as usize,
                rd_u16_end(data, 56, be)? as usize,
                rd_u16_end(data, 60, be)?,
            )
        };
        if shnum == 0 && phnum > 0 && phnum <= 6 && phent >= 32 && phent <= 64 {
            let ph_end = phoff.checked_add(phnum.checked_mul(phent)?)?;
            let lim = ph_end.saturating_add(64).min(data.len().saturating_sub(36));
            let mut off = ph_end;
            while off <= lim {
                // `off` points to `l_info` (12B) + `p_info` (12B) -> `b_info` at `off + 24`.
                let p_fsize = rd_u32_end(data, off + 16, be).unwrap_or(0) as usize;
                let p_bsize = rd_u32_end(data, off + 20, be).unwrap_or(0) as usize;
                let b_m = data.get(off + 24 + 8).copied().unwrap_or(255);
                if (64..=max_out).contains(&p_fsize)
                    && (64..=max_out).contains(&p_bsize)
                    && matches!(b_m, 2 | 5 | 8 | 14)
                {
                    if let Some(unpacked) = unpack_upx_elf_blocks(data, off + 24, be, max_out) {
                        if unpacked.starts_with(b"\x7fELF") {
                            return Some(unpacked);
                        }
                    }
                }
                off += 4;
            }
        }
    }
    None
}

/// Detect and unpack UPX-packed PE or ELF binaries. Returns reconstructed/unpacked payload(s).
pub fn extract_upx(data: &[u8], max_out: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();

    // Case 1: ELF UPX (handle before PE PackHeader check, since first `UPX!` in ELF is `l_info`).
    if data.starts_with(b"\x7fELF") {
        if let Some(unpacked) = extract_upx_elf(data, max_out) {
            out.push(unpacked);
        }
        return out;
    }

    // Case 2: PE UPX with UPX0/UPX1 sections and a 32-byte PackHeader (`UPX!`).
    if data.len() < 0x40 || &data[..2] != b"MZ" {
        return out;
    }
    let pe_off = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    if pe_off.saturating_add(24) > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return out;
    }
    let nsecs = u16::from_le_bytes([data[pe_off + 6], data[pe_off + 7]]) as usize;
    let opt_sz = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
    let sec_off = pe_off + 24 + opt_sz;
    if nsecs < 2 || nsecs > 32 || sec_off.saturating_add(nsecs * 40) > data.len() {
        return out;
    }

    // UPX PackHeader is 32 bytes (format v10..v14):
    // 0..4 "UPX!", 4 ver, 5 format, 6 method, 7 level,
    // 8..12 u_adler, 12..16 c_adler, 16..20 u_len, 20..24 c_len,
    // 24..28 u_file_size, 28 filter, 29 filter_cto, 30 n_mru, 31 hdr_csum
    for ph in memchr::memmem::find_iter(data, b"UPX!").take(8) {
        if ph + 32 > data.len() {
            continue;
        }
        let method = data[ph + 6];
        let u_len = u32::from_le_bytes([data[ph + 16], data[ph + 17], data[ph + 18], data[ph + 19]]) as usize;
        let c_len = u32::from_le_bytes([data[ph + 20], data[ph + 21], data[ph + 22], data[ph + 23]]) as usize;
        let filter = data[ph + 28];
        let cto = data[ph + 29];
        if u_len == 0 || u_len > max_out || c_len == 0 || c_len > data.len() || !matches!(method, 2 | 5 | 8 | 14) {
            continue;
        }
        let mut upx0_va = 0x1000u32;
        for i in 0..nsecs {
            let s = &data[sec_off + i * 40..sec_off + (i + 1) * 40];
            let va = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
            let rs = u32::from_le_bytes([s[16], s[17], s[18], s[19]]) as usize;
            let ro = u32::from_le_bytes([s[20], s[21], s[22], s[23]]) as usize;
            if i == 0 {
                upx0_va = va;
            }
            if rs >= c_len && ro.saturating_add(c_len) <= data.len() {
                let comp = &data[ro..ro + c_len];
                let dec = match method {
                    2 | 5 | 8 => decompress_nrv(comp, method, max_out.min(u_len.saturating_add(4096))),
                    14 => decompress_upx_lzma(comp, u_len, max_out),
                    _ => None,
                };
                if let Some(mut unpacked) = dec {
                    if filter != 0 {
                        unfilter_block(&mut unpacked, filter, cto);
                    }
                    if let Some(pe) = rebuild_pe_from_upx(data, &unpacked, upx0_va, max_out) {
                        out.push(pe);
                    }
                    out.push(unpacked);
                    return out;
                }
            }
        }
    }
    out
}

// ============================================================================
// BZip2 decoder (every block of every concatenated stream)
// ============================================================================

/// Bit-flip schedule of the obsolete "randomised" block mode (`BZ2_rNums` in libbzip2).
const BZ_RNUMS: [u16; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949, 214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436,
    278, 496, 867, 210, 399, 680, 480, 51, 878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623, 150, 238, 59, 379,
    684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874, 474,
    882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533, 221, 400, 386, 867, 600, 782, 382, 596, 414, 171, 516, 375, 682, 485,
    911, 276, 98, 553, 163, 354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68, 770, 919, 190, 373, 294, 822, 808, 206,
    184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67, 618, 276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934,
    970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820, 908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623,
    680, 81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250, 170, 774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580, 124,
    737, 594, 701, 612, 669, 112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511, 655, 814, 334,
    249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268, 926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700,
    946, 670, 656, 610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879, 194, 572, 640, 724, 926, 56, 204, 700, 707, 151,
    457, 449, 797, 195, 791, 558, 945, 679, 297, 59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329, 343, 97, 430, 751,
    497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430, 305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827,
    150, 790, 288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293, 465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758,
    745, 193, 768, 550, 608, 933, 378, 286, 215, 979, 792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135,
    780, 773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
];

/// Most selectors libbzip2 keeps per block; any beyond are read and ignored (as libbzip2 does).
const BZ_MAX_SELECTORS: usize = 18_002;

/// MSB-first bit reader.
struct BzBits<'a> {
    src: &'a [u8],
    pos: usize,
    buf: u64,
    n: u32,
}

impl BzBits<'_> {
    fn refill(&mut self) {
        while self.n <= 56 {
            let Some(&b) = self.src.get(self.pos) else { break };
            self.buf |= u64::from(b) << (56 - self.n);
            self.n += 8;
            self.pos += 1;
        }
    }

    /// Read `k` (1..=32) bits; `None` once the input is exhausted.
    fn get(&mut self, k: u32) -> Option<u32> {
        if self.n < k {
            self.refill();
            if self.n < k {
                return None;
            }
        }
        let v = (self.buf >> (64 - k)) as u32;
        self.buf <<= k;
        self.n -= k;
        Some(v)
    }

    /// Skip to the next byte boundary of the input (streams start byte-aligned).
    fn align(&mut self) {
        let r = self.n % 8;
        self.buf <<= r;
        self.n -= r;
    }
}

/// Canonical Huffman decoding table, built like libbzip2's `BZ2_hbCreateDecodeTables`.
struct BzHuff {
    limit: [i32; 23],
    base: [i32; 23],
    perm: [u16; 258],
    syms: usize,
    min_len: u32,
    max_len: u32,
}

impl BzHuff {
    /// `lens`: 2..=258 code lengths, each 1..=20.
    fn new(lens: &[u8]) -> Self {
        let min_len = lens.iter().copied().min().unwrap_or(1) as usize;
        let max_len = lens.iter().copied().max().unwrap_or(1) as usize;
        let mut perm = [0u16; 258];
        let mut pp = 0;
        for l in min_len..=max_len {
            for (sym, &len) in lens.iter().enumerate() {
                if usize::from(len) == l {
                    perm[pp] = sym as u16;
                    pp += 1;
                }
            }
        }
        let mut base = [0i32; 23];
        for &len in lens {
            base[usize::from(len) + 1] += 1;
        }
        for i in 1..23 {
            base[i] += base[i - 1];
        }
        let mut limit = [0i32; 23];
        let mut vec = 0i32;
        for i in min_len..=max_len {
            vec += base[i + 1] - base[i];
            limit[i] = vec - 1;
            vec <<= 1;
        }
        for i in min_len + 1..=max_len {
            base[i] = ((limit[i - 1] + 1) << 1) - base[i];
        }
        BzHuff { limit, base, perm, syms: lens.len(), min_len: min_len as u32, max_len: max_len as u32 }
    }

    fn decode(&self, br: &mut BzBits<'_>) -> Option<u16> {
        if br.n < 20 {
            br.refill();
        }
        // Up to 20 bits, zero-padded past the end of the input.
        let peek = (br.buf >> 44) as i32;
        for zn in self.min_len..=self.max_len {
            let zvec = peek >> (20 - zn);
            if zvec <= self.limit[zn as usize] {
                if zn > br.n {
                    return None;
                }
                br.buf <<= zn;
                br.n -= zn;
                let idx = usize::try_from(zvec - self.base[zn as usize]).ok()?;
                return if idx < self.syms { Some(self.perm[idx]) } else { None };
            }
        }
        None
    }
}

/// Streaming bzip2 decoder over in-memory input. It decodes every block of every concatenated
/// stream while holding one block (at most 900k entries) of working memory, so callers bound
/// the output with `Read::take`. Data after the last complete stream that is not another
/// stream header ends the output normally. Corrupt or truncated input ends it with an
/// `InvalidData` error after every byte decoded up to that point; block and stream CRCs are not
/// verified, so a block whose CRC does not match is still scanned.
pub(crate) struct Bz2Reader<'a> {
    bits: BzBits<'a>,
    /// Inverse-BWT vector of the current block: low byte = symbol, upper 24 bits = next index.
    tt: Vec<u32>,
    /// Maximum block size of the current stream; 0 = a stream header comes next.
    block_max: usize,
    streams: u32,
    /// Pre-RLE bytes of the current block not yet produced.
    left: usize,
    t_pos: u32,
    /// Randomised-block state (`rNToGo`, `rTPos`).
    rand: Option<(u16, usize)>,
    /// Run-length state: previous byte (256 = none), its run length, pending repeats.
    last: u16,
    run: u8,
    rep: u8,
    rep_byte: u8,
    /// `Some(true)` after the clean end of the input, `Some(false)` after corrupt or truncated data.
    end: Option<bool>,
}

impl<'a> Bz2Reader<'a> {
    /// Whether all input has been taken (a stream that fails then is truncated rather than corrupt).
    pub(crate) fn input_exhausted(&self) -> bool {
        self.bits.pos >= self.bits.src.len()
    }

    pub(crate) fn new(src: &'a [u8]) -> Self {
        Bz2Reader {
            bits: BzBits { src, pos: 0, buf: 0, n: 0 },
            tt: Vec::new(),
            block_max: 0,
            streams: 0,
            left: 0,
            t_pos: 0,
            rand: None,
            last: 256,
            run: 0,
            rep: 0,
            rep_byte: 0,
            end: None,
        }
    }

    /// Advance to the next block with data. `Ok(false)` at the clean end of the input.
    fn next_block(&mut self) -> Option<bool> {
        loop {
            if self.block_max == 0 {
                let hdr = (self.bits.get(24), self.bits.get(8));
                match hdr {
                    (Some(0x42_5a_68), Some(l @ 0x31..=0x39)) => self.block_max = (l as usize - 0x30) * 100_000,
                    // The first stream must be valid; anything after a complete stream that is
                    // not another stream (padding, trailing data) ends the output.
                    _ => return if self.streams == 0 { None } else { Some(false) },
                }
                self.streams += 1;
            }
            match (self.bits.get(24)?, self.bits.get(24)?) {
                (0x31_41_59, 0x26_53_59) => {
                    self.read_block()?;
                    return Some(true);
                }
                (0x17_72_45, 0x38_50_90) => {
                    self.bits.get(32)?;
                    self.bits.align();
                    self.block_max = 0;
                }
                _ => return None,
            }
        }
    }

    /// Decode one block (after its magic) into `tt` and prepare its output.
    fn read_block(&mut self) -> Option<()> {
        let br = &mut self.bits;
        br.get(32)?; // block CRC
        let randomised = br.get(1)? == 1;
        let orig_ptr = br.get(24)? as usize;

        let used = br.get(16)?;
        let mut seq_to_unseq = [0u8; 256];
        let mut in_use = 0usize;
        for i in 0..16 {
            if used & (0x8000 >> i) != 0 {
                let bits = br.get(16)?;
                for j in 0..16 {
                    if bits & (0x8000 >> j) != 0 {
                        seq_to_unseq[in_use] = (i * 16 + j) as u8;
                        in_use += 1;
                    }
                }
            }
        }
        if in_use == 0 {
            return None;
        }
        let alpha = in_use + 2;

        let groups = br.get(3)? as usize;
        if !(2..=6).contains(&groups) {
            return None;
        }
        let n_sel = br.get(15)? as usize;
        if n_sel == 0 {
            return None;
        }
        let mut order = [0u8, 1, 2, 3, 4, 5];
        let mut selectors = Vec::with_capacity(n_sel.min(BZ_MAX_SELECTORS));
        for _ in 0..n_sel {
            let mut j = 0;
            while br.get(1)? == 1 {
                j += 1;
                if j >= groups {
                    return None;
                }
            }
            if selectors.len() < BZ_MAX_SELECTORS {
                let v = order[j];
                order.copy_within(0..j, 1);
                order[0] = v;
                selectors.push(v);
            }
        }

        let mut tables = Vec::with_capacity(groups);
        let mut lens = [0u8; 258];
        for _ in 0..groups {
            let mut curr = br.get(5)? as i32;
            for len in lens.iter_mut().take(alpha) {
                loop {
                    if !(1..=20).contains(&curr) {
                        return None;
                    }
                    if br.get(1)? == 0 {
                        break;
                    }
                    if br.get(1)? == 0 { curr += 1 } else { curr -= 1 }
                }
                *len = curr as u8;
            }
            tables.push(BzHuff::new(&lens[..alpha]));
        }

        // Huffman + RUNA/RUNB + move-to-front back to the BWT block.
        let eob = (in_use + 1) as u16;
        let block_max = self.block_max;
        let tt = &mut self.tt;
        tt.clear();
        let mut mtf: [u8; 256] = std::array::from_fn(|i| i as u8);
        let mut counts = [0u32; 256];
        let mut sel = selectors.iter();
        let mut table = &tables[0];
        let mut group_left = 0u32;
        let mut next = |br: &mut BzBits<'_>| -> Option<u16> {
            if group_left == 0 {
                table = tables.get(usize::from(*sel.next()?))?;
                group_left = 50;
            }
            group_left -= 1;
            table.decode(br)
        };
        let mut sym = next(br)?;
        while sym != eob {
            if sym <= 1 {
                let mut es = 0usize;
                let mut n = 1usize;
                while sym <= 1 {
                    if n >= 2 << 20 {
                        return None;
                    }
                    es += n << sym;
                    n <<= 1;
                    sym = next(br)?;
                }
                let b = seq_to_unseq[usize::from(mtf[0])];
                if es > block_max - tt.len() {
                    return None;
                }
                tt.resize(tt.len() + es, u32::from(b));
                counts[usize::from(b)] += es as u32;
            } else {
                if tt.len() >= block_max {
                    return None;
                }
                let nn = usize::from(sym - 1);
                let v = mtf[nn];
                mtf.copy_within(0..nn, 1);
                mtf[0] = v;
                let b = seq_to_unseq[usize::from(v)];
                tt.push(u32::from(b));
                counts[usize::from(b)] += 1;
                sym = next(br)?;
            }
        }
        if orig_ptr >= tt.len() {
            return None;
        }

        // Inverse BWT: link every position to its successor (indices < 900k fit in 24 bits).
        let mut start = [0u32; 256];
        let mut sum = 0u32;
        for (s, &c) in start.iter_mut().zip(counts.iter()) {
            *s = sum;
            sum += c;
        }
        for i in 0..tt.len() {
            let b = (tt[i] & 0xff) as usize;
            let slot = start[b] as usize;
            tt[slot] |= (i as u32) << 8;
            start[b] += 1;
        }
        self.t_pos = tt[orig_ptr] >> 8;
        self.left = tt.len();
        self.rand = randomised.then_some((0, 0));
        self.last = 256;
        self.run = 0;
        self.rep = 0;
        Some(())
    }
}

impl Read for Bz2Reader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let mut n = 0;
        while n < out.len() {
            if self.rep > 0 {
                let k = usize::from(self.rep).min(out.len() - n);
                out[n..n + k].fill(self.rep_byte);
                n += k;
                self.rep -= k as u8;
                continue;
            }
            if self.left > 0 {
                let Some(&e) = self.tt.get(self.t_pos as usize) else {
                    self.end = Some(false);
                    self.left = 0;
                    break;
                };
                self.t_pos = e >> 8;
                self.left -= 1;
                let mut b = e as u8;
                if let Some((to_go, r_pos)) = &mut self.rand {
                    if *to_go == 0 {
                        *to_go = BZ_RNUMS[*r_pos];
                        *r_pos = (*r_pos + 1) % 512;
                    }
                    *to_go -= 1;
                    if *to_go == 1 {
                        b ^= 1;
                    }
                }
                // Undo the initial run-length step: four equal bytes are followed by a repeat count.
                if self.run == 4 {
                    self.rep = b;
                    self.rep_byte = self.last as u8;
                    self.last = 256;
                    self.run = 0;
                    continue;
                }
                if u16::from(b) == self.last {
                    self.run += 1;
                } else {
                    self.last = u16::from(b);
                    self.run = 1;
                }
                out[n] = b;
                n += 1;
                continue;
            }
            if self.end.is_some() {
                break;
            }
            match self.next_block() {
                Some(true) => {}
                Some(false) => self.end = Some(true),
                None => self.end = Some(false),
            }
        }
        if n == 0 && self.end == Some(false) && !out.is_empty() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "corrupt or truncated bzip2 data"));
        }
        Ok(n)
    }
}

// ============================================================================
// NSIS Installer Unpacker (Solid & Non-Solid: LZMA, Deflate, BZip2)
// ============================================================================

const NSIS_MAGIC: &[u8; 16] = b"\xEF\xBE\xAD\xDENullsoftInst";

pub fn is_nsis(data: &[u8]) -> bool {
    memchr::memmem::find(data, NSIS_MAGIC).is_some()
}

fn decompress_nsis_lzma(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    // NSIS LZMA either starts directly with 5-byte props (`lc/lp/pb` + dict_size)
    // OR starts with 1-byte BCJ filter flag (0x00 or 0x01) followed by 5-byte props.
    let try_at = |off: usize| -> Option<Vec<u8>> {
        if src.len() <= off + 5 {
            return None;
        }
        let prop = src[off];
        if prop >= 225 {
            return None;
        }
        let dict = u32::from_le_bytes([src[off + 1], src[off + 2], src[off + 3], src[off + 4]]);
        if dict < 4096 || dict > (64 << 20) || !dict.is_power_of_two() {
            return None;
        }
        let mut hdr = Vec::with_capacity(13 + src.len() - off - 5);
        hdr.extend_from_slice(&src[off..off + 5]);
        hdr.extend_from_slice(&u64::MAX.to_le_bytes());
        hdr.extend_from_slice(&src[off + 5..]);
        let mut cw = CapWriter::new(max_out);
        let mut cur = Cursor::new(&hdr);
        let ok = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            lzma_rs::lzma_decompress(&mut cur, &mut cw).is_ok()
        }))
        .unwrap_or(false);
        if (ok || cw.buf.len() >= 16) && !cw.buf.is_empty() {
            Some(cw.buf)
        } else {
            None
        }
    };
    try_at(0).or_else(|| if matches!(src.first().copied(), Some(0 | 1)) { try_at(1) } else { None })
}

fn decompress_nsis_deflate(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut dec = DeflateDecoder::new(src);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match dec.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(max_out.saturating_sub(buf.len()));
                buf.extend_from_slice(&tmp[..take]);
                if buf.len() >= max_out {
                    break;
                }
            }
            Err(_) => {
                if buf.len() < 16 { return None; }
                break;
            }
        }
    }
    if buf.is_empty() { None } else { Some(buf) }
}

fn decompress_nsis_bzip2(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    // Standard BZh OR NSIS custom BZip2 (starts with 0x31 '1' + level '1'..='9' + 0x41 'A'...)
    let owned;
    let slice = if src.starts_with(b"BZh") {
        src
    } else if src.len() >= 4 && src[0] == 0x31 && src[1] <= 9 {
        let mut v = Vec::with_capacity(src.len() + 2);
        v.extend_from_slice(b"BZh");
        v.push(b'0' + src[1].max(1));
        v.extend_from_slice(&src[2..]);
        owned = v;
        &owned
    } else {
        return None;
    };
    let mut dec = Bz2Reader::new(slice);
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        match dec.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(max_out.saturating_sub(buf.len()));
                buf.extend_from_slice(&tmp[..take]);
                if buf.len() >= max_out {
                    break;
                }
            }
            Err(_) => {
                if buf.len() < 16 { return None; }
                break;
            }
        }
    }
    if buf.is_empty() { None } else { Some(buf) }
}

fn decompress_nsis_block(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    decompress_nsis_lzma(src, max_out)
        .or_else(|| decompress_nsis_bzip2(src, max_out))
        .or_else(|| decompress_nsis_deflate(src, max_out))
}

/// Extract embedded files from an NSIS installer (`\xEF\xBE\xAD\xDENullsoftInst`).
pub fn extract_nsis(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Some(magic_pos) = memchr::memmem::find(data, NSIS_MAGIC) else { return out };
    if magic_pos < 4 || magic_pos + 24 > data.len() {
        return out;
    }
    let first_hdr = magic_pos - 4;
    let hdr_len = u32::from_le_bytes([
        data[magic_pos + 16],
        data[magic_pos + 17],
        data[magic_pos + 18],
        data[magic_pos + 19],
    ]) as usize;
    let total_len = u32::from_le_bytes([
        data[magic_pos + 20],
        data[magic_pos + 21],
        data[magic_pos + 22],
        data[magic_pos + 23],
    ]) as usize;
    let stream_start = first_hdr + 28;
    if stream_start >= data.len() {
        return out;
    }
    let stream_end = first_hdr.saturating_add(total_len).min(data.len());
    let stream = &data[stream_start..stream_end.max(stream_start)];
    if stream.len() < 8 {
        return out;
    }

    let mut total = 0usize;
    let cap_files = max_files.min(MAX_NSIS_BLOCKS);

    // Detect non-solid vs solid:
    // Non-solid begins with a u32 LE block length (bit 31 = compressed) whose size fits in `stream`.
    let b0 = u32::from_le_bytes([stream[0], stream[1], stream[2], stream[3]]);
    let b0_comp = (b0 & 0x8000_0000) != 0;
    let b0_sz = (b0 & 0x7FFF_FFFF) as usize;
    let looks_nonsolid = b0_sz > 0 && b0_sz <= stream.len().saturating_sub(4) && (b0_comp || b0_sz == hdr_len);

    if looks_nonsolid {
        let mut pos = 0usize;
        let mut blk_idx = 0usize;
        while pos + 4 <= stream.len() && out.len() < cap_files && total < max_total {
            let bl = u32::from_le_bytes([stream[pos], stream[pos + 1], stream[pos + 2], stream[pos + 3]]);
            let is_comp = (bl & 0x8000_0000) != 0;
            let bsz = (bl & 0x7FFF_FFFF) as usize;
            pos += 4;
            if bsz == 0 || pos + bsz > stream.len() {
                break;
            }
            let chunk = &stream[pos..pos + bsz];
            pos += bsz;
            let budget = max_one.min(max_total.saturating_sub(total));
            if budget == 0 {
                break;
            }
            let decoded = if is_comp {
                decompress_nsis_block(chunk, budget)
            } else if chunk.len() <= budget {
                Some(chunk.to_vec())
            } else {
                None
            };
            if let Some(d) = decoded {
                // Skip block 0 if it's purely the NSIS script header (still scan if needed, or include all non-empty blocks!)
                if !d.is_empty() && (blk_idx > 0 || d.len() != hdr_len) {
                    total += d.len();
                    out.push(d);
                }
            }
            blk_idx += 1;
        }
        if !out.is_empty() {
            return out;
        }
    }

    // Solid archive fallback: entire stream is one compressed blob containing length-prefixed files
    if let Some(solid) = decompress_nsis_block(stream, max_total) {
        let mut pos = 0usize;
        // Skip leading header block (`u32 LE hdr_len` + `hdr_len` bytes) if it matches
        if solid.len() >= 4 {
            let first_sz = u32::from_le_bytes([solid[0], solid[1], solid[2], solid[3]]) as usize;
            if first_sz == hdr_len && 4 + first_sz <= solid.len() {
                pos = 4 + first_sz;
            }
        }
        while pos + 4 <= solid.len() && out.len() < cap_files && total < max_total {
            let fsz = u32::from_le_bytes([solid[pos], solid[pos + 1], solid[pos + 2], solid[pos + 3]]) as usize;
            pos += 4;
            if fsz == 0 || pos + fsz > solid.len() {
                break;
            }
            if fsz <= max_one && total + fsz <= max_total {
                total += fsz;
                out.push(solid[pos..pos + fsz].to_vec());
            }
            pos += fsz;
        }
        if out.is_empty() && solid.len() <= max_one {
            out.push(solid);
        }
    }
    out
}

/// Extract embedded PE / DOS executables hidden inside another PE's sections or resources
/// (common in droppers, SFX stubs, and unpacked UPX payloads).
pub fn extract_embedded_pe<'a>(data: &'a [u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    if data.len() < 0x240 {
        return out;
    }
    let mut pos = 0x200usize;
    while pos + 0x40 <= data.len() && out.len() < 4 {
        let Some(rel) = memchr::memmem::find(&data[pos..], b"MZ") else { break };
        let start = pos + rel;
        pos = start + 2;
        if start + 0x40 > data.len() {
            break;
        }
        let sub = &data[start..];
        // Case 1: Embedded Win32/Win64 PE (`MZ` + valid `e_lfanew` -> `PE\0\0`)
        let lfanew = u32::from_le_bytes([sub[0x3c], sub[0x3d], sub[0x3e], sub[0x3f]]) as usize;
        if lfanew >= 0x40 && lfanew <= 0x1000 && lfanew + 24 <= sub.len() && &sub[lfanew..lfanew + 4] == b"PE\0\0" {
            let nsecs = u16::from_le_bytes([sub[lfanew + 6], sub[lfanew + 7]]) as usize;
            let opt_sz = u16::from_le_bytes([sub[lfanew + 20], sub[lfanew + 21]]) as usize;
            let sec_off = lfanew + 24 + opt_sz;
            if nsecs > 0 && nsecs <= 64 && sec_off + nsecs * 40 <= sub.len() {
                let mut pe_end = sec_off + nsecs * 40;
                for i in 0..nsecs {
                    let s = &sub[sec_off + i * 40..sec_off + (i + 1) * 40];
                    let rs = u32::from_le_bytes([s[16], s[17], s[18], s[19]]) as usize;
                    let ro = u32::from_le_bytes([s[20], s[21], s[22], s[23]]) as usize;
                    if let Some(e) = ro.checked_add(rs) {
                        if e > pe_end && e <= sub.len() {
                            pe_end = e;
                        }
                    }
                }
                if pe_end >= 0x100 && pe_end <= sub.len() {
                    out.push(&sub[..pe_end]);
                    pos = start + pe_end;
                    continue;
                }
            }
        }
        // Case 2: Embedded classic 16-bit DOS MZ executable (`MZP\0` or valid `e_cp`/`e_cblp`/`e_cparhdr`)
        if sub.starts_with(b"MZP\x00") || sub.starts_with(b"MZ\x90\x00") {
            let cblp = u16::from_le_bytes([sub[2], sub[3]]) as usize;
            let cp = u16::from_le_bytes([sub[4], sub[5]]) as usize;
            let cparhdr = u16::from_le_bytes([sub[8], sub[9]]) as usize;
            if cp >= 1 && cp <= 1024 && cblp < 512 && cparhdr >= 2 && cparhdr <= 64 {
                let raw_len = if cblp == 0 { cp * 512 } else { (cp - 1) * 512 + cblp };
                let dos_len = raw_len.min(sub.len());
                if dos_len >= 64 {
                    out.push(&sub[..dos_len]);
                    pos = start + dos_len;
                }
            }
        }
    }
    out
}

/// Check whether a PE binary carries a structurally valid Authenticode PKCS#7 Security Directory
/// (`IMAGE_DIRECTORY_ENTRY_SECURITY`, `WIN_CERTIFICATE` with `wCertificateType == 0x0002`).
pub fn has_authenticode(data: &[u8]) -> bool {
    if data.len() < 0x80 || &data[..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    if pe_off + 26 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return false;
    }
    let opt_off = pe_off + 24;
    let opt_sz = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
    let magic = u16::from_le_bytes([data[opt_off], data[opt_off + 1]]);
    // DataDirectory[4] (Security Table): file offset + size (NOTE: Security dir uses file offset, not RVA!)
    let sec_dir_rel = match magic {
        0x010b => 96 + 4 * 8,  // PE32: 128
        0x020b => 112 + 4 * 8, // PE32+: 144
        _ => return false,
    };
    if opt_sz < sec_dir_rel + 8 || opt_off + sec_dir_rel + 8 > data.len() {
        return false;
    }
    let cert_off = u32::from_le_bytes([
        data[opt_off + sec_dir_rel],
        data[opt_off + sec_dir_rel + 1],
        data[opt_off + sec_dir_rel + 2],
        data[opt_off + sec_dir_rel + 3],
    ]) as usize;
    let cert_sz = u32::from_le_bytes([
        data[opt_off + sec_dir_rel + 4],
        data[opt_off + sec_dir_rel + 5],
        data[opt_off + sec_dir_rel + 6],
        data[opt_off + sec_dir_rel + 7],
    ]) as usize;
    if cert_off == 0 || cert_sz < 16 || cert_off.checked_add(cert_sz).is_none_or(|e| e > data.len()) {
        return false;
    }
    let wc = &data[cert_off..cert_off + cert_sz];
    let dw_len = u32::from_le_bytes([wc[0], wc[1], wc[2], wc[3]]) as usize;
    let w_type = u16::from_le_bytes([wc[6], wc[7]]);
    // WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002, followed by ASN.1 DER SEQUENCE (0x30)
    dw_len >= 16 && dw_len <= cert_sz && w_type == 0x0002 && wc.get(8) == Some(&0x30)
}
