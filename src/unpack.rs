//! Pure-Rust executable unpackers:
//! - UPX (PE32/PE64 + ELF): NRV2B, NRV2D, NRV2E, LZMA + x86 E8/E9 unfilter + PE rebuild
//! - NSIS (Nullsoft Scriptable Install System): solid & non-solid LZMA, Deflate, and BZip2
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
}

impl<'a> BitReader32<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0, bb: 0 }
    }
    #[inline]
    fn bit(&mut self) -> Option<u32> {
        let b = self.bb >> 31;
        self.bb <<= 1;
        if self.bb == 0 {
            if self.pos + 4 > self.src.len() {
                return None;
            }
            let w = u32::from_le_bytes([
                self.src[self.pos],
                self.src[self.pos + 1],
                self.src[self.pos + 2],
                self.src[self.pos + 3],
            ]);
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
    let mut br = BitReader32::new(src);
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

/// Decompress UPX LZMA (`method=14`): UPX encodes 2-byte header `(pos_bits/lit_pos/lit_ctx)` before raw LZMA.
fn decompress_upx_lzma(src: &[u8], expected_len: usize, max_out: usize) -> Option<Vec<u8>> {
    if src.len() < 4 || expected_len == 0 || expected_len > max_out {
        return None;
    }
    // UPX LZMA header: byte 0 = (pb << 3) | lp (wait: UPX encodes byte0 = ((lc+lp)<<3)|pb, byte1 = (lp<<4)|lc)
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
    if lzma_rs::lzma_decompress(&mut cur, &mut cw).is_ok() && !cw.buf.is_empty() {
        Some(cw.buf)
    } else {
        None
    }
}

/// Reverse UPX x86 E8/E9 call/jump address filtering (`filter` 0x16/0x26/0x46/0x49).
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

/// Detect and unpack UPX-packed PE or ELF binaries. Returns reconstructed/unpacked payload(s).
pub fn extract_upx(data: &[u8], max_out: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Some(ph) = memchr::memmem::find(data, b"UPX!") else { return out };
    // UPX PackHeader is 32 bytes (format v10..v14):
    // 0..4 "UPX!", 4 ver, 5 format, 6 method, 7 level,
    // 8..12 u_adler, 12..16 c_adler, 16..20 u_len, 20..24 c_len,
    // 24..28 u_file_size, 28 filter, 29 filter_cto, 30 n_mru, 31 hdr_csum
    if ph + 32 > data.len() {
        return out;
    }
    let method = data[ph + 6];
    let u_len = u32::from_le_bytes([data[ph + 16], data[ph + 17], data[ph + 18], data[ph + 19]]) as usize;
    let c_len = u32::from_le_bytes([data[ph + 20], data[ph + 21], data[ph + 22], data[ph + 23]]) as usize;
    let filter = data[ph + 28];
    let cto = data[ph + 29];

    if u_len == 0 || u_len > max_out || c_len == 0 || c_len > data.len() {
        return out;
    }

    // Locate compressed payload:
    // Case 1: PE with UPX0/UPX1 sections (compressed stream sits at start of UPX1 raw data)
    let mut candidates: Vec<(usize, u32)> = Vec::new();
    if data.len() >= 0x40 && &data[..2] == b"MZ" {
        let pe_off = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
        if pe_off + 24 <= data.len() && &data[pe_off..pe_off + 4] == b"PE\0\0" {
            let nsecs = u16::from_le_bytes([data[pe_off + 6], data[pe_off + 7]]) as usize;
            let opt_sz = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
            let sec_off = pe_off + 24 + opt_sz;
            if nsecs >= 2 && nsecs <= 32 && sec_off + nsecs * 40 <= data.len() {
                let mut upx0_va = 0x1000u32;
                for i in 0..nsecs {
                    let s = &data[sec_off + i * 40..sec_off + (i + 1) * 40];
                    let va = u32::from_le_bytes([s[12], s[13], s[14], s[15]]);
                    let rs = u32::from_le_bytes([s[16], s[17], s[18], s[19]]) as usize;
                    let ro = u32::from_le_bytes([s[20], s[21], s[22], s[23]]) as usize;
                    if i == 0 {
                        upx0_va = va;
                    }
                    if rs >= c_len && ro + c_len <= data.len() {
                        candidates.push((ro, upx0_va));
                    }
                }
            }
        }
    }
    // Case 2: ELF UPX (p_block headers immediately follow p_info after first UPX! header, or payload before tail UPX!)
    if data.starts_with(b"\x7fELF") && ph + 32 + 12 < data.len() {
        // Scan for b_info (u32 uncomp_sz, u32 comp_sz, u8 method, u8 filter, u8 cto, u8 unused)
        let mut pos = ph + 32;
        let mut elf_blocks = Vec::new();
        let mut tot = 0usize;
        for _ in 0..16 {
            if pos + 12 > data.len() { break; }
            let b_u = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
            let b_c = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]) as usize;
            let b_m = data[pos + 8];
            let b_f = data[pos + 9];
            let b_cto = data[pos + 10];
            pos += 12;
            if b_c == 0 || b_u == 0 || b_u > max_out || pos + b_c > data.len() {
                break;
            }
            let raw = &data[pos..pos + b_c];
            pos += b_c;
            let dec = if b_c == b_u && b_m == 0 {
                Some(raw.to_vec())
            } else if matches!(b_m, 2 | 5 | 8) {
                decompress_nrv(raw, b_m, max_out.min(b_u.saturating_add(4096)))
            } else if b_m == 14 {
                decompress_upx_lzma(raw, b_u, max_out)
            } else {
                None
            };
            if let Some(mut d) = dec {
                if b_f != 0 {
                    unfilter_x86(&mut d, b_f, b_cto);
                }
                if tot + d.len() <= max_out {
                    tot += d.len();
                    elf_blocks.extend_from_slice(&d);
                }
            }
        }
        if !elf_blocks.is_empty() {
            out.push(elf_blocks);
            return out;
        }
    }

    for (off, upx0_va) in candidates {
        let comp = &data[off..off + c_len];
        let dec = match method {
            2 | 5 | 8 => decompress_nrv(comp, method, max_out.min(u_len.saturating_add(4096))),
            14 => decompress_upx_lzma(comp, u_len, max_out),
            _ => None,
        };
        if let Some(mut unpacked) = dec {
            if filter != 0 {
                unfilter_x86(&mut unpacked, filter, cto);
            }
            if let Some(pe) = rebuild_pe_from_upx(data, &unpacked, upx0_va, max_out) {
                out.push(pe);
            }
            out.push(unpacked);
            break;
        }
    }
    out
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
        let res = lzma_rs::lzma_decompress(&mut cur, &mut cw);
        if (res.is_ok() || cw.buf.len() >= 16) && !cw.buf.is_empty() {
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
    let mut dec = bzip2_rs::DecoderReader::new(Cursor::new(slice));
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
