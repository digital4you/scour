//! Pure-Rust RAR4 (RAR 2.0 / 3.0) and RAR5 archive parser & decompressor.
//!
//! Zero C dependencies, checked bounds, strict output/file caps, `.cdb` metadata support,
//! and encrypted archive/file detection.
//!
//! Supported:
//! - RAR4 (`Rar!\x1A\x07\x00`): Store (0x30), RAR 2.0 LZSS+Huffman (ver 20), RAR 3.0 LZSS+Huffman (ver 29)
//! - RAR5 (`Rar!\x1A\x07\x01\x00`): Store (method 0), RAR5 LZSS+Huffman (methods 1..=5)
//! - Encrypted header / encrypted entry flagging (`encrypted = true`)

use crate::containers::{ArchiveExtract, ExtractedItem};

const RAR4_MAGIC: &[u8; 7] = b"Rar!\x1A\x07\x00";
const RAR5_MAGIC: &[u8; 8] = b"Rar!\x1A\x07\x01\x00";
const MAX_RAR_ENTRIES: usize = 512;

pub fn is_rar(data: &[u8]) -> bool {
    data.starts_with(RAR4_MAGIC) || data.starts_with(RAR5_MAGIC)
}

/// Extract files and container metadata from a RAR4 or RAR5 archive.
pub fn extract_rar(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> ArchiveExtract {
    let mut items = Vec::new();
    let encrypted_seen = visit_rar(data, max_one, max_total, max_files, |item| {
        items.push(item);
        true
    });
    ArchiveExtract { items, encrypted_seen }
}

pub(crate) fn visit_rar(data: &[u8], max_one: usize, max_total: usize, max_files: usize,
                        mut visit: impl FnMut(ExtractedItem) -> bool) -> bool {
    if data.starts_with(RAR5_MAGIC) {
        extract_rar5(data, max_one, max_total, max_files.min(MAX_RAR_ENTRIES), &mut visit)
    } else if data.starts_with(RAR4_MAGIC) {
        extract_rar4(data, max_one, max_total, max_files.min(MAX_RAR_ENTRIES), &mut visit)
    } else {
        false
    }
}

// ============================================================================
// Shared MSB-first Bit Reader & Canonical Huffman Decoder
// ============================================================================

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }
    #[inline]
    fn bits_left(&self) -> usize {
        self.data.len().saturating_mul(8).saturating_sub(self.bit_pos)
    }
    #[inline]
    fn peek16(&self) -> u16 {
        let byte_pos = self.bit_pos >> 3;
        let bit_off = self.bit_pos & 7;
        let b0 = *self.data.get(byte_pos).unwrap_or(&0) as u32;
        let b1 = *self.data.get(byte_pos + 1).unwrap_or(&0) as u32;
        let b2 = *self.data.get(byte_pos + 2).unwrap_or(&0) as u32;
        let v = (b0 << 16) | (b1 << 8) | b2;
        ((v >> (8 - bit_off)) & 0xFFFF) as u16
    }
    #[inline]
    fn consume(&mut self, n: usize) {
        self.bit_pos = self.bit_pos.saturating_add(n);
    }
    #[inline]
    fn read_bits(&mut self, n: usize) -> Option<u32> {
        if n == 0 {
            return Some(0);
        }
        if n > 24 || self.bit_pos.saturating_add(n) > self.data.len().saturating_mul(8) {
            return None;
        }
        let mut out = 0u32;
        let mut rem = n;
        while rem > 0 {
            let take = rem.min(16);
            let v = (self.peek16() >> (16 - take)) as u32;
            self.consume(take);
            out = (out << take) | v;
            rem -= take;
        }
        Some(out)
    }
    #[inline]
    fn read_bit(&mut self) -> Option<u32> {
        self.read_bits(1)
    }
    #[inline]
    fn align_byte(&mut self) {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            self.bit_pos += 8 - rem;
        }
    }
}

#[derive(Clone)]
struct HuffTable {
    decode_len: [u32; 16],
    decode_pos: [u32; 16],
    decode_num: Vec<u16>,
    quick_bits: usize,
    quick_len: Vec<u8>,
    quick_num: Vec<u16>,
}

impl HuffTable {
    fn build(lengths: &[u8], quick_bits: usize) -> Option<Self> {
        let mut len_count = [0u32; 16];
        for &l in lengths {
            let li = (l & 0x0f) as usize;
            if li > 0 && li < 16 {
                len_count[li] += 1;
            }
        }
        let mut decode_len = [0u32; 16];
        let mut decode_pos = [0u32; 16];
        let mut tmp_pos = [0u32; 16];
        let mut upper_limit = 0u32;
        for i in 1..16 {
            upper_limit = upper_limit.saturating_add(len_count[i]);
            let left_aligned = upper_limit << (16 - i);
            upper_limit <<= 1;
            decode_len[i] = left_aligned;
            decode_pos[i] = decode_pos[i - 1] + len_count[i - 1];
            tmp_pos[i] = decode_pos[i];
        }
        let total = (decode_pos[15] + len_count[15]) as usize;
        if total == 0 {
            return None;
        }
        let mut decode_num = vec![0u16; lengths.len().max(total)];
        for (sym, &l) in lengths.iter().enumerate() {
            let li = (l & 0x0f) as usize;
            if li > 0 && li < 16 {
                let p = tmp_pos[li] as usize;
                if p < decode_num.len() {
                    decode_num[p] = sym as u16;
                    tmp_pos[li] += 1;
                }
            }
        }
        let qsize = 1usize << quick_bits;
        let mut quick_len = vec![0u8; qsize];
        let mut quick_num = vec![0u16; qsize];
        let quick_data_size = 1u32 << quick_bits;
        let mut cur_bit_len = 1usize;
        for code in 0..quick_data_size {
            let bit_field = code << (16 - quick_bits);
            while cur_bit_len < 16 && bit_field >= decode_len[cur_bit_len] {
                cur_bit_len += 1;
            }
            if cur_bit_len <= quick_bits {
                quick_len[code as usize] = cur_bit_len as u8;
                let dist = bit_field.wrapping_sub(decode_len[cur_bit_len - 1]) >> (16 - cur_bit_len);
                let pos = (decode_pos[cur_bit_len] + dist) as usize;
                if pos < decode_num.len() {
                    quick_num[code as usize] = decode_num[pos];
                }
            }
        }
        Some(Self { decode_len, decode_pos, decode_num, quick_bits, quick_len, quick_num })
    }

    #[inline]
    fn decode(&self, br: &mut BitReader) -> Option<usize> {
        if br.bits_left() == 0 {
            return None;
        }
        let bf = br.peek16() as u32;
        let qidx = (bf >> (16 - self.quick_bits)) as usize;
        let ql = self.quick_len[qidx] as usize;
        if ql > 0 {
            if br.bits_left() < ql {
                return None;
            }
            br.consume(ql);
            return Some(self.quick_num[qidx] as usize);
        }
        let mut bits = self.quick_bits + 1;
        while bits < 15 && bf >= self.decode_len[bits] {
            bits += 1;
        }
        if br.bits_left() < bits {
            return None;
        }
        br.consume(bits);
        let dist = bf.wrapping_sub(self.decode_len[bits - 1]) >> (16 - bits);
        let pos = (self.decode_pos[bits] + dist) as usize;
        self.decode_num.get(pos).map(|&v| v as usize)
    }
}

const MAX_SOLID_WIN: usize = 4 << 20;

/// Persistent LZSS sliding window across solid RAR4/RAR5 entries (capped at 4 MiB).
struct SolidState {
    win: Vec<u8>,
    old_dist: [usize; 4],
    old_dist_ptr: usize,
    last_dist: usize,
    last_len: usize,
    old_table29: [u8; 404],
    old_table20: [u8; 374],
    rar5_tables: Option<(HuffTable, HuffTable, HuffTable, HuffTable)>,
}

impl SolidState {
    fn new() -> Self {
        Self {
            win: Vec::new(),
            old_dist: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_len: 0,
            old_table29: [0; 404],
            old_table20: [0; 374],
            rar5_tables: None,
        }
    }
    fn reset(&mut self) {
        self.win.clear();
        self.old_dist = [0; 4];
        self.old_dist_ptr = 0;
        self.last_dist = 0;
        self.last_len = 0;
        self.old_table29.fill(0);
        self.old_table20.fill(0);
        self.rar5_tables = None;
    }
    fn trim(&mut self) {
        if self.win.len() > MAX_SOLID_WIN {
            let drop_n = self.win.len() - MAX_SOLID_WIN;
            self.win.drain(..drop_n);
        }
    }
}

fn lz_copy_win(win: &mut Vec<u8>, out: &mut Vec<u8>, dist: usize, len: usize, max_out: usize) -> bool {
    if dist == 0 || dist > win.len() {
        return false;
    }
    let avail = max_out.saturating_sub(out.len());
    let take = len.min(avail);
    for _ in 0..take {
        let b = win[win.len() - dist];
        win.push(b);
        out.push(b);
    }
    true
}

// ============================================================================
// RAR4 (RAR 2.0 & RAR 3.0 — solid & non-solid)
// ============================================================================

fn extract_rar4(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut dyn FnMut(ExtractedItem) -> bool) -> bool {
    let mut encrypted_seen = false;
    let mut scanning = true;
    let mut pos = 7usize;
    let mut total = 0usize;
    let mut seen = 0usize;
    let mut solid = SolidState::new();

    while pos + 7 <= data.len() && seen < max_files {
        let btype = data[pos + 2];
        let flags = u16::from_le_bytes([data[pos + 3], data[pos + 4]]);
        let hsize = u16::from_le_bytes([data[pos + 5], data[pos + 6]]) as usize;
        if hsize < 7 || pos + hsize > data.len() {
            break;
        }
        let add_sz = if (flags & 0x8000) != 0 || btype == 0x74 {
            if pos + 11 > data.len() { break; }
            u32::from_le_bytes([data[pos + 7], data[pos + 8], data[pos + 9], data[pos + 10]]) as u64
        } else {
            0
        };

        if btype == 0x73 {
            if (flags & 0x0080) != 0 {
                encrypted_seen = true;
            }
        } else if btype == 0x74 && hsize >= 32 {
            seen += 1;
            let mut pack_sz = u32::from_le_bytes([data[pos + 7], data[pos + 8], data[pos + 9], data[pos + 10]]) as u64;
            let mut unp_sz = u32::from_le_bytes([data[pos + 11], data[pos + 12], data[pos + 13], data[pos + 14]]) as u64;
            let fcrc = u32::from_le_bytes([data[pos + 16], data[pos + 17], data[pos + 18], data[pos + 19]]);
            let unp_ver = data[pos + 24];
            let method = data[pos + 25];
            let name_sz = u16::from_le_bytes([data[pos + 26], data[pos + 27]]) as usize;
            let is_dir = (flags & 0x00E0) == 0x00E0;
            let is_enc = (flags & 0x0004) != 0;
            let file_solid = (flags & 0x0010) != 0;
            let name_off = if (flags & 0x0100) != 0 && hsize >= 40 {
                let hp = u32::from_le_bytes([data[pos + 32], data[pos + 33], data[pos + 34], data[pos + 35]]) as u64;
                let hu = u32::from_le_bytes([data[pos + 36], data[pos + 37], data[pos + 38], data[pos + 39]]) as u64;
                pack_sz |= hp << 32;
                unp_sz |= hu << 32;
                40
            } else {
                32
            };
            let name = if pos + name_off + name_sz <= pos + hsize {
                let nb = &data[pos + name_off..pos + name_off + name_sz];
                let ascii = nb.split(|&b| b == 0).next().unwrap_or(nb);
                String::from_utf8_lossy(ascii).into_owned()
            } else {
                String::new()
            };
            if is_enc {
                encrypted_seen = true;
            }
            let data_start = pos + hsize;
            let data_end = (data_start as u64).saturating_add(pack_sz).min(data.len() as u64) as usize;
            let packed = &data[data_start..data_end];
            let budget = max_one.min(max_total.saturating_sub(total));

            if !file_solid {
                solid.reset();
            }

            let bytes = if !scanning || is_dir || is_enc || budget == 0 || unp_sz == 0 || unp_sz > budget as u64 {
                Vec::new()
            } else if method == 0x30 {
                let v = packed[..packed.len().min(unp_sz as usize)].to_vec();
                solid.win.extend_from_slice(&v);
                solid.trim();
                v
            } else if unp_ver == 29 && matches!(method, 0x31..=0x35) {
                let v = decompress_rar29(packed, unp_sz as usize, &mut solid).unwrap_or_default();
                solid.trim();
                v
            } else if unp_ver == 20 && matches!(method, 0x31..=0x35) {
                let v = decompress_rar20(packed, unp_sz as usize, &mut solid).unwrap_or_default();
                solid.trim();
                v
            } else {
                Vec::new()
            };

            total += bytes.len();
            if scanning && !is_dir {
                scanning = visit(ExtractedItem {
                    name,
                    compressed_size: pack_sz,
                    crc32: Some(fcrc),
                    encrypted: is_enc,
                    data: bytes,
                });
            }
            pos = data_end;
            continue;
        } else if btype == 0x7b {
            break;
        }

        let step = (hsize as u64).saturating_add(add_sz);
        if step == 0 || (pos as u64).saturating_add(step) > data.len() as u64 {
            break;
        }
        pos += step as usize;
    }
    encrypted_seen
}

/// RAR 3.0 (UnpVer=29) LZSS + Canonical Huffman decompressor (supports solid streams).
fn decompress_rar29(src: &[u8], unp_size: usize, st: &mut SolidState) -> Option<Vec<u8>> {
    const NC: usize = 299;
    const DC: usize = 60;
    const LDC: usize = 17;
    const RC: usize = 28;
    const BC: usize = 20;
    const HUFF_SIZE: usize = NC + DC + LDC + RC; // 404

    const LDECODE: [usize; 28] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224];
    const LBITS: [usize; 28] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5];
    const SD_DECODE: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
    const SD_BITS: [usize; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

    let mut ddecode = [0usize; DC];
    let mut dbits = [0usize; DC];
    let mut dist = 0usize;
    let mut bit_len = 0usize;
    for slot in 0..DC {
        ddecode[slot] = dist;
        dbits[slot] = bit_len;
        dist += 1usize << bit_len;
        if slot >= 3 && (slot & 1) == 1 {
            bit_len += 1;
        }
    }

    let mut br = BitReader::new(src);
    let mut out = Vec::with_capacity(unp_size.min(64 << 10));
    let mut prev_low_dist = 0usize;
    let mut low_dist_rep_count = 0usize;

    let read_tables = |br: &mut BitReader, old_table: &mut [u8; HUFF_SIZE]| -> Option<(HuffTable, HuffTable, HuffTable, HuffTable)> {
        br.align_byte();
        let is_ppm = br.read_bit()? != 0;
        if is_ppm {
            return None;
        }
        let keep_old = br.read_bit()? != 0;
        if !keep_old {
            old_table.fill(0);
        }
        let mut bit_len = [0u8; BC];
        let mut i = 0usize;
        while i < BC {
            let len = br.read_bits(4)? as u8;
            if len == 15 {
                let mut zero_count = br.read_bits(4)? as usize;
                if zero_count == 0 {
                    bit_len[i] = 15;
                    i += 1;
                } else {
                    zero_count += 2;
                    while zero_count > 0 && i < BC {
                        bit_len[i] = 0;
                        i += 1;
                        zero_count -= 1;
                    }
                }
            } else {
                bit_len[i] = len;
                i += 1;
            }
        }
        let bd = HuffTable::build(&bit_len, 7)?;
        let mut table = [0u8; HUFF_SIZE];
        let mut i = 0usize;
        while i < HUFF_SIZE {
            let num = bd.decode(br)?;
            if num < 16 {
                table[i] = ((num as u8).wrapping_add(old_table[i])) & 0x0f;
                i += 1;
            } else if num < 18 {
                let n = if num == 16 { br.read_bits(3)? as usize + 3 } else { br.read_bits(7)? as usize + 11 };
                if i == 0 { return None; }
                let prev = table[i - 1];
                for _ in 0..n {
                    if i >= HUFF_SIZE { break; }
                    table[i] = prev;
                    i += 1;
                }
            } else {
                let n = if num == 18 { br.read_bits(3)? as usize + 3 } else { br.read_bits(7)? as usize + 11 };
                for _ in 0..n {
                    if i >= HUFF_SIZE { break; }
                    table[i] = 0;
                    i += 1;
                }
            }
        }
        *old_table = table;
        let ld = HuffTable::build(&table[..NC], 10)?;
        let dd = HuffTable::build(&table[NC..NC + DC], 8)?;
        let ldd = HuffTable::build(&table[NC + DC..NC + DC + LDC], 6)?;
        let rd = HuffTable::build(&table[NC + DC + LDC..], 7)?;
        Some((ld, dd, ldd, rd))
    };

    let (mut ld, mut dd, mut ldd, mut rd) = read_tables(&mut br, &mut st.old_table29)?;
    let mut guard = 0usize;
    while out.len() < unp_size && guard < unp_size.saturating_mul(4).saturating_add(4096) {
        guard += 1;
        let num = ld.decode(&mut br)?;
        if num < 256 {
            let b = num as u8;
            st.win.push(b);
            out.push(b);
            continue;
        }
        if num >= 271 {
            let idx = num - 271;
            if idx >= LDECODE.len() { return None; }
            let mut length = LDECODE[idx] + 3 + br.read_bits(LBITS[idx])? as usize;
            let dnum = dd.decode(&mut br)?;
            if dnum >= DC { return None; }
            let bits = dbits[dnum];
            let mut distance = ddecode[dnum] + 1;
            if bits > 0 {
                if dnum > 9 {
                    if bits > 4 {
                        distance += (br.read_bits(bits - 4)? as usize) << 4;
                    }
                    if low_dist_rep_count > 0 {
                        low_dist_rep_count -= 1;
                        distance += prev_low_dist;
                    } else {
                        let low = ldd.decode(&mut br)?;
                        if low == 16 {
                            low_dist_rep_count = 15;
                            distance += prev_low_dist;
                        } else {
                            distance += low;
                            prev_low_dist = low;
                        }
                    }
                } else {
                    distance += br.read_bits(bits)? as usize;
                }
            }
            if distance >= 0x2000 {
                length += 1;
                if distance >= 0x40000 {
                    length += 1;
                }
            }
            st.old_dist[st.old_dist_ptr] = distance;
            st.old_dist_ptr = (st.old_dist_ptr + 1) & 3;
            st.last_dist = distance;
            st.last_len = length;
            if !lz_copy_win(&mut st.win, &mut out, distance, length, unp_size) {
                return None;
            }
            continue;
        }
        match num {
            256 => {
                let end_file = br.read_bit()? == 0;
                if end_file {
                    break;
                }
                let new_tbl = br.read_bit()? != 0;
                if new_tbl {
                    let t = read_tables(&mut br, &mut st.old_table29)?;
                    ld = t.0; dd = t.1; ldd = t.2; rd = t.3;
                }
            }
            257 => break,
            258 => {
                if st.last_len > 0 && !lz_copy_win(&mut st.win, &mut out, st.last_dist, st.last_len, unp_size) {
                    return None;
                }
            }
            259..=262 => {
                let dist_idx = num - 259;
                let distance = st.old_dist[st.old_dist_ptr.wrapping_sub(dist_idx + 1) & 3];
                for j in (1..=dist_idx).rev() {
                    let a = st.old_dist_ptr.wrapping_sub(j + 1) & 3;
                    let b = st.old_dist_ptr.wrapping_sub(j) & 3;
                    st.old_dist[a] = st.old_dist[b];
                }
                st.old_dist[st.old_dist_ptr.wrapping_sub(1) & 3] = distance;
                let lnum = rd.decode(&mut br)?;
                if lnum >= LDECODE.len() { return None; }
                let length = LDECODE[lnum] + 2 + br.read_bits(LBITS[lnum])? as usize;
                st.last_dist = distance;
                st.last_len = length;
                if !lz_copy_win(&mut st.win, &mut out, distance, length, unp_size) {
                    return None;
                }
            }
            263..=270 => {
                let idx = num - 263;
                let distance = SD_DECODE[idx] + 1 + br.read_bits(SD_BITS[idx])? as usize;
                st.old_dist[st.old_dist_ptr] = distance;
                st.old_dist_ptr = (st.old_dist_ptr + 1) & 3;
                st.last_dist = distance;
                st.last_len = 2;
                if !lz_copy_win(&mut st.win, &mut out, distance, 2, unp_size) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

/// RAR 2.0 (UnpVer=20) LZSS + Canonical Huffman decompressor (supports solid streams).
fn decompress_rar20(src: &[u8], unp_size: usize, st: &mut SolidState) -> Option<Vec<u8>> {
    const NC20: usize = 298;
    const DC20: usize = 48;
    const RC20: usize = 28;
    const BC20: usize = 19;
    const TOTAL20: usize = NC20 + DC20 + RC20; // 374

    const LDECODE: [usize; 28] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224];
    const LBITS: [usize; 28] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5];
    const DDECODE: [usize; 48] = [
        0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192,
        256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288,
        16384, 24576, 32768, 49152, 65536, 98304, 131072, 196608, 262144, 327680,
        393216, 458752, 524288, 589824, 655360, 720896, 786432, 851968, 917504, 983040,
    ];
    const DBITS: [usize; 48] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
        15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    ];
    const SD_DECODE: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
    const SD_BITS: [usize; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

    let mut br = BitReader::new(src);
    let mut out = Vec::with_capacity(unp_size.min(64 << 10));

    let read_tables20 = |br: &mut BitReader, old_table: &mut [u8; TOTAL20]| -> Option<(HuffTable, HuffTable, HuffTable)> {
        let audio = br.read_bit()? != 0;
        if audio {
            return None;
        }
        let keep_old = br.read_bit()? != 0;
        if !keep_old {
            old_table.fill(0);
        }
        let mut bit_len = [0u8; BC20];
        for b in &mut bit_len {
            *b = br.read_bits(4)? as u8;
        }
        let bd = HuffTable::build(&bit_len, 7)?;
        let mut table = [0u8; TOTAL20];
        let mut i = 0usize;
        while i < TOTAL20 {
            let num = bd.decode(br)?;
            if num < 16 {
                table[i] = ((num as u8).wrapping_add(old_table[i])) & 0x0f;
                i += 1;
            } else if num == 16 {
                let n = br.read_bits(2)? as usize + 3;
                if i == 0 { return None; }
                let prev = table[i - 1];
                for _ in 0..n {
                    if i >= TOTAL20 { break; }
                    table[i] = prev;
                    i += 1;
                }
            } else {
                let n = if num == 17 { br.read_bits(3)? as usize + 3 } else { br.read_bits(7)? as usize + 11 };
                for _ in 0..n {
                    if i >= TOTAL20 { break; }
                    table[i] = 0;
                    i += 1;
                }
            }
        }
        *old_table = table;
        let ld = HuffTable::build(&table[..NC20], 10)?;
        let dd = HuffTable::build(&table[NC20..NC20 + DC20], 8)?;
        let rd = HuffTable::build(&table[NC20 + DC20..], 7)?;
        Some((ld, dd, rd))
    };

    let (mut ld, mut dd, mut rd) = read_tables20(&mut br, &mut st.old_table20)?;
    let mut guard = 0usize;
    while out.len() < unp_size && guard < unp_size.saturating_mul(4).saturating_add(4096) {
        guard += 1;
        let num = ld.decode(&mut br)?;
        if num < 256 {
            let b = num as u8;
            st.win.push(b);
            out.push(b);
            continue;
        }
        if num > 269 {
            let idx = num - 270;
            if idx >= LDECODE.len() { return None; }
            let mut length = LDECODE[idx] + 3 + br.read_bits(LBITS[idx])? as usize;
            let dnum = dd.decode(&mut br)?;
            if dnum >= DC20 { return None; }
            let distance = DDECODE[dnum] + 1 + br.read_bits(DBITS[dnum])? as usize;
            if distance >= 0x2000 {
                length += 1;
                if distance >= 0x40000 {
                    length += 1;
                }
            }
            st.old_dist[st.old_dist_ptr] = distance;
            st.old_dist_ptr = (st.old_dist_ptr + 1) & 3;
            st.last_dist = distance;
            st.last_len = length;
            if !lz_copy_win(&mut st.win, &mut out, distance, length, unp_size) {
                return None;
            }
            continue;
        }
        match num {
            269 => {
                let t = read_tables20(&mut br, &mut st.old_table20)?;
                ld = t.0; dd = t.1; rd = t.2;
            }
            256 => {
                if st.last_len > 0 && !lz_copy_win(&mut st.win, &mut out, st.last_dist, st.last_len, unp_size) {
                    return None;
                }
            }
            257..=260 => {
                let dist_idx = num - 257;
                let distance = st.old_dist[st.old_dist_ptr.wrapping_sub(dist_idx + 1) & 3];
                for j in (1..=dist_idx).rev() {
                    let a = st.old_dist_ptr.wrapping_sub(j + 1) & 3;
                    let b = st.old_dist_ptr.wrapping_sub(j) & 3;
                    st.old_dist[a] = st.old_dist[b];
                }
                st.old_dist[st.old_dist_ptr.wrapping_sub(1) & 3] = distance;
                let lnum = rd.decode(&mut br)?;
                if lnum >= LDECODE.len() { return None; }
                let mut length = LDECODE[lnum] + 2 + br.read_bits(LBITS[lnum])? as usize;
                if distance >= 0x101 {
                    length += 1;
                    if distance >= 0x2000 {
                        length += 1;
                        if distance >= 0x40000 {
                            length += 1;
                        }
                    }
                }
                st.last_dist = distance;
                st.last_len = length;
                if !lz_copy_win(&mut st.win, &mut out, distance, length, unp_size) {
                    return None;
                }
            }
            261..=268 => {
                let idx = num - 261;
                let distance = SD_DECODE[idx] + 1 + br.read_bits(SD_BITS[idx])? as usize;
                st.old_dist[st.old_dist_ptr] = distance;
                st.old_dist_ptr = (st.old_dist_ptr + 1) & 3;
                st.last_dist = distance;
                st.last_len = 2;
                if !lz_copy_win(&mut st.win, &mut out, distance, 2, unp_size) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    if out.is_empty() { None } else { Some(out) }
}

// ============================================================================
// RAR5 (`Rar!\x1A\x07\x01\x00` — solid & non-solid + Delta/E8/E8E9/ARM filters)
// ============================================================================

fn read_vint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *data.get(*pos)?;
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn extract_rar5(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut dyn FnMut(ExtractedItem) -> bool) -> bool {
    let mut encrypted_seen = false;
    let mut scanning = true;
    let mut pos = 8usize;
    let mut total = 0usize;
    let mut seen = 0usize;
    let mut solid = SolidState::new();

    while pos + 7 <= data.len() && seen < max_files {
        pos += 4; // skip CRC32
        let Some(hdr_sz) = read_vint(data, &mut pos) else { break };
        let hdr_start = pos;
        let Some(hdr_end) = hdr_start.checked_add(hdr_sz as usize) else { break };
        if hdr_end > data.len() {
            break;
        }
        let Some(htype) = read_vint(data, &mut pos) else { break };
        let Some(hflags) = read_vint(data, &mut pos) else { break };
        let extra_sz = if (hflags & 0x0001) != 0 {
            match read_vint(data, &mut pos) { Some(v) => v as usize, None => break }
        } else {
            0
        };
        let data_sz = if (hflags & 0x0002) != 0 {
            match read_vint(data, &mut pos) { Some(v) => v, None => break }
        } else {
            0
        };

        if htype == 4 {
            encrypted_seen = true;
            break;
        } else if htype == 5 {
            break;
        } else if htype == 2 {
            seen += 1;
            let Some(fflags) = read_vint(data, &mut pos) else { break };
            let Some(unp_sz) = read_vint(data, &mut pos) else { break };
            let Some(_attr) = read_vint(data, &mut pos) else { break };
            if (fflags & 0x0002) != 0 {
                pos = pos.saturating_add(4);
            }
            let fcrc = if (fflags & 0x0004) != 0 && pos + 4 <= hdr_end {
                let c = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
                pos += 4;
                Some(c)
            } else {
                None
            };
            let Some(comp_info) = read_vint(data, &mut pos) else { break };
            let Some(_host_os) = read_vint(data, &mut pos) else { break };
            let Some(name_len) = read_vint(data, &mut pos) else { break };
            let name_len = (name_len as usize).min(hdr_end.saturating_sub(pos));
            let name = String::from_utf8_lossy(&data[pos..pos + name_len]).into_owned();
            pos += name_len;

            let mut is_enc = false;
            let extra_end = pos.saturating_add(extra_sz).min(hdr_end);
            let mut ep = pos;
            while ep < extra_end {
                let Some(rsz) = read_vint(data, &mut ep) else { break };
                let r_end = ep.saturating_add(rsz as usize).min(extra_end);
                if let Some(rtype) = read_vint(data, &mut ep) {
                    if rtype == 1 {
                        is_enc = true;
                    }
                }
                ep = r_end;
            }
            if is_enc {
                encrypted_seen = true;
            }

            let is_dir = (fflags & 0x0001) != 0;
            let method = ((comp_info >> 7) & 0x07) as u8;
            let is_solid = (comp_info & 0x40) != 0;
            let data_end = (hdr_end as u64).saturating_add(data_sz).min(data.len() as u64) as usize;
            let packed = &data[hdr_end..data_end];
            let budget = max_one.min(max_total.saturating_sub(total));

            if !is_solid {
                solid.reset();
            }

            let bytes = if !scanning || is_dir || is_enc || budget == 0 || unp_sz == 0 || unp_sz > budget as u64 {
                Vec::new()
            } else if method == 0 {
                let v = packed[..packed.len().min(unp_sz as usize)].to_vec();
                solid.win.extend_from_slice(&v);
                solid.trim();
                v
            } else if matches!(method, 1..=5) {
                let v = decompress_rar5(packed, unp_sz as usize, &mut solid).unwrap_or_default();
                solid.trim();
                v
            } else {
                Vec::new()
            };

            total += bytes.len();
            if scanning && !is_dir {
                scanning = visit(ExtractedItem {
                    name,
                    compressed_size: data_sz,
                    crc32: fcrc,
                    encrypted: is_enc,
                    data: bytes,
                });
            }
            pos = data_end;
            continue;
        }

        let next = (hdr_end as u64).saturating_add(data_sz);
        if next <= pos as u64 || next > data.len() as u64 {
            break;
        }
        pos = next as usize;
    }
    encrypted_seen
}

struct Rar5Filter {
    start: usize,
    length: usize,
    ftype: u8,
    channels: usize,
}

fn read_rar5_filter_int(br: &mut BitReader) -> Option<usize> {
    let nbytes = br.read_bits(2)? as usize + 1;
    let mut val = 0usize;
    for i in 0..nbytes {
        let b = br.read_bits(8)? as usize;
        val |= b << (i * 8);
    }
    Some(val)
}

fn apply_rar5_filter(buf: &mut [u8], f: &Rar5Filter) {
    let end = f.start.saturating_add(f.length).min(buf.len());
    if f.start >= end {
        return;
    }
    let slice = &mut buf[f.start..end];
    match f.ftype {
        0 => {
            // Delta filter
            let ch = f.channels.clamp(1, 32);
            let n = slice.len();
            let mut dest = vec![0u8; n];
            let mut src_pos = 0usize;
            for cur_ch in 0..ch {
                let mut prev = 0u8;
                let mut dst_pos = cur_ch;
                while dst_pos < n && src_pos < n {
                    prev = prev.wrapping_sub(slice[src_pos]);
                    src_pos += 1;
                    dest[dst_pos] = prev;
                    dst_pos += ch;
                }
            }
            slice.copy_from_slice(&dest);
        }
        1 | 2 => {
            // E8 (1) and E8E9 (2) x86 call/jump filter
            let check_e9 = f.ftype == 2;
            const FILE_SIZE: u32 = 0x0100_0000;
            let mut i = 0usize;
            while i + 5 <= slice.len() {
                let op = slice[i];
                if op == 0xE8 || (check_e9 && op == 0xE9) {
                    let cur_pos = (f.start + i + 5) as u32;
                    let addr = u32::from_le_bytes([slice[i + 1], slice[i + 2], slice[i + 3], slice[i + 4]]);
                    if (addr as i32) < 0 {
                        if addr.wrapping_add(cur_pos) < 0x8000_0000 {
                            let v = addr.wrapping_add(FILE_SIZE);
                            slice[i + 1..i + 5].copy_from_slice(&v.to_le_bytes());
                        }
                    } else if addr < FILE_SIZE {
                        let v = addr.wrapping_sub(cur_pos);
                        slice[i + 1..i + 5].copy_from_slice(&v.to_le_bytes());
                    }
                    i += 5;
                    continue;
                }
                i += 1;
            }
        }
        3 => {
            // ARM BL (0xEB) branch filter
            let mut i = 0usize;
            while i + 4 <= slice.len() {
                if slice[i + 3] == 0xEB {
                    let off = (slice[i] as u32) | ((slice[i + 1] as u32) << 8) | ((slice[i + 2] as u32) << 16);
                    let adj = off.wrapping_sub(((f.start + i) as u32) / 4);
                    slice[i] = (adj & 0xFF) as u8;
                    slice[i + 1] = ((adj >> 8) & 0xFF) as u8;
                    slice[i + 2] = ((adj >> 16) & 0xFF) as u8;
                }
                i += 4;
            }
        }
        _ => {}
    }
}

/// RAR5 LZSS + Canonical Huffman decompressor (supports solid streams + Delta/E8/E8E9/ARM filters).
fn decompress_rar5(src: &[u8], unp_size: usize, st: &mut SolidState) -> Option<Vec<u8>> {
    const NC: usize = 306;
    const DC: usize = 64;
    const LDC: usize = 16;
    const RC: usize = 44;
    const BC: usize = 20;
    const HUFF_SIZE: usize = NC + DC + LDC + RC; // 430

    fn slot_to_length(br: &mut BitReader, slot: usize) -> Option<usize> {
        let lbits;
        let mut l = 2usize;
        if slot < 8 {
            lbits = 0;
            l += slot;
        } else {
            lbits = slot / 4 - 1;
            l += (4 | (slot & 3)) << lbits;
        }
        if lbits > 0 {
            l += br.read_bits(lbits)? as usize;
        }
        Some(l)
    }

    let mut br = BitReader::new(src);
    let mut out = Vec::with_capacity(unp_size.min(64 << 10));
    let mut filters: Vec<Rar5Filter> = Vec::new();

    for _blk in 0..256 {
        if out.len() >= unp_size || br.bits_left() < 24 {
            break;
        }
        br.align_byte();
        let flags = br.read_bits(8)? as u8;
        let byte_count = ((flags >> 3) & 3) as usize + 1;
        if byte_count == 4 {
            return None;
        }
        let bit_size = (flags & 7) as usize + 1;
        let last_block = (flags & 0x40) != 0;
        let table_present = (flags & 0x80) != 0;
        let saved_csum = br.read_bits(8)? as u8;
        let mut blk_size = 0usize;
        let mut csum = 0x5Au8 ^ flags;
        for i in 0..byte_count {
            let b = br.read_bits(8)? as u8;
            csum ^= b;
            blk_size |= (b as usize) << (i * 8);
        }
        if csum != saved_csum || blk_size == 0 {
            return None;
        }
        let block_start_bit = br.bit_pos;
        let block_end_bit = block_start_bit.saturating_add((blk_size - 1) * 8 + bit_size);

        if table_present {
            let mut bit_len = [0u8; BC];
            let mut i = 0usize;
            while i < BC {
                let len = br.read_bits(4)? as u8;
                if len == 15 {
                    let mut zc = br.read_bits(4)? as usize;
                    if zc == 0 {
                        bit_len[i] = 15;
                        i += 1;
                    } else {
                        zc += 2;
                        while zc > 0 && i < BC {
                            bit_len[i] = 0;
                            i += 1;
                            zc -= 1;
                        }
                    }
                } else {
                    bit_len[i] = len;
                    i += 1;
                }
            }
            let bd = HuffTable::build(&bit_len, 7)?;
            let mut tbl = [0u8; HUFF_SIZE];
            let mut i = 0usize;
            while i < HUFF_SIZE {
                let num = bd.decode(&mut br)?;
                if num < 16 {
                    tbl[i] = num as u8;
                    i += 1;
                } else if num < 18 {
                    let n = if num == 16 { br.read_bits(3)? as usize + 3 } else { br.read_bits(7)? as usize + 11 };
                    if i == 0 { return None; }
                    let prev = tbl[i - 1];
                    for _ in 0..n {
                        if i >= HUFF_SIZE { break; }
                        tbl[i] = prev;
                        i += 1;
                    }
                } else {
                    let n = if num == 18 { br.read_bits(3)? as usize + 3 } else { br.read_bits(7)? as usize + 11 };
                    for _ in 0..n {
                        if i >= HUFF_SIZE { break; }
                        tbl[i] = 0;
                        i += 1;
                    }
                }
            }
            let ld = HuffTable::build(&tbl[..NC], 10)?;
            let dd = HuffTable::build(&tbl[NC..NC + DC], 8)?;
            let ldd = HuffTable::build(&tbl[NC + DC..NC + DC + LDC], 6)?;
            let rd = HuffTable::build(&tbl[NC + DC + LDC..], 7)?;
            st.rar5_tables = Some((ld, dd, ldd, rd));
        }

        let Some((ref ld, ref dd, ref ldd, ref rd)) = st.rar5_tables else { return None };
        let mut guard = 0usize;
        while br.bit_pos < block_end_bit && out.len() < unp_size && guard < unp_size.saturating_mul(4).saturating_add(4096) {
            guard += 1;
            let sym = ld.decode(&mut br)?;
            if sym < 256 {
                let b = sym as u8;
                st.win.push(b);
                out.push(b);
            } else if sym >= 262 {
                let mut length = slot_to_length(&mut br, sym - 262)?;
                let dist_slot = dd.decode(&mut br)?;
                let distance = if dist_slot < 4 {
                    dist_slot + 1
                } else {
                    let db = dist_slot / 2 - 1;
                    let base = (2 | (dist_slot & 1)) << db;
                    let extra = if db >= 4 {
                        let hi = if db > 4 { (br.read_bits(db - 4)? as usize) << 4 } else { 0 };
                        let lo = ldd.decode(&mut br)?;
                        hi | lo
                    } else {
                        br.read_bits(db)? as usize
                    };
                    base + extra + 1
                };
                if distance > 0x100 {
                    length += 1;
                    if distance > 0x2000 {
                        length += 1;
                        if distance > 0x40000 {
                            length += 1;
                        }
                    }
                }
                st.old_dist[3] = st.old_dist[2];
                st.old_dist[2] = st.old_dist[1];
                st.old_dist[1] = st.old_dist[0];
                st.old_dist[0] = distance;
                st.last_len = length;
                if !lz_copy_win(&mut st.win, &mut out, distance, length, unp_size) {
                    return None;
                }
            } else if sym == 256 {
                // RAR5 filter block descriptor: start_rel, length, type (3 bits), optional channels (5 bits for Delta)
                let Some(start_rel) = read_rar5_filter_int(&mut br) else { break };
                let Some(length) = read_rar5_filter_int(&mut br) else { break };
                let Some(ftype) = br.read_bits(3).map(|v| v as u8) else { break };
                let channels = if ftype == 0 {
                    br.read_bits(5).map(|v| v as usize + 1).unwrap_or(1)
                } else {
                    1
                };
                if filters.len() < 64 {
                    filters.push(Rar5Filter {
                        start: out.len().saturating_add(start_rel),
                        length,
                        ftype,
                        channels,
                    });
                }
            } else if sym == 257 {
                if st.last_len > 0 && !lz_copy_win(&mut st.win, &mut out, st.old_dist[0], st.last_len, unp_size) {
                    return None;
                }
            } else {
                let idx = sym - 258;
                let distance = st.old_dist[idx];
                for j in (1..=idx).rev() {
                    st.old_dist[j] = st.old_dist[j - 1];
                }
                st.old_dist[0] = distance;
                let lslot = rd.decode(&mut br)?;
                let length = slot_to_length(&mut br, lslot)?;
                st.last_len = length;
                if !lz_copy_win(&mut st.win, &mut out, distance, length, unp_size) {
                    return None;
                }
            }
        }
        br.bit_pos = block_end_bit;
        if last_block {
            break;
        }
    }
    for f in &filters {
        apply_rar5_filter(&mut out, f);
    }
    if out.is_empty() { None } else { Some(out) }
}
