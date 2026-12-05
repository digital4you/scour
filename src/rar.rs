//! Pure-Rust RAR4 (RAR 2.0 / 2.9) and RAR5 archive parser & decompressor.
//!
//! Zero C dependencies, checked bounds, strict output/file caps, `.cdb` metadata support,
//! and encrypted archive/file detection.
//!
//! Supported:
//! - RAR4 (`Rar!\x1A\x07\x00`): Store (0x30), RAR 2.0 LZSS+Huffman (unpack version 20/26),
//!   RAR 2.9 LZSS+Huffman (unpack version 29/36) with the standard x86 (E8, E8E9), delta, RGB and audio filters
//! - RAR5 (`Rar!\x1A\x07\x01\x00`): Store (method 0), LZSS+Huffman (methods 1..=5) for compression
//!   algorithm versions 0 (RAR 5.0) and 1 (RAR 7.0), with the Delta/E8/E8E9/ARM filters
//! - Solid archives: the history of earlier members is kept up to the dictionary size (at most 64 MiB)
//! - Encrypted header / encrypted entry flagging (`encrypted = true`)
//!
//! Not decoded (the member is passed on with no data): RAR 1.5, RAR 2.0 multimedia blocks,
//! RAR 2.9 PPMd blocks; non-standard RAR 2.9 filter programs and the Itanium filter leave their
//! block unfiltered. A damaged stream yields the bytes decoded before the damage.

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

/// CRC-32 (IEEE), the checksum RAR stores for members; also identifies the standard RAR 2.9 filter programs.
const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c = CRC_TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
    }
    !c
}

// ============================================================================
// Shared MSB-first Bit Reader & Canonical Huffman Decoder
// ============================================================================

#[derive(Clone)]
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
    /// Up to 40 bits (RAR5 distances of compression version 1 carry up to 34 extra bits).
    #[inline]
    fn read_long(&mut self, n: usize) -> Option<u64> {
        if n <= 24 {
            return self.read_bits(n).map(u64::from);
        }
        let hi = self.read_bits(n - 16)? as u64;
        let lo = self.read_bits(16)? as u64;
        Some((hi << 16) | lo)
    }
    /// Up to 16 bits; reads past the end as zero bits (RAR 2.9 filter records are read this way).
    #[inline]
    fn read_padded(&mut self, n: usize) -> u32 {
        let v = (self.peek16() >> (16 - n)) as u32;
        self.consume(n);
        v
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
    /// Builds the decoder for code lengths `lengths` (0 = unused symbol). A table without any
    /// symbol is valid as long as it is never used (e.g. distances in a block of literals);
    /// decoding from it fails.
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
        let mut decode_num = vec![0u16; if total == 0 { 0 } else { lengths.len().max(total) }];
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

const END: &str = "unexpected end of packed data";

/// Reads the 20 code lengths of the code-length alphabet that precedes the RAR 2.9 and RAR5
/// tables: 4 bits each, where 15 followed by a 4-bit count n > 0 stands for n + 2 zero lengths
/// (n = 0 keeps the length 15).
fn read_bc_table(br: &mut BitReader) -> Result<HuffTable, &'static str> {
    let mut bit_len = [0u8; 20];
    let mut i = 0usize;
    while i < bit_len.len() {
        let len = br.read_bits(4).ok_or(END)? as u8;
        if len == 15 {
            let zc = br.read_bits(4).ok_or(END)? as usize;
            if zc == 0 {
                bit_len[i] = 15;
                i += 1;
            } else {
                i = (i + zc + 2).min(bit_len.len());
            }
        } else {
            bit_len[i] = len;
            i += 1;
        }
    }
    HuffTable::build(&bit_len, 7).ok_or("bad code length table")
}

/// Reads `table.len()` code lengths with the code-length alphabet `bd` (RAR 2.9 and RAR5):
/// 0..=15 is a length (RAR 2.9 adds it modulo 16 to the previous table `old`), 16 / 17 repeat
/// the previous length 3 + 3 bits / 11 + 7 bits times, 18 / 19 give as many zero lengths.
fn read_code_lengths(br: &mut BitReader, bd: &HuffTable, table: &mut [u8], old: Option<&[u8]>) -> Result<(), &'static str> {
    let n_all = table.len();
    let mut i = 0usize;
    while i < n_all {
        let num = bd.decode(br).ok_or(END)?;
        if num < 16 {
            table[i] = match old {
                Some(o) => (num as u8).wrapping_add(o[i]) & 0x0f,
                None => num as u8,
            };
            i += 1;
        } else {
            let n = if num == 16 || num == 18 { br.read_bits(3).ok_or(END)? as usize + 3 } else { br.read_bits(7).ok_or(END)? as usize + 11 };
            let v = if num < 18 {
                if i == 0 {
                    return Err("length repeat at table start");
                }
                table[i - 1]
            } else {
                0
            };
            let end = (i + n).min(n_all);
            table[i..end].fill(v);
            i = end;
        }
    }
    Ok(())
}

/// History kept between the members of a solid archive: the dictionary size, at most this.
const MAX_SOLID_WIN: usize = 64 << 20;
/// Filters remembered per member; further ones leave their blocks unfiltered.
const MAX_MEMBER_FILTERS: usize = 1 << 16;
/// RAR 2.9 filter programs defined per solid stream.
const MAX_FILTER_DEFS: usize = 1024;

type Tables3 = (HuffTable, HuffTable, HuffTable);
type Tables4 = (HuffTable, HuffTable, HuffTable, HuffTable);

/// Decoder state carried across the members of a solid archive.
struct SolidState {
    /// Earlier output kept as history, followed by the member being decoded.
    win: Vec<u8>,
    /// A member could not be decoded, so the following solid members cannot be either.
    broken: bool,
    /// RAR 2.9 / RAR5: the four most recent distances, newest first.
    old_dist: [usize; 4],
    /// RAR 2.0: the four most recent distances as a ring (`old_dist20[ptr & 3]` is written next).
    old_dist20: [usize; 4],
    old_dist_ptr: usize,
    last_dist: usize,
    last_len: usize,
    old_table20: [u8; 374],
    tables20: Option<Tables3>,
    old_table29: [u8; 404],
    tables29: Option<Tables4>,
    prev_low_dist: usize,
    low_dist_rep: usize,
    /// RAR 2.9 filter programs: the standard filter each one is (if any) and its last block length.
    filters29: Vec<(Option<FilterKind>, usize)>,
    last_filter29: usize,
    rar5_tables: Option<Tables4>,
}

impl SolidState {
    fn new() -> Self {
        Self {
            win: Vec::new(),
            broken: false,
            old_dist: [0; 4],
            old_dist20: [0; 4],
            old_dist_ptr: 0,
            last_dist: 0,
            last_len: 0,
            old_table20: [0; 374],
            tables20: None,
            old_table29: [0; 404],
            tables29: None,
            prev_low_dist: 0,
            low_dist_rep: 0,
            filters29: Vec::new(),
            last_filter29: 0,
            rar5_tables: None,
        }
    }
    fn reset(&mut self) {
        *self = Self::new();
    }
    #[inline]
    fn push_dist(&mut self, dist: usize, len: usize) {
        self.old_dist.copy_within(0..3, 1);
        self.old_dist[0] = dist;
        self.last_dist = dist;
        self.last_len = len;
    }
    /// Moves `old_dist[idx]` to the front and returns it.
    #[inline]
    fn rep_dist(&mut self, idx: usize) -> usize {
        let d = self.old_dist[idx];
        self.old_dist.copy_within(0..idx, 1);
        self.old_dist[0] = d;
        d
    }
}

/// Copies `len` bytes from `dist` bytes back, stopping at `limit` bytes of history + output.
#[inline]
fn copy_match(win: &mut Vec<u8>, dist: usize, len: usize, limit: usize) -> Result<(), &'static str> {
    if dist == 0 || dist > win.len() {
        return Err("distance beyond decoded data");
    }
    let n = len.min(limit.saturating_sub(win.len()));
    let start = win.len() - dist;
    if dist >= n {
        win.extend_from_within(start..start + n);
    } else {
        win.reserve(n);
        for i in 0..n {
            let b = win[start + i];
            win.push(b);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
enum FilterKind {
    E8,
    E8E9,
    Delta,
    Arm,
    Rgb,
    Audio,
}

/// A filter applied to the member output after decoding (the LZ history stays unfiltered).
/// `start` is the offset from the start of the member.
struct Filter {
    start: usize,
    len: usize,
    kind: FilterKind,
    /// Delta / audio: channels; RGB: line width in bytes.
    p0: u32,
    /// RGB: position of the red byte in a pixel.
    p1: u32,
    /// RAR5 rules (x86 positions wrap at 16 MiB) instead of RAR 2.9 ones.
    rar5: bool,
}

fn apply_filter(out: &mut [u8], f: &Filter) {
    let Some(end) = f.start.checked_add(f.len) else { return };
    if end > out.len() || f.len == 0 {
        return;
    }
    let data = &mut out[f.start..end];
    match f.kind {
        FilterKind::E8 | FilterKind::E8E9 => {
            // The packer made the 32-bit targets of x86 CALL (E8) and, for E8E9, JMP (E9) absolute
            // by adding the position of the address field in the member; undo that for addresses
            // that the forward transform produced (0 .. 16 MiB, or negative but not below -position).
            const FILE_SIZE: u32 = 0x0100_0000;
            let mut i = 0usize;
            while i + 5 <= data.len() {
                let op = data[i];
                if op == 0xE8 || (f.kind == FilterKind::E8E9 && op == 0xE9) {
                    let p = f.start + i + 1;
                    let offset = if f.rar5 { (p % FILE_SIZE as usize) as u32 } else { p as u32 };
                    let addr = u32::from_le_bytes([data[i + 1], data[i + 2], data[i + 3], data[i + 4]]);
                    if addr & 0x8000_0000 != 0 {
                        if addr.wrapping_add(offset) & 0x8000_0000 == 0 {
                            data[i + 1..i + 5].copy_from_slice(&addr.wrapping_add(FILE_SIZE).to_le_bytes());
                        }
                    } else if addr.wrapping_sub(FILE_SIZE) & 0x8000_0000 != 0 {
                        data[i + 1..i + 5].copy_from_slice(&addr.wrapping_sub(offset).to_le_bytes());
                    }
                    i += 5;
                } else {
                    i += 1;
                }
            }
        }
        FilterKind::Delta => {
            // Bytes are stored channel by channel as differences to the previous byte of the channel.
            let ch = f.p0 as usize;
            if ch == 0 {
                return;
            }
            let src = data.to_vec();
            let mut s = 0usize;
            for c in 0..ch {
                let mut prev = 0u8;
                let mut d = c;
                while d < data.len() {
                    prev = prev.wrapping_sub(src[s]);
                    s += 1;
                    data[d] = prev;
                    d += ch;
                }
            }
        }
        FilterKind::Arm => {
            // ARM BL instructions (condition "always", byte 3 = 0xEB) carry absolute word targets.
            let mut i = 0usize;
            while i + 4 <= data.len() {
                if data[i + 3] == 0xEB {
                    let off = (data[i] as u32) | ((data[i + 1] as u32) << 8) | ((data[i + 2] as u32) << 16);
                    let adj = off.wrapping_sub(((f.start + i) as u32) / 4);
                    data[i] = adj as u8;
                    data[i + 1] = (adj >> 8) as u8;
                    data[i + 2] = (adj >> 16) as u8;
                }
                i += 4;
            }
        }
        FilterKind::Rgb => rgb_filter(data, f.p0 as usize, f.p1 as usize),
        FilterKind::Audio => audio_filter(data, f.p0 as usize),
    }
}

/// RAR 2.9 RGB filter: three byte channels; each byte is predicted from its left neighbour or,
/// after the first line of `width` bytes, by the Paeth predictor over left, upper and upper-left
/// neighbours, and stored as prediction minus value; green was then subtracted from red and blue.
fn rgb_filter(data: &mut [u8], width: usize, pos_r: usize) {
    let n = data.len();
    let Some(width) = width.checked_sub(3) else { return };
    if n < 3 || width > n || pos_r > 2 {
        return;
    }
    let src = data.to_vec();
    let mut s = 0usize;
    for c in 0..3 {
        let mut prev = 0i32;
        let mut i = c;
        while i < n {
            let predicted = if i >= width + 3 {
                let upper = data[i - width] as i32;
                let upper_left = data[i - width - 3] as i32;
                let p = prev + upper - upper_left;
                let (pa, pb, pc) = ((p - prev).abs(), (p - upper).abs(), (p - upper_left).abs());
                if pa <= pb && pa <= pc { prev } else if pb <= pc { upper } else { upper_left }
            } else {
                prev
            };
            let v = (predicted as u8).wrapping_sub(src[s]);
            s += 1;
            data[i] = v;
            prev = v as i32;
            i += 3;
        }
    }
    let mut i = pos_r;
    while i + 2 < n {
        let g = data[i + 1];
        data[i] = data[i].wrapping_add(g);
        data[i + 2] = data[i + 2].wrapping_add(g);
        i += 3;
    }
}

/// RAR 2.9 audio filter: per channel, each byte is predicted from the previous byte and the last
/// three deltas with weights K1..K3 that adapt every 32 bytes towards the smallest error sum.
fn audio_filter(data: &mut [u8], channels: usize) {
    let n = data.len();
    if channels == 0 || channels > 128 {
        return;
    }
    let src = data.to_vec();
    let mut s = 0usize;
    for c in 0..channels {
        let (mut prev, mut prev_delta) = (0u32, 0i32);
        let (mut d1, mut d2) = (0i32, 0i32);
        let mut k = [0i32; 3];
        let mut dif = [0u32; 7];
        let mut i = c;
        let mut count = 0usize;
        while i < n {
            let d3 = d2;
            d2 = prev_delta - d1;
            d1 = prev_delta;
            let sum = prev.wrapping_mul(8).wrapping_add((k[0] * d1 + k[1] * d2 + k[2] * d3) as u32);
            let cur = src[s];
            s += 1;
            let v = ((sum >> 3) & 0xff).wrapping_sub(cur as u32);
            data[i] = v as u8;
            prev_delta = (v.wrapping_sub(prev) as u8) as i8 as i32;
            prev = v & 0xff;
            let d = ((cur as i8) as i32) << 3;
            for (j, e) in [d, d - d1, d + d1, d - d2, d + d2, d - d3, d + d3].into_iter().enumerate() {
                dif[j] = dif[j].wrapping_add(e.unsigned_abs());
            }
            if count & 0x1f == 0 {
                let mut best = 0usize;
                for j in 1..7 {
                    if dif[j] < dif[best] {
                        best = j;
                    }
                }
                dif = [0; 7];
                match best {
                    1 if k[0] >= -16 => k[0] -= 1,
                    2 if k[0] < 16 => k[0] += 1,
                    3 if k[1] >= -16 => k[1] -= 1,
                    4 if k[1] < 16 => k[1] += 1,
                    5 if k[2] >= -16 => k[2] -= 1,
                    6 if k[2] < 16 => k[2] += 1,
                    _ => {}
                }
            }
            count += 1;
            i += channels;
        }
    }
}

#[derive(Clone, Copy)]
enum Codec {
    Rar20,
    Rar29,
    /// RAR5; `true` for compression algorithm version 1 (RAR 7.0: 80 distance codes instead of 64).
    Rar5(bool),
}

/// Decodes one compressed member and returns its bytes (filters applied) and, if decoding
/// stopped early, why. `limit` caps the output; `exact` says the member must reach it.
#[allow(clippy::too_many_arguments)]
fn unpack_member(st: &mut SolidState, codec: Codec, packed: &[u8], limit: usize, exact: bool, solid: bool, keep_history: bool, dict: usize) -> (Vec<u8>, Option<&'static str>) {
    if !solid {
        st.reset();
    } else if st.broken {
        return (Vec::new(), Some("earlier member of the solid stream failed"));
    }
    let base = st.win.len();
    let end = base.saturating_add(limit);
    let mut filters = Vec::new();
    let mut res = match codec {
        Codec::Rar20 => decode_rar20(st, packed, end),
        Codec::Rar29 => decode_rar29(st, packed, base, end, &mut filters),
        Codec::Rar5(v1) => decode_rar5(st, packed, base, end, v1, &mut filters),
    };
    if res.is_ok() && exact && st.win.len() < end {
        res = Err("packed data ended before the member size");
    }
    if res.is_err() {
        st.broken = true;
    }
    let mut out = if keep_history {
        let o = st.win[base..].to_vec();
        let keep = dict.clamp(1 << 16, MAX_SOLID_WIN);
        if st.win.len() > keep.saturating_mul(2) {
            let d = st.win.len() - keep;
            st.win.drain(..d);
        }
        o
    } else {
        let mut w = std::mem::take(&mut st.win);
        w.drain(..base);
        w
    };
    // Real archives filter each byte at most once; crafted overlapping filters stop at twice the output.
    let mut work = out.len().saturating_mul(2).saturating_add(1 << 20);
    for f in &filters {
        if f.len > work {
            break;
        }
        work -= f.len;
        apply_filter(&mut out, f);
    }
    (out, res.err())
}

// ============================================================================
// RAR4 (RAR 2.0 & RAR 2.9 — solid & non-solid)
// ============================================================================

fn extract_rar4(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut dyn FnMut(ExtractedItem) -> bool) -> bool {
    let mut encrypted_seen = false;
    let mut scanning = true;
    let mut pos = 7usize;
    let mut total = 0usize;
    let mut seen = 0usize;
    let mut solid = SolidState::new();
    let mut arc_solid = false;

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
            arc_solid = (flags & 0x0008) != 0;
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
                let plain = nb.iter().position(|&b| b == 0).unwrap_or(nb.len());
                let wide = if (flags & 0x0200) != 0 && plain < nb.len() { rar4_unicode_name(nb, &nb[plain + 1..]) } else { String::new() };
                let n = if wide.is_empty() { String::from_utf8_lossy(&nb[..plain]).into_owned() } else { wide };
                // RAR4 headers separate path parts with '\' (also when made on Unix); RAR reports '/'.
                n.replace('\\', "/")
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
            // Dictionary size: 64 KiB << flag bits 5..7.
            let dict = 0x1_0000usize << ((flags >> 5) & 7);
            let codec = match unp_ver {
                20 | 26 => Some(Codec::Rar20),
                29 | 36 => Some(Codec::Rar29),
                _ => None,
            };

            let mut stop = None;
            let bytes = if !scanning || is_dir || is_enc || budget == 0 || unp_sz == 0 || unp_sz > budget as u64 {
                Vec::new()
            } else if method == 0x30 {
                packed[..packed.len().min(unp_sz as usize)].to_vec()
            } else if let (Some(c), 0x31..=0x35) = (codec, method) {
                let (v, why) = unpack_member(&mut solid, c, packed, unp_sz as usize, true, file_solid, arc_solid || file_solid, dict);
                stop = why;
                v
            } else {
                Vec::new()
            };
            if !is_dir && method != 0x30 && bytes.is_empty() && stop.is_none() {
                // A compressed member that was not decoded leaves the solid history incomplete.
                solid.broken = true;
            }

            total += bytes.len();
            // Directories are passed on without data: container signatures see them and count them.
            if scanning {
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

/// RAR 2.9 Unicode file name (file header flag 0x0200): the name field holds the plain name, a
/// zero byte, then a high byte and 2-bit operations, four per flags byte (from the top): 0 = next
/// byte (high byte 0), 1 = next byte with the high byte, 2 = next two bytes (little-endian),
/// 3 = a length byte n and n + 2 characters taken from the same positions of the field (if bit 7
/// of n: n & 0x7F + 2 characters, a correction byte added and the high byte set).
fn rar4_unicode_name(field: &[u8], enc: &[u8]) -> String {
    let mut out: Vec<u16> = Vec::new();
    let Some((&high, mut rest)) = enc.split_first() else { return String::new() };
    let high = (high as u16) << 8;
    let (mut flags, mut fbits) = (0u8, 0u32);
    let next = |r: &mut &[u8]| -> Option<u8> {
        let (&b, t) = r.split_first()?;
        *r = t;
        Some(b)
    };
    'dec: while !rest.is_empty() && out.len() < field.len() {
        if fbits == 0 {
            flags = rest[0];
            rest = &rest[1..];
            fbits = 8;
        }
        let op = flags >> 6;
        flags <<= 2;
        fbits -= 2;
        match op {
            0 => match next(&mut rest) { Some(b) => out.push(b as u16), None => break },
            1 => match next(&mut rest) { Some(b) => out.push(b as u16 | high), None => break },
            2 => match (next(&mut rest), next(&mut rest)) {
                (Some(lo), Some(hi)) => out.push(lo as u16 | (hi as u16) << 8),
                _ => break,
            },
            _ => {
                let Some(n) = next(&mut rest) else { break };
                let corr = if n & 0x80 != 0 { match next(&mut rest) { Some(c) => Some(c), None => break } } else { None };
                for _ in 0..(n & 0x7f) as usize + 2 {
                    let Some(&c) = field.get(out.len()) else { break 'dec };
                    out.push(match corr { Some(k) => c.wrapping_add(k) as u16 | high, None => c as u16 });
                }
            }
        }
    }
    String::from_utf16_lossy(&out)
}

// ============================================================================
// RAR 2.9 (unpack version 29/36): LZSS + Huffman with filters
// ============================================================================

const LDECODE: [usize; 28] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224];
const LBITS: [usize; 28] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5];
const SD_DECODE: [usize; 8] = [0, 4, 8, 16, 32, 64, 128, 192];
const SD_BITS: [usize; 8] = [2, 2, 3, 4, 5, 6, 6, 6];

/// Reads a block header and the Huffman tables of a RAR 2.9 LZ block (byte-aligned): PPMd flag,
/// keep-previous-table flag, then the code lengths as deltas to the previous table.
fn rar29_tables(br: &mut BitReader, old: &mut [u8; 404]) -> Result<Tables4, &'static str> {
    br.align_byte();
    if br.read_bit().ok_or(END)? != 0 {
        return Err("ppmd block (not supported)");
    }
    if br.read_bit().ok_or(END)? == 0 {
        old.fill(0);
    }
    let bd = read_bc_table(br)?;
    let mut table = [0u8; 404];
    read_code_lengths(br, &bd, &mut table, Some(&old[..]))?;
    *old = table;
    let bad = "bad huffman table";
    Ok((
        HuffTable::build(&table[..299], 10).ok_or(bad)?,
        HuffTable::build(&table[299..359], 7).ok_or(bad)?,
        HuffTable::build(&table[359..376], 7).ok_or(bad)?,
        HuffTable::build(&table[376..], 7).ok_or(bad)?,
    ))
}

/// Variable-length number inside a RAR 2.9 filter record: a 2-bit selector for 4, 8, 16 or 32
/// bits; in the 8-bit form, four zero bits introduce a byte b meaning 0xFFFFFF00 | b.
fn filter_num(br: &mut BitReader) -> u32 {
    match br.read_padded(2) {
        0 => br.read_padded(4),
        1 => {
            let v = br.read_padded(8);
            if v >> 4 == 0 {
                0xFFFF_FF00 | ((v & 0x0f) << 4) | br.read_padded(4)
            } else {
                v
            }
        }
        2 => br.read_padded(16),
        _ => {
            let hi = br.read_padded(16);
            (hi << 16) | br.read_padded(16)
        }
    }
}

/// The standard filter programs, recognised by size and CRC-32 (Itanium, 120 bytes, is not run).
fn standard_filter29(code: &[u8]) -> Option<FilterKind> {
    match (code.len(), crc32(code)) {
        (53, 0xAD57_6887) => Some(FilterKind::E8),
        (57, 0x3CD7_E57E) => Some(FilterKind::E8E9),
        (29, 0x0E06_077D) => Some(FilterKind::Delta),
        (149, 0x1C2C_5DC8) => Some(FilterKind::Rgb),
        (216, 0xBC85_E701) => Some(FilterKind::Audio),
        _ => None,
    }
}

/// RAR 2.9 filter record (main symbol 257). A flags byte (bits 0..2: record length), then:
/// filter number if flag 0x80 (0 = forget all, else number + 1; without it the last one), block
/// start relative to the output position (+258 if 0x40), block length if 0x20 (else the filter's
/// previous one), seven-bit register mask and registers if 0x10, and for a new filter its program.
fn rar29_filter(br: &mut BitReader, st: &mut SolidState, out_pos: usize, filters: &mut Vec<Filter>) -> Result<(), &'static str> {
    let first = br.read_bits(8).ok_or(END)?;
    let mut len = (first & 7) as usize + 1;
    if len == 7 {
        len = br.read_bits(8).ok_or(END)? as usize + 7;
    } else if len == 8 {
        len = br.read_bits(16).ok_or(END)? as usize;
    }
    if len == 0 {
        return Err("empty filter record");
    }
    let mut rec = Vec::with_capacity(len);
    for _ in 0..len {
        rec.push(br.read_bits(8).ok_or(END)? as u8);
    }
    let mut cr = BitReader::new(&rec);
    let idx = if first & 0x80 != 0 {
        let n = filter_num(&mut cr) as usize;
        if n == 0 {
            st.filters29.clear();
            0
        } else {
            n - 1
        }
    } else {
        st.last_filter29
    };
    if idx > st.filters29.len() || idx >= MAX_FILTER_DEFS {
        return Err("bad filter number");
    }
    st.last_filter29 = idx;
    let is_new = idx == st.filters29.len();
    if is_new {
        st.filters29.push((None, 0));
    }
    let mut start = filter_num(&mut cr) as usize;
    if first & 0x40 != 0 {
        start += 258;
    }
    let block_len = if first & 0x20 != 0 {
        let l = filter_num(&mut cr) as usize;
        st.filters29[idx].1 = l;
        l
    } else {
        st.filters29[idx].1
    };
    let mut regs = [0u32; 7];
    if first & 0x10 != 0 {
        let mask = cr.read_padded(7);
        for (i, r) in regs.iter_mut().enumerate() {
            if mask & (1 << i) != 0 {
                *r = filter_num(&mut cr);
            }
        }
    }
    if is_new {
        let size = filter_num(&mut cr) as usize;
        if size == 0 || size >= 0x1_0000 || size > rec.len() {
            return Err("bad filter program");
        }
        let code: Vec<u8> = (0..size).map(|_| cr.read_padded(8) as u8).collect();
        st.filters29[idx].0 = standard_filter29(&code);
    }
    let Some(kind) = st.filters29[idx].0 else { return Ok(()) };
    // Limits of the standard programs (they work in a 256 KiB machine memory).
    let ok = match kind {
        FilterKind::E8 | FilterKind::E8E9 => (4..0x2_0000).contains(&block_len),
        FilterKind::Delta => block_len <= 0x2_0000 && (1..=1024).contains(&regs[0]),
        FilterKind::Rgb => (3..=0x2_0000).contains(&block_len),
        FilterKind::Audio => block_len <= 0x2_0000,
        FilterKind::Arm => false,
    };
    if ok && filters.len() < MAX_MEMBER_FILTERS {
        filters.push(Filter { start: out_pos.saturating_add(start), len: block_len, kind, p0: regs[0], p1: regs[1], rar5: false });
    }
    Ok(())
}

/// Distance slots of RAR 2.9: four of 0 extra bits, two each of 1..=15 bits, 14 of 16 bits and 12 of 18 bits (4 MiB).
fn rar29_dist_slots() -> ([usize; 60], [u8; 60]) {
    let mut base = [0usize; 60];
    let mut bits = [0u8; 60];
    let mut slot = 0usize;
    let mut next = 0usize;
    let mut put = |b: u8, n: usize| {
        for _ in 0..n {
            base[slot] = next;
            bits[slot] = b;
            next += 1usize << b;
            slot += 1;
        }
    };
    put(0, 4);
    for b in 1..=15 {
        put(b, 2);
    }
    put(16, 14);
    put(18, 12);
    (base, bits)
}

fn decode_rar29(st: &mut SolidState, src: &[u8], base: usize, end: usize, filters: &mut Vec<Filter>) -> Result<(), &'static str> {
    let mut br = BitReader::new(src);
    let mut tabs = st.tables29.take();
    let r = rar29_run(st, &mut br, &mut tabs, base, end, filters);
    st.tables29 = tabs;
    r
}

fn rar29_run(st: &mut SolidState, br: &mut BitReader, tabs: &mut Option<Tables4>, base: usize, end: usize, filters: &mut Vec<Filter>) -> Result<(), &'static str> {
    let (dbase, dbits) = rar29_dist_slots();
    if tabs.is_none() {
        *tabs = Some(rar29_tables(br, &mut st.old_table29)?);
    }
    loop {
        let Some(t) = tabs.as_ref() else { return Err("no huffman tables") };
        if st.win.len() >= end {
            // In a solid stream a member ends with symbol 256 and a 0 bit; the next bit says
            // whether the following member starts with new tables.
            let mut probe = br.clone();
            if t.0.decode(&mut probe) == Some(256) && probe.read_bit() == Some(0) && probe.read_bit() == Some(1) {
                *tabs = None;
            }
            return Ok(());
        }
        let num = t.0.decode(br).ok_or(END)?;
        if num < 256 {
            st.win.push(num as u8);
            continue;
        }
        if num >= 271 {
            let idx = num - 271;
            if idx >= LDECODE.len() {
                return Err("bad length symbol");
            }
            let mut length = LDECODE[idx] + 3 + br.read_bits(LBITS[idx]).ok_or(END)? as usize;
            let dnum = t.1.decode(br).ok_or(END)?;
            if dnum >= 60 {
                return Err("bad distance symbol");
            }
            let bits = dbits[dnum] as usize;
            let mut distance = dbase[dnum] + 1;
            if bits > 0 {
                if dnum > 9 {
                    if bits > 4 {
                        distance += (br.read_bits(bits - 4).ok_or(END)? as usize) << 4;
                    }
                    if st.low_dist_rep > 0 {
                        st.low_dist_rep -= 1;
                        distance += st.prev_low_dist;
                    } else {
                        let low = t.2.decode(br).ok_or(END)?;
                        if low == 16 {
                            st.low_dist_rep = 15;
                            distance += st.prev_low_dist;
                        } else {
                            distance += low;
                            st.prev_low_dist = low;
                        }
                    }
                } else {
                    distance += br.read_bits(bits).ok_or(END)? as usize;
                }
            }
            if distance >= 0x2000 {
                length += 1;
                if distance >= 0x40000 {
                    length += 1;
                }
            }
            st.push_dist(distance, length);
            copy_match(&mut st.win, distance, length, end)?;
            continue;
        }
        match num {
            256 => {
                if br.read_bit().ok_or(END)? == 1 {
                    *tabs = Some(rar29_tables(br, &mut st.old_table29)?);
                } else {
                    if br.read_bit().ok_or(END)? == 1 {
                        *tabs = None;
                    }
                    return Err("end marker before the member size");
                }
            }
            257 => rar29_filter(br, st, st.win.len() - base, filters)?,
            258 => {
                if st.last_len > 0 {
                    copy_match(&mut st.win, st.last_dist, st.last_len, end)?;
                }
            }
            259..=262 => {
                let distance = st.rep_dist(num - 259);
                let lnum = t.3.decode(br).ok_or(END)?;
                if lnum >= LDECODE.len() {
                    return Err("bad length symbol");
                }
                let length = LDECODE[lnum] + 2 + br.read_bits(LBITS[lnum]).ok_or(END)? as usize;
                st.last_dist = distance;
                st.last_len = length;
                copy_match(&mut st.win, distance, length, end)?;
            }
            263..=270 => {
                let idx = num - 263;
                let distance = SD_DECODE[idx] + 1 + br.read_bits(SD_BITS[idx]).ok_or(END)? as usize;
                st.push_dist(distance, 2);
                copy_match(&mut st.win, distance, 2, end)?;
            }
            _ => return Err("bad main symbol"),
        }
    }
}

// ============================================================================
// RAR 2.0 (unpack version 20/26): LZSS + Huffman
// ============================================================================

/// Huffman tables of a RAR 2.0 block (not byte-aligned): multimedia flag, keep-previous-table
/// flag, 19 code-length lengths of 4 bits, then the code lengths as deltas to the previous table.
fn rar20_tables(br: &mut BitReader, old: &mut [u8; 374]) -> Result<Tables3, &'static str> {
    if br.read_bit().ok_or(END)? != 0 {
        return Err("rar 2.0 multimedia block (not supported)");
    }
    if br.read_bit().ok_or(END)? == 0 {
        old.fill(0);
    }
    let mut bit_len = [0u8; 19];
    for b in &mut bit_len {
        *b = br.read_bits(4).ok_or(END)? as u8;
    }
    let bd = HuffTable::build(&bit_len, 7).ok_or("bad code length table")?;
    let mut table = [0u8; 374];
    let mut i = 0usize;
    while i < table.len() {
        let num = bd.decode(br).ok_or(END)?;
        if num < 16 {
            table[i] = (num as u8).wrapping_add(old[i]) & 0x0f;
            i += 1;
        } else {
            let (n, v) = match num {
                16 => {
                    if i == 0 {
                        return Err("length repeat at table start");
                    }
                    (br.read_bits(2).ok_or(END)? as usize + 3, table[i - 1])
                }
                17 => (br.read_bits(3).ok_or(END)? as usize + 3, 0),
                _ => (br.read_bits(7).ok_or(END)? as usize + 11, 0),
            };
            let e = (i + n).min(table.len());
            table[i..e].fill(v);
            i = e;
        }
    }
    *old = table;
    let bad = "bad huffman table";
    Ok((
        HuffTable::build(&table[..298], 10).ok_or(bad)?,
        HuffTable::build(&table[298..346], 7).ok_or(bad)?,
        HuffTable::build(&table[346..], 7).ok_or(bad)?,
    ))
}

fn decode_rar20(st: &mut SolidState, src: &[u8], end: usize) -> Result<(), &'static str> {
    let mut br = BitReader::new(src);
    let mut tabs = st.tables20.take();
    let r = rar20_run(st, &mut br, &mut tabs, end);
    st.tables20 = tabs;
    r
}

/// RAR 2.0 match: every match (also a repeated one) enters the distance ring as the newest entry.
#[inline]
fn copy20(st: &mut SolidState, dist: usize, len: usize, end: usize) -> Result<(), &'static str> {
    st.old_dist20[st.old_dist_ptr & 3] = dist;
    st.old_dist_ptr = st.old_dist_ptr.wrapping_add(1);
    st.last_dist = dist;
    st.last_len = len;
    copy_match(&mut st.win, dist, len, end)
}

fn rar20_run(st: &mut SolidState, br: &mut BitReader, tabs: &mut Option<Tables3>, end: usize) -> Result<(), &'static str> {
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
    if tabs.is_none() {
        *tabs = Some(rar20_tables(br, &mut st.old_table20)?);
    }
    loop {
        let Some(t) = tabs.as_ref() else { return Err("no huffman tables") };
        if st.win.len() >= end {
            // In a solid stream new tables for the next member may follow the last symbol.
            let mut probe = br.clone();
            if probe.bits_left() >= 40 && t.0.decode(&mut probe) == Some(269) {
                *br = probe;
                *tabs = rar20_tables(br, &mut st.old_table20).ok();
            }
            return Ok(());
        }
        let num = t.0.decode(br).ok_or(END)?;
        if num < 256 {
            st.win.push(num as u8);
            continue;
        }
        if num > 269 {
            let idx = num - 270;
            if idx >= LDECODE.len() {
                return Err("bad length symbol");
            }
            let mut length = LDECODE[idx] + 3 + br.read_bits(LBITS[idx]).ok_or(END)? as usize;
            let dnum = t.1.decode(br).ok_or(END)?;
            if dnum >= DDECODE.len() {
                return Err("bad distance symbol");
            }
            let distance = DDECODE[dnum] + 1 + br.read_bits(DBITS[dnum]).ok_or(END)? as usize;
            if distance >= 0x2000 {
                length += 1;
                if distance >= 0x40000 {
                    length += 1;
                }
            }
            copy20(st, distance, length, end)?;
            continue;
        }
        match num {
            269 => *tabs = Some(rar20_tables(br, &mut st.old_table20)?),
            256 => {
                if st.last_len > 0 {
                    copy20(st, st.last_dist, st.last_len, end)?;
                }
            }
            257..=260 => {
                let distance = st.old_dist20[st.old_dist_ptr.wrapping_sub(num - 256) & 3];
                let lnum = t.2.decode(br).ok_or(END)?;
                if lnum >= LDECODE.len() {
                    return Err("bad length symbol");
                }
                let mut length = LDECODE[lnum] + 2 + br.read_bits(LBITS[lnum]).ok_or(END)? as usize;
                if distance >= 0x101 {
                    length += 1;
                    if distance >= 0x2000 {
                        length += 1;
                        if distance >= 0x40000 {
                            length += 1;
                        }
                    }
                }
                copy20(st, distance, length, end)?;
            }
            261..=268 => {
                let idx = num - 261;
                let distance = SD_DECODE[idx] + 1 + br.read_bits(SD_BITS[idx]).ok_or(END)? as usize;
                copy20(st, distance, 2, end)?;
            }
            _ => return Err("bad main symbol"),
        }
    }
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

/// Reads the Quick Open record that a RAR5 main header's locator points to: copies of file headers,
/// each in a block "CRC-32, size, flags, offset back from this header, length, header bytes".
/// RAR's own reader takes headers from these copies instead of the archive positions they stand
/// for (observed: names come from a copy whose block CRC is right, also when the header at the
/// position differs); a block with a wrong CRC ends the list.
fn rar5_quick_open(data: &[u8], at: usize) -> Vec<(usize, &[u8])> {
    let mut out = Vec::new();
    let mut p = at.saturating_add(4);
    let Some(hsz) = read_vint(data, &mut p) else { return out };
    let hend = p.saturating_add(hsz as usize);
    if hend > data.len() {
        return out;
    }
    let (Some(htype), Some(hflags)) = (read_vint(data, &mut p), read_vint(data, &mut p)) else { return out };
    if htype != 3 || (hflags & 0x0002) == 0 || ((hflags & 0x0001) != 0 && read_vint(data, &mut p).is_none()) {
        return out;
    }
    let Some(dsz) = read_vint(data, &mut p) else { return out };
    let Some(fflags) = read_vint(data, &mut p) else { return out };
    if read_vint(data, &mut p).is_none() || read_vint(data, &mut p).is_none() {
        return out;
    }
    p += if (fflags & 0x0002) != 0 { 4 } else { 0 } + if (fflags & 0x0004) != 0 { 4 } else { 0 };
    let (Some(_), Some(_), Some(nl)) = (read_vint(data, &mut p), read_vint(data, &mut p), read_vint(data, &mut p)) else { return out };
    if nl != 2 || data.get(p..p + 2) != Some(&b"QO"[..]) {
        return out;
    }
    let dend = hend.saturating_add(dsz as usize).min(data.len());
    let mut q = hend;
    while q + 4 < dend && out.len() < 4 * MAX_RAR_ENTRIES {
        let crc = u32::from_le_bytes([data[q], data[q + 1], data[q + 2], data[q + 3]]);
        let mut r = q + 4;
        let Some(bsz) = read_vint(data, &mut r) else { break };
        let bend = r.saturating_add(bsz as usize);
        if bend > dend || crc32(&data[q + 4..bend]) != crc {
            break;
        }
        let (Some(_), Some(off), Some(len)) = (read_vint(data, &mut r), read_vint(data, &mut r), read_vint(data, &mut r)) else { break };
        let end = r.saturating_add(len as usize);
        if end > bend {
            break;
        }
        if let Some(hp) = at.checked_sub(off as usize) {
            out.push((hp, &data[r..end]));
        }
        q = bend;
    }
    out
}

fn extract_rar5(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut dyn FnMut(ExtractedItem) -> bool) -> bool {
    let mut encrypted_seen = false;
    let mut scanning = true;
    let mut at = 8usize;
    let mut total = 0usize;
    let mut seen = 0usize;
    let mut solid = SolidState::new();
    let mut arc_solid = false;
    let mut quick_open: Vec<(usize, &[u8])> = Vec::new();

    while at + 7 <= data.len() && seen < max_files {
        let hpos = at;
        // Header bytes: the Quick Open copy for this position if there is one, else the archive's.
        let hb = quick_open.iter().find(|(p, _)| *p == hpos).map_or(&data[hpos..], |(_, c)| *c);
        let mut pos = 4usize; // skip CRC32
        let Some(hdr_sz) = read_vint(hb, &mut pos) else { break };
        let hdr_start = pos;
        let Some(hdr_end) = hdr_start.checked_add(hdr_sz as usize) else { break };
        if hdr_end > hb.len() {
            break;
        }
        let Some(htype) = read_vint(hb, &mut pos) else { break };
        let Some(hflags) = read_vint(hb, &mut pos) else { break };
        let extra_sz = if (hflags & 0x0001) != 0 {
            match read_vint(hb, &mut pos) { Some(v) => v as usize, None => break }
        } else {
            0
        };
        let data_sz = if (hflags & 0x0002) != 0 {
            match read_vint(hb, &mut pos) { Some(v) => v, None => break }
        } else {
            0
        };
        // Data area, in archive positions.
        let data_start = hpos + hdr_end;

        if htype == 1 {
            // Main archive header: archive flags (0x0002 volume number follows, 0x0004 solid), then
            // extra records; the locator (type 1, flag 0x0001) gives the Quick Open record's offset.
            let Some(af) = read_vint(hb, &mut pos) else { break };
            arc_solid = (af & 0x0004) != 0;
            if (af & 0x0002) != 0 && read_vint(hb, &mut pos).is_none() {
                break;
            }
            let extra_end = hdr_end.min(pos.saturating_add(extra_sz));
            let mut ep = pos;
            while ep < extra_end {
                let Some(rsz) = read_vint(hb, &mut ep) else { break };
                let r_end = ep.saturating_add(rsz as usize).min(extra_end);
                if read_vint(hb, &mut ep) == Some(1)
                    && let Some(lf) = read_vint(hb, &mut ep)
                    && (lf & 0x0001) != 0
                    && let Some(off) = read_vint(hb, &mut ep).filter(|&o| o > 0)
                {
                    quick_open = rar5_quick_open(data, hpos.saturating_add(off as usize));
                }
                ep = r_end;
            }
        } else if htype == 4 {
            encrypted_seen = true;
            break;
        } else if htype == 5 {
            break;
        } else if htype == 2 {
            seen += 1;
            let Some(fflags) = read_vint(hb, &mut pos) else { break };
            let Some(unp_sz) = read_vint(hb, &mut pos) else { break };
            let Some(_attr) = read_vint(hb, &mut pos) else { break };
            if (fflags & 0x0002) != 0 {
                pos = pos.saturating_add(4);
            }
            let fcrc = if (fflags & 0x0004) != 0 && pos + 4 <= hdr_end {
                let c = u32::from_le_bytes([hb[pos], hb[pos + 1], hb[pos + 2], hb[pos + 3]]);
                pos += 4;
                Some(c)
            } else {
                None
            };
            let Some(comp_info) = read_vint(hb, &mut pos) else { break };
            let Some(_host_os) = read_vint(hb, &mut pos) else { break };
            let Some(name_len) = read_vint(hb, &mut pos) else { break };
            let name_len = (name_len as usize).min(hdr_end.saturating_sub(pos));
            let name = String::from_utf8_lossy(&hb[pos..pos + name_len]).into_owned();
            pos += name_len;

            let mut is_enc = false;
            let extra_end = pos.saturating_add(extra_sz).min(hdr_end);
            let mut ep = pos;
            while ep < extra_end {
                let Some(rsz) = read_vint(hb, &mut ep) else { break };
                let r_end = ep.saturating_add(rsz as usize).min(extra_end);
                if read_vint(hb, &mut ep) == Some(1) {
                    is_enc = true;
                }
                ep = r_end;
            }
            if is_enc {
                encrypted_seen = true;
            }
            let is_dir = (fflags & 0x0001) != 0;
            // Compression information: bits 0..5 algorithm version, bit 6 solid, bits 7..9 method,
            // bits 10..14 dictionary size (128 KiB << n), bits 15..19 (version 1) n/32 more of it.
            let algo = comp_info & 0x3f;
            let method = ((comp_info >> 7) & 0x07) as u8;
            let is_solid = (comp_info & 0x40) != 0;
            let dict_base = 0x2_0000u64 << ((comp_info >> 10) & 0x1f);
            let dict = dict_base + if algo == 1 { dict_base / 32 * ((comp_info >> 15) & 0x1f) } else { 0 };
            // Flag 0x0008: unpacked size unknown; decode until the stream ends.
            let size_known = (fflags & 0x0008) == 0;
            let data_end = (data_start as u64).saturating_add(data_sz).min(data.len() as u64) as usize;
            let packed = data.get(data_start..data_end).unwrap_or(&[]);
            let budget = max_one.min(max_total.saturating_sub(total));

            let mut stop = None;
            let bytes = if !scanning || is_dir || is_enc || budget == 0 || unp_sz == 0 || (size_known && unp_sz > budget as u64) {
                Vec::new()
            } else if method == 0 {
                packed[..packed.len().min(unp_sz.min(budget as u64) as usize)].to_vec()
            } else if matches!(method, 1..=5) && algo <= 1 {
                let limit = if size_known { unp_sz as usize } else { budget };
                let dict = usize::try_from(dict).unwrap_or(usize::MAX);
                let (v, why) = unpack_member(&mut solid, Codec::Rar5(algo == 1), packed, limit, size_known, is_solid, arc_solid || is_solid, dict);
                stop = why;
                v
            } else {
                Vec::new()
            };
            if !is_dir && method != 0 && bytes.is_empty() && stop.is_none() {
                // A compressed member that was not decoded leaves the solid history incomplete.
                solid.broken = true;
            }

            total += bytes.len();
            // Directories are passed on without data: container signatures see them and count them.
            if scanning {
                scanning = visit(ExtractedItem {
                    name,
                    compressed_size: data_sz,
                    crc32: fcrc,
                    encrypted: is_enc,
                    data: bytes,
                });
            }
            at = data_end.max(data_start);
            continue;
        }

        let next = (data_start as u64).saturating_add(data_sz);
        if next <= hpos as u64 || next > data.len() as u64 {
            break;
        }
        at = next as usize;
    }
    encrypted_seen
}

/// Filter record of RAR5 (main symbol 256): block start relative to the output position and block
/// length (each 1..4 little-endian bytes, count in 2 bits), 3-bit type, for Delta 5 bits channels - 1.
fn read_rar5_filter_int(br: &mut BitReader) -> Option<usize> {
    let nbytes = br.read_bits(2)? as usize + 1;
    let mut val = 0usize;
    for i in 0..nbytes {
        let b = br.read_bits(8)? as usize;
        val |= b << (i * 8);
    }
    Some(val)
}

fn rar5_slot_to_length(br: &mut BitReader, slot: usize) -> Option<usize> {
    if slot < 8 {
        return Some(2 + slot);
    }
    let lbits = slot / 4 - 1;
    Some(2 + ((4 | (slot & 3)) << lbits) + br.read_bits(lbits)? as usize)
}

fn decode_rar5(st: &mut SolidState, src: &[u8], base: usize, end: usize, v1: bool, filters: &mut Vec<Filter>) -> Result<(), &'static str> {
    let mut br = BitReader::new(src);
    let mut tabs = st.rar5_tables.take();
    let r = rar5_run(st, &mut br, &mut tabs, base, end, v1, filters);
    st.rar5_tables = tabs;
    r
}

/// RAR5 LZSS + Huffman: byte-aligned blocks, each with a header (flags, check byte, 1..3 size
/// bytes; flags bits 0..2 = bits used in the last byte - 1, bits 3..4 = size bytes - 1, bit 6 =
/// last block, bit 7 = tables follow).
fn rar5_run(st: &mut SolidState, br: &mut BitReader, tabs: &mut Option<Tables4>, base: usize, end: usize, v1: bool, filters: &mut Vec<Filter>) -> Result<(), &'static str> {
    const NC: usize = 306;
    const LDC: usize = 16;
    const RC: usize = 44;
    let dc = if v1 { 80 } else { 64 };

    while st.win.len() < end {
        br.align_byte();
        let flags = br.read_bits(8).ok_or(END)? as u8;
        let byte_count = ((flags >> 3) & 3) as usize + 1;
        if byte_count == 4 {
            return Err("bad block header");
        }
        let bit_size = (flags & 7) as usize + 1;
        let last_block = (flags & 0x40) != 0;
        let table_present = (flags & 0x80) != 0;
        let saved_csum = br.read_bits(8).ok_or(END)? as u8;
        let mut blk_size = 0usize;
        let mut csum = 0x5Au8 ^ flags;
        for i in 0..byte_count {
            let b = br.read_bits(8).ok_or(END)? as u8;
            csum ^= b;
            blk_size |= (b as usize) << (i * 8);
        }
        if csum != saved_csum || blk_size == 0 {
            return Err("bad block header");
        }
        let block_end_bit = br.bit_pos.saturating_add((blk_size - 1) * 8 + bit_size);

        if table_present {
            let bd = read_bc_table(br)?;
            let mut tbl = [0u8; NC + 80 + LDC + RC];
            let size = NC + dc + LDC + RC;
            read_code_lengths(br, &bd, &mut tbl[..size], None)?;
            let bad = "bad huffman table";
            *tabs = Some((
                HuffTable::build(&tbl[..NC], 10).ok_or(bad)?,
                HuffTable::build(&tbl[NC..NC + dc], 7).ok_or(bad)?,
                HuffTable::build(&tbl[NC + dc..NC + dc + LDC], 7).ok_or(bad)?,
                HuffTable::build(&tbl[NC + dc + LDC..size], 7).ok_or(bad)?,
            ));
        }
        let Some((ld, dd, ldd, rd)) = tabs.as_ref() else { return Err("no huffman tables") };

        while br.bit_pos < block_end_bit && st.win.len() < end {
            let sym = ld.decode(br).ok_or(END)?;
            if sym < 256 {
                st.win.push(sym as u8);
            } else if sym >= 262 {
                let mut length = rar5_slot_to_length(br, sym - 262).ok_or(END)?;
                let slot = dd.decode(br).ok_or(END)?;
                let distance: u64 = if slot < 4 {
                    slot as u64 + 1
                } else {
                    let dbits = slot / 2 - 1;
                    let mut d = ((2 | (slot & 1)) as u64) << dbits;
                    if dbits >= 4 {
                        if dbits > 4 {
                            d += br.read_long(dbits - 4).ok_or(END)? << 4;
                        }
                        d += ldd.decode(br).ok_or(END)? as u64;
                    } else {
                        d += br.read_bits(dbits).ok_or(END)? as u64;
                    }
                    d + 1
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
                let distance = usize::try_from(distance).map_err(|_| "distance beyond decoded data")?;
                st.push_dist(distance, length);
                copy_match(&mut st.win, distance, length, end)?;
            } else if sym == 256 {
                let start = read_rar5_filter_int(br).ok_or(END)?;
                let length = read_rar5_filter_int(br).ok_or(END)?;
                let ftype = br.read_bits(3).ok_or(END)?;
                let channels = if ftype == 0 { br.read_bits(5).ok_or(END)? + 1 } else { 0 };
                let kind = match ftype {
                    0 => Some(FilterKind::Delta),
                    1 => Some(FilterKind::E8),
                    2 => Some(FilterKind::E8E9),
                    3 => Some(FilterKind::Arm),
                    _ => None,
                };
                // Blocks over 4 MiB are not filtered.
                if let Some(kind) = kind
                    && length <= 0x40_0000
                    && filters.len() < MAX_MEMBER_FILTERS
                {
                    let at = (st.win.len() - base).saturating_add(start);
                    filters.push(Filter { start: at, len: length, kind, p0: channels, p1: 0, rar5: true });
                }
            } else if sym == 257 {
                if st.last_len > 0 {
                    copy_match(&mut st.win, st.old_dist[0], st.last_len, end)?;
                }
            } else {
                let distance = st.rep_dist(sym - 258);
                let lslot = rd.decode(br).ok_or(END)?;
                let length = rar5_slot_to_length(br, lslot).ok_or(END)?;
                st.last_len = length;
                copy_match(&mut st.win, distance, length, end)?;
            }
        }
        br.bit_pos = block_end_bit;
        if last_block {
            break;
        }
    }
    Ok(())
}
