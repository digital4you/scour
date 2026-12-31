//! LZX decompression as used by Microsoft cabinets (`.cab`, compression type 3) and compiled HTML help
//! (`.chm`, the `MSCompressed` content section), written from the public format descriptions.
//!
//! The input is a bitstream of 16-bit little-endian words, each read from its most significant bit. A stream
//! starts with one bit (and a 32-bit size if it is set) that turns on the E8 call translation, then holds
//! blocks: 3 bits block type (1 verbatim, 2 aligned offset, 3 uncompressed) and 24 bits uncompressed block
//! size. Verbatim and aligned blocks send their Huffman code lengths as differences to the previous block's
//! (each part behind its own 20-symbol pre-tree); uncompressed blocks are aligned to a 16-bit word, carry the
//! three repeated offsets and the raw bytes, padded to an even length. The output is cut into 32 KiB frames:
//! after each frame the bitstream is realigned to a 16-bit word, and E8 translation is undone per frame.
//! Compiled HTML help resets the decoder (repeated offsets, code lengths, translation header) every fixed
//! number of frames; the window contents stay.
//!
//! Every length is checked against the input and against the requested output size, matches must lie inside
//! the decoded data, and the work per output byte is bounded: corrupt input ends decoding early.

pub(crate) const FRAME: usize = 32768;
const MAIN_MAX: usize = 256 + 8 * 50;
const LEN_SYMS: usize = 249;

/// A canonical Huffman code (shorter codes first, equal lengths in symbol order), decoded from a 16-bit
/// look-ahead whose first bit is the highest. A code made with `single` decodes its one symbol from no bits.
pub(crate) struct Huffman {
    count: [u16; 17],
    sym: Vec<u16>,
    single: Option<u16>,
}

impl Huffman {
    /// None if a length is above 16 or the lengths over-subscribe the code space; incomplete codes are kept
    /// (an unused code then fails to decode).
    pub(crate) fn new(lens: &[u8]) -> Option<Huffman> {
        let mut count = [0u16; 17];
        for &l in lens {
            if l > 16 {
                return None;
            }
            count[l as usize] = count[l as usize].saturating_add(1);
        }
        count[0] = 0;
        let mut left: i64 = 1;
        for &c in &count[1..] {
            left = (left << 1) - c as i64;
            if left < 0 {
                return None;
            }
        }
        let mut offs = [0usize; 17];
        for len in 1..16 {
            offs[len + 1] = offs[len] + count[len] as usize;
        }
        let mut sym = vec![0u16; offs[16] + count[16] as usize];
        for (s, &l) in lens.iter().enumerate() {
            if l != 0 {
                sym[offs[l as usize]] = s as u16;
                offs[l as usize] += 1;
            }
        }
        Some(Huffman { count, sym, single: None })
    }

    pub(crate) fn single(s: u16) -> Huffman {
        Huffman { count: [0; 17], sym: Vec::new(), single: Some(s) }
    }

    /// The symbol at the start of `bits` (the next 16 input bits, first bit highest) and its code length.
    pub(crate) fn decode(&self, bits: u32) -> Option<(u16, u32)> {
        if let Some(s) = self.single {
            return Some((s, 0));
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=16u32 {
            code |= ((bits >> (16 - len)) & 1) as i32;
            let c = self.count[len as usize] as i32;
            if code - first < c {
                return self.sym.get((index + code - first) as usize).map(|&s| (s, len));
            }
            index += c;
            first = (first + c) << 1;
            code <<= 1;
        }
        None
    }
}

/// 16-bit little-endian words, most significant bit first; reads past the end give zero bits (the caller
/// stops once `overrun` reports more than a few bytes of them).
struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    buf: u64,
    n: u32,
}

impl<'a> Bits<'a> {
    fn refill(&mut self) {
        while self.n <= 48 {
            let lo = self.d.get(self.pos).copied().unwrap_or(0) as u64;
            let hi = self.d.get(self.pos.wrapping_add(1)).copied().unwrap_or(0) as u64;
            self.buf |= (lo | hi << 8) << (48 - self.n);
            self.pos = self.pos.saturating_add(2);
            self.n += 16;
        }
    }

    fn peek16(&mut self) -> u32 {
        self.refill();
        (self.buf >> 48) as u32
    }

    fn skip(&mut self, k: u32) {
        self.refill();
        self.buf = if k >= 64 { 0 } else { self.buf << k };
        self.n -= k.min(self.n);
    }

    fn read(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        self.refill();
        let v = (self.buf >> (64 - k)) as u32;
        self.skip(k);
        v
    }

    /// The next unread byte (only meaningful at a word boundary).
    fn byte_pos(&self) -> usize {
        self.pos.saturating_sub((self.n / 8) as usize)
    }

    fn set_byte_pos(&mut self, p: usize) {
        self.pos = p;
        self.buf = 0;
        self.n = 0;
    }

    fn overrun(&self) -> bool {
        self.pos.saturating_mul(8).saturating_sub(self.n as usize) > self.d.len().saturating_add(4).saturating_mul(8)
    }
}

/// Reads the code lengths `lens[first..last]` as differences to their previous values behind a pre-tree;
/// runs may write past `last` (into the rest of `lens`), as the format's run codes allow.
fn read_lens(b: &mut Bits<'_>, lens: &mut [u8], first: usize, last: usize) -> Option<()> {
    let mut pre = [0u8; 20];
    for p in pre.iter_mut() {
        *p = b.read(4) as u8;
    }
    let pt = Huffman::new(&pre)?;
    let mut i = first;
    while i < last {
        let (z, l) = pt.decode(b.peek16())?;
        b.skip(l);
        let (run, val) = match z {
            0..=16 => (1, ((lens[i] as i32 - z as i32 + 17) % 17) as u8),
            17 => (4 + b.read(4) as usize, 0),
            18 => (20 + b.read(5) as usize, 0),
            _ => {
                let run = 4 + b.read(1) as usize;
                let (z, l) = pt.decode(b.peek16())?;
                b.skip(l);
                if z > 16 {
                    return None;
                }
                (run, ((lens[i] as i32 - z as i32 + 17) % 17) as u8)
            }
        };
        let end = (i + run).min(lens.len());
        lens[i..end].fill(val);
        i += run;
        if b.overrun() {
            return None;
        }
    }
    Some(())
}

fn position_slots(window_bits: u32) -> Option<usize> {
    Some(match window_bits {
        15 => 30,
        16 => 32,
        17 => 34,
        18 => 36,
        19 => 38,
        20 => 42,
        21 => 50,
        _ => return None,
    })
}

/// Decompresses one LZX stream with a window of `2^window_bits` bytes (15 to 21) into at most `out_len`
/// bytes. `reset_frames` (0 for none) resets the decoder state every that many 32 KiB frames, and
/// `frame_offsets` (may be empty) gives the input offset of each frame, from which decoding resumes at the next
/// reset point after an error. Returns the output (E8 translation undone) and the output ranges that did not
/// decode: from the start of a frame that failed to the next reset point (or the end, where decoding stops;
/// the bytes decoded before the error are kept there). Skipped ranges are zero bytes.
pub(crate) fn decompress(input: &[u8], window_bits: u32, out_len: usize, reset_frames: usize, frame_offsets: &[u64]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let Some(slots) = position_slots(window_bits) else { return (Vec::new(), vec![(0, out_len)]) };
    let main_size = 256 + 8 * slots;
    // position slot s: extra bits 0 for s < 4, then (s - 2) / 2 up to 17; bases follow from them
    let extra: [u32; 51] = std::array::from_fn(|s| if s < 4 { 0 } else { (((s - 2) / 2) as u32).min(17) });
    let mut base = [0u32; 51];
    for s in 1..51 {
        base[s] = base[s - 1] + (1 << extra[s - 1]);
    }

    let mut out: Vec<u8> = Vec::with_capacity(out_len.min(64 << 20));
    let mut bad: Vec<(usize, usize)> = Vec::new();
    let mut b = Bits { d: input, pos: 0, buf: 0, n: 0 };
    let mut main_len = [0u8; MAIN_MAX];
    let mut len_len = [0u8; LEN_SYMS];
    let mut r = [1u32; 3];
    let mut header_read = false;
    let mut e8: Vec<(usize, i64)> = Vec::new();
    let (mut btype, mut brem, mut blen) = (0u32, 0usize, 0usize);
    let mut bpos = 0usize; // byte position inside an uncompressed block
    let mut main = Huffman::single(0);
    let mut length = Huffman::single(0);
    let mut aligned = Huffman::single(0);
    let mut frame = 0usize;

    'frames: while out.len() < out_len {
        let mut failed = false;
        if reset_frames != 0 && frame.is_multiple_of(reset_frames) && frame > 0 {
            // a block must not run across a reset point
            failed = brem != 0;
            main_len = [0; MAIN_MAX];
            len_len = [0; LEN_SYMS];
            r = [1; 3];
            header_read = false;
            brem = 0;
        }
        if !header_read && !failed {
            header_read = true;
            let size = if b.read(1) == 1 { (b.read(16) << 16 | b.read(16)) as i32 as i64 } else { 0 };
            e8.push((out.len(), size));
        }
        let frame_end = ((frame + 1) * FRAME).min(out_len);
        'inner: while out.len() < frame_end && !failed {
            if brem == 0 {
                btype = b.read(3);
                blen = (b.read(16) << 8 | b.read(8)) as usize;
                brem = blen;
                match btype {
                    1 | 2 => {
                        if btype == 2 {
                            let mut al = [0u8; 8];
                            for a in al.iter_mut() {
                                *a = b.read(3) as u8;
                            }
                            match Huffman::new(&al) {
                                Some(t) => aligned = t,
                                None => failed = true,
                            }
                        }
                        let trees = !failed
                            && read_lens(&mut b, &mut main_len, 0, 256).is_some()
                            && read_lens(&mut b, &mut main_len, 256, main_size).is_some()
                            && read_lens(&mut b, &mut len_len, 0, LEN_SYMS).is_some();
                        match (trees, Huffman::new(&main_len[..main_size]), Huffman::new(&len_len)) {
                            (true, Some(m), Some(l)) => {
                                main = m;
                                length = l;
                            }
                            _ => failed = true,
                        }
                    }
                    3 => {
                        let pad = if b.n.is_multiple_of(16) { 16 } else { b.n % 16 };
                        b.skip(pad);
                        let p = b.byte_pos();
                        match input.get(p..p.saturating_add(12)) {
                            Some(rs) => {
                                for (k, c) in rs.as_chunks::<4>().0.iter().enumerate() {
                                    r[k] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
                                }
                                bpos = p + 12;
                            }
                            None => failed = true,
                        }
                    }
                    _ => failed = true,
                }
                failed |= b.overrun();
                continue 'inner;
            }
            if btype == 3 {
                let n = brem.min(frame_end - out.len());
                let raw = input.get(bpos..).unwrap_or(&[]);
                let k = n.min(raw.len());
                out.extend_from_slice(&raw[..k]);
                bpos += k;
                brem -= k;
                failed = k < n;
                if brem == 0 {
                    b.set_byte_pos(bpos + (blen & 1));
                }
                continue 'inner;
            }
            let Some((sym, l)) = main.decode(b.peek16()) else {
                failed = true;
                break 'inner;
            };
            b.skip(l);
            if sym < 256 {
                out.push(sym as u8);
                brem -= 1;
            } else {
                let s = sym as usize - 256;
                let mut mlen = s & 7;
                if mlen == 7 {
                    let Some((ls, l)) = length.decode(b.peek16()) else {
                        failed = true;
                        break 'inner;
                    };
                    b.skip(l);
                    mlen += ls as usize;
                }
                mlen += 2;
                let slot = s >> 3;
                let dist = match slot {
                    0 => r[0],
                    1 => {
                        r.swap(0, 1);
                        r[0]
                    }
                    2 => {
                        r.swap(0, 2);
                        r[0]
                    }
                    _ => {
                        let x = extra[slot];
                        let v = if btype == 2 && x >= 3 {
                            let hi = b.read(x - 3) << 3;
                            let Some((a, l)) = aligned.decode(b.peek16()) else {
                                failed = true;
                                break 'inner;
                            };
                            b.skip(l);
                            hi + a as u32
                        } else {
                            b.read(x)
                        };
                        let d = base[slot] - 2 + v;
                        r = [d, r[0], r[1]];
                        d
                    }
                } as usize;
                if mlen > brem || dist == 0 || dist > out.len() {
                    failed = true;
                    break 'inner;
                }
                let from = out.len() - dist;
                if dist >= mlen {
                    out.extend_from_within(from..from + mlen);
                } else {
                    for k in 0..mlen {
                        let c = out[from + k];
                        out.push(c);
                    }
                }
                brem -= mlen;
            }
            failed |= b.overrun();
        }
        if failed {
            // resume at the next reset point the input offsets give, if any
            let start = frame * FRAME;
            let next = frame.checked_div(reset_frames).map_or(usize::MAX, |q| (q + 1) * reset_frames);
            let resume = frame_offsets.get(next).and_then(|&o| usize::try_from(o).ok()).filter(|&o| o < input.len());
            match resume {
                Some(o) if next.saturating_mul(FRAME) < out_len => {
                    bad.push((start, next * FRAME));
                    out.resize(next * FRAME, 0);
                    out[start..].fill(0);
                    b.set_byte_pos(o);
                    brem = 0;
                    frame = next;
                    continue 'frames;
                }
                _ => {
                    bad.push((start, out_len));
                    break 'frames;
                }
            }
        }
        // a frame ends on a 16-bit word boundary unless it ends inside an uncompressed block
        if !(btype == 3 && brem > 0) {
            let k = b.n % 16;
            b.skip(k);
        }
        frame += 1;
    }
    out.truncate(out_len);

    // undo the E8 call translation per frame (not in a frame's last 10 bytes, only in the first 1 GiB)
    for (f, chunk) in out.chunks_mut(FRAME).enumerate().take(32768) {
        let start = f * FRAME;
        let size = e8.iter().rev().find(|&&(s, _)| s <= start).map_or(0, |&(_, z)| z);
        if size == 0 || chunk.len() <= 10 {
            continue;
        }
        let end = chunk.len() - 10;
        let mut i = 0;
        while i < end {
            if chunk[i] != 0xE8 {
                i += 1;
                continue;
            }
            let cur = (start + i) as i64;
            let abs = i32::from_le_bytes([chunk[i + 1], chunk[i + 2], chunk[i + 3], chunk[i + 4]]) as i64;
            if abs >= -cur && abs < size {
                let rel = if abs >= 0 { abs - cur } else { abs + size };
                chunk[i + 1..i + 5].copy_from_slice(&(rel as i32).to_le_bytes());
            }
            i += 5;
        }
    }
    (out, bad)
}
