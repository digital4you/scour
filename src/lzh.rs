//! LHA / LZH archive unpacker (a method `-lh?-` at offset 2), written from the published LHA header notes and
//! method descriptions.
//!
//! Headers of levels 0 to 3: level 0 and 1 start with a one-byte header size and a checksum, level 2 with a
//! 16-bit total header size, level 3 with a 16-bit word size of 4 and a 32-bit total size at offset 24. All
//! give at offset 2 the method, at 7 the compressed size, at 11 the original size and at 20 the level. Levels
//! 1 to 3 add extended headers (type byte, data, size of the next one): 0x01 file name, 0x02 directory name
//! (parts separated by 0xFF), 0x42 64-bit sizes; in level 1 the compressed size includes them. A header size
//! byte of 0 ends the archive.
//!
//! Methods: `-lh0-` and `-lz4-` stored, `-lhd-` a directory, `-lh1-` a 4 KiB window with adaptive Huffman
//! coding of literals and lengths and a fixed code for the upper six bits of the distance, `-lh4-` to `-lh7-`
//! 4 KiB to 64 KiB windows with blocks of static Huffman codes (a code-length tree, literal/length codes and
//! distance-bit-count codes). Other methods are skipped. As ClamAV does, a header whose checksum (header
//! levels 0 and 1) or header CRC (extended header 0x00) is wrong ends the walk, a member whose data cannot be
//! decoded or runs past its compressed size is not scanned, and damaged data that decodes is scanned (the
//! data CRC is not enforced).

use crate::lzx::Huffman;

/// `-lh0-` to `-lh7-`, `-lhd-` or `-lhx-` at offset 2 (the methods ClamAV types as LHA/LZH).
pub fn is_lzh(b: &[u8]) -> bool {
    b.len() >= 22 && &b[2..5] == b"-lh" && b[6] == b'-' && matches!(b[5], b'0'..=b'7' | b'd' | b'x')
}

pub fn extract_lzh(data: &[u8], max_one: usize, max_total: usize, max_files: usize) -> Vec<(String, Vec<u8>)> {
    let mut items = Vec::new();
    visit_lzh(data, max_one, max_total, max_files, &mut |name, bytes, _| {
        items.push((name.to_string(), bytes.to_vec()));
        true
    });
    items
}

const MAX_HEADERS: usize = 1 << 16;

struct Header {
    method: [u8; 5],
    data_off: usize,
    csize: u64,
    osize: u64,
    name: String,
}

fn rd16(d: &[u8], o: usize) -> Option<usize> {
    d.get(o..o.checked_add(2)?).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
}

fn rd32(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o.checked_add(4)?).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64)
}

fn path_part(b: &[u8]) -> String {
    String::from_utf8_lossy(b).replace(['\u{FF}', '\\', '\u{FFFD}'], "/").trim_end_matches('/').to_string()
}

/// The header at `off`: None at the end marker or when the header is cut off or malformed.
fn header(d: &[u8], off: usize) -> Option<Header> {
    let h = d.get(off..)?;
    if h.first().copied().unwrap_or(0) == 0 || h.len() < 22 {
        return None;
    }
    let mut method = [0u8; 5];
    method.copy_from_slice(&h[2..7]);
    let mut csize = rd32(h, 7)?;
    let mut osize = rd32(h, 11)?;
    let level = h[20];
    let (mut name, mut dir) = (String::new(), String::new());
    let mut crc_at = None;
    // (offset of the first extended header's size field, width of the size fields, end of the base header)
    let (ext, width, mut data_off) = match level {
        0 | 1 => {
            let hsize = h[0] as usize + 2;
            let nlen = h[21] as usize;
            name = path_part(h.get(22..22 + nlen)?);
            // the header checksum byte: the sum of the header bytes after it
            if h.get(2..hsize)?.iter().fold(0u8, |a, &b| a.wrapping_add(b)) != h[1] {
                return None;
            }
            if level == 0 {
                (None, 2, hsize)
            } else {
                (Some(hsize.checked_sub(2)?), 2, hsize)
            }
        }
        2 => (Some(24), 2, rd16(h, 0)?),
        3 => {
            if rd16(h, 0)? != 4 {
                return None;
            }
            (Some(28), 4, usize::try_from(rd32(h, 24)?).ok()?)
        }
        _ => return None,
    };
    if data_off > h.len() {
        return None;
    }
    if let Some(first) = ext {
        let size_at = |o: usize| if width == 2 { rd16(h, o) } else { rd32(h, o).and_then(|v| usize::try_from(v).ok()) };
        let mut next = size_at(first)?;
        // level 1 extended headers follow the base header; levels 2 and 3 keep them inside the total size
        let mut at = if level == 1 { data_off } else { first + width };
        let mut ext_total = 0u64;
        for _ in 0..256 {
            if next == 0 {
                break;
            }
            if next < 1 + width {
                return None;
            }
            let e = h.get(at..at.checked_add(next)?)?;
            let body = &e[1..next - width];
            match e[0] {
                0x00 if body.len() >= 2 => crc_at = Some(at + 1),
                0x01 => name = path_part(body),
                0x02 => dir = path_part(body),
                0x42 if body.len() >= 16 => {
                    csize = u64::from_le_bytes(body[..8].try_into().ok()?);
                    osize = u64::from_le_bytes(body[8..16].try_into().ok()?);
                }
                _ => {}
            }
            ext_total += next as u64;
            at += next;
            next = size_at(at - width)?;
        }
        if level == 1 {
            data_off = at;
            csize = csize.checked_sub(ext_total)?;
        }
    }
    // the header CRC (extended header 0x00): CRC-16 of the whole header with the CRC field zeroed
    if let Some(c) = crc_at {
        let mut hd = h.get(..data_off.max(c + 2))?.to_vec();
        let want = u16::from_le_bytes([hd[c], hd[c + 1]]);
        hd[c..c + 2].fill(0);
        if crc16(&hd) != want {
            return None;
        }
    }
    let name = if dir.is_empty() { name } else if name.is_empty() { dir } else { format!("{dir}/{name}") };
    Some(Header { method, data_off: off.checked_add(data_off)?, csize, osize, name })
}

/// CRC-16 as LHA uses it (polynomial 0x8005, reflected, initial value 0).
fn crc16(b: &[u8]) -> u16 {
    let mut c = 0u16;
    for &x in b {
        c ^= x as u16;
        for _ in 0..8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0xA001 } else { c >> 1 };
        }
    }
    c
}

pub(crate) fn visit_lzh(data: &[u8], max_one: usize, max_total: usize, max_files: usize, visit: &mut (dyn FnMut(&str, &[u8], u64) -> bool + '_)) {
    if !is_lzh(data) {
        return;
    }
    let mut off = 0usize;
    let (mut total, mut count) = (0usize, 0usize);
    for _ in 0..MAX_HEADERS {
        let Some(h) = header(data, off) else { return };
        let Some(end) = usize::try_from(h.csize).ok().and_then(|c| h.data_off.checked_add(c)) else { return };
        // data cut off by the end of the file decodes as far as it goes (the next header is then missing)
        let packed = data.get(h.data_off..end.min(data.len())).unwrap_or(&[]);
        off = end;
        if &h.method == b"-lhd-" || h.osize == 0 || h.osize > max_one as u64 {
            continue;
        }
        let osize = h.osize as usize;
        if total + osize > max_total {
            continue;
        }
        let out = match &h.method {
            b"-lh0-" | b"-lz4-" => packed.get(..osize).map(|p| p.to_vec()),
            b"-lh1-" => lh1(packed, osize),
            b"-lh4-" | b"-lh5-" => lh5(packed, osize, 14, 4),
            b"-lh6-" => lh5(packed, osize, 16, 5),
            b"-lh7-" => lh5(packed, osize, 17, 5),
            _ => continue,
        };
        // a member that fails to decode is not scanned
        let Some(out) = out else { continue };
        if count >= max_files {
            return;
        }
        total += out.len();
        count += 1;
        if !visit(&h.name, &out, h.csize) {
            return;
        }
    }
}

/// Bytes read from the most significant bit; past the end zero bits (decoders stop at `overrun`).
struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    buf: u64,
    n: u32,
}

impl<'a> Bits<'a> {
    fn new(d: &'a [u8]) -> Self {
        Bits { d, pos: 0, buf: 0, n: 0 }
    }

    fn refill(&mut self) {
        while self.n <= 56 {
            let b = self.d.get(self.pos).copied().unwrap_or(0) as u64;
            self.buf |= b << (56 - self.n);
            self.pos = self.pos.saturating_add(1);
            self.n += 8;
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

    fn sym(&mut self, t: &Huffman) -> Option<u16> {
        let (s, l) = t.decode(self.peek16())?;
        self.skip(l);
        Some(s)
    }

    /// Bits used past the end of the data.
    fn overrun(&self) -> bool {
        self.pos.saturating_mul(8).saturating_sub(self.n as usize) > self.d.len().saturating_mul(8)
    }
}

/// Copies a match `dist` bytes back; bytes before the start of the output are spaces, as in a dictionary
/// filled with spaces.
fn copy_match(out: &mut Vec<u8>, dist: usize, len: usize, limit: usize) {
    for _ in 0..len {
        if out.len() >= limit {
            return;
        }
        let c = if dist <= out.len() { out[out.len() - dist] } else { b' ' };
        out.push(c);
    }
}

/// Code lengths for the code-length tree (`i_special` 3: two bits of zero run after the third length) or for
/// the distance tree (no zero run); `n` 0 means one symbol of no bits.
fn read_pt(b: &mut Bits<'_>, nn: usize, nbit: u32, special: Option<usize>) -> Option<Huffman> {
    let n = b.read(nbit) as usize;
    if n == 0 {
        let c = b.read(nbit) as usize;
        return (c < nn).then(|| Huffman::single(c as u16));
    }
    if n > nn {
        return None;
    }
    let mut lens = vec![0u8; nn];
    let mut i = 0;
    while i < n {
        let bits = b.peek16();
        let mut c = bits >> 13;
        if c == 7 {
            let mut mask = 1u32 << 12;
            while bits & mask != 0 {
                mask >>= 1;
                c += 1;
            }
            if c > 16 {
                return None;
            }
        }
        b.skip(if c < 7 { 3 } else { c - 3 });
        lens[i] = c as u8;
        i += 1;
        if Some(i) == special {
            let z = b.read(2) as usize;
            let end = (i + z).min(nn);
            lens[i..end].fill(0);
            i = end;
        }
    }
    Huffman::new(&lens)
}

const NC: usize = 510;

fn read_c(b: &mut Bits<'_>, pt: &Huffman) -> Option<Huffman> {
    let n = b.read(9) as usize;
    if n == 0 {
        let c = b.read(9) as usize;
        return (c < NC).then(|| Huffman::single(c as u16));
    }
    if n > NC {
        return None;
    }
    let mut lens = vec![0u8; NC];
    let mut i = 0;
    while i < n {
        let c = b.sym(pt)? as usize;
        if c <= 2 {
            let run = match c {
                0 => 1,
                1 => b.read(4) as usize + 3,
                _ => b.read(9) as usize + 20,
            };
            i = (i + run).min(NC);
        } else {
            lens[i] = (c - 2) as u8;
            i += 1;
        }
    }
    Huffman::new(&lens)
}

/// `-lh4-` to `-lh7-`: `np` distance-bit-count symbols, `pbit` bits for their count.
fn lh5(packed: &[u8], osize: usize, np: usize, pbit: u32) -> Option<Vec<u8>> {
    let mut b = Bits::new(packed);
    let mut out = Vec::with_capacity(osize);
    let (mut c_tree, mut p_tree) = (Huffman::single(0), Huffman::single(0));
    let mut left = 0usize;
    while out.len() < osize {
        if left == 0 {
            left = b.read(16) as usize;
            if left == 0 {
                left = 1 << 16;
            }
            let pt = read_pt(&mut b, 19, 5, Some(3))?;
            c_tree = read_c(&mut b, &pt)?;
            p_tree = read_pt(&mut b, np, pbit, None)?;
        }
        left -= 1;
        let c = b.sym(&c_tree)? as usize;
        if c < 256 {
            out.push(c as u8);
        } else {
            let p = b.sym(&p_tree)? as u32;
            let dist = if p == 0 { 1 } else { (1usize << (p - 1)) + b.read(p - 1) as usize + 1 };
            copy_match(&mut out, dist, c - 256 + 3, osize);
        }
        if b.overrun() {
            return None;
        }
    }
    Some(out)
}

/// `-lh1-`: adaptive Huffman coding of 314 literal/length symbols (a tree of 627 nodes kept in frequency
/// order, rebuilt with halved counts when the root count reaches 0x8000), distances as a fixed code for the
/// upper six bits plus six plain bits.
fn lh1(packed: &[u8], osize: usize) -> Option<Vec<u8>> {
    const N_CHAR: usize = 314;
    const T: usize = 2 * N_CHAR - 1;
    const R: usize = T - 1;
    const MAX_FREQ: u32 = 0x8000;
    let mut freq = vec![0u32; T + 1];
    let mut prnt = vec![0usize; T + N_CHAR];
    let mut son = vec![0usize; T];
    freq[..N_CHAR].fill(1);
    for (i, s) in son.iter_mut().enumerate().take(N_CHAR) {
        *s = i + T;
        prnt[i + T] = i;
    }
    let (mut i, mut j) = (0, N_CHAR);
    while j <= R {
        freq[j] = freq[i] + freq[i + 1];
        son[j] = i;
        prnt[i] = j;
        prnt[i + 1] = j;
        i += 2;
        j += 1;
    }
    freq[T] = 0xFFFF;
    prnt[R] = 0;

    // upper six distance bits: 1 code of 3 bits, 3 of 4, 8 of 5, 12 of 6, 24 of 7, 16 of 8 (canonical)
    let mut plens = [0u8; 64];
    let mut k = 0;
    for (len, n) in [(3u8, 1), (4, 3), (5, 8), (6, 12), (7, 24), (8, 16)] {
        plens[k..k + n].fill(len);
        k += n;
    }
    let ptree = Huffman::new(&plens)?;

    let mut b = Bits::new(packed);
    let mut out = Vec::with_capacity(osize);
    while out.len() < osize {
        let mut c = son[R];
        while c < T {
            c = son[c + b.read(1) as usize];
        }
        c -= T;
        // update: rebuild first if the root count is at its limit
        if freq[R] == MAX_FREQ {
            let mut j = 0;
            for i in 0..T {
                if son[i] >= T {
                    freq[j] = freq[i].div_ceil(2);
                    son[j] = son[i];
                    j += 1;
                }
            }
            let (mut i, mut j) = (0, N_CHAR);
            while j < T {
                let f = freq[i] + freq[i + 1];
                let mut k = j;
                while k > 0 && f < freq[k - 1] {
                    k -= 1;
                }
                freq.copy_within(k..j, k + 1);
                freq[k] = f;
                son.copy_within(k..j, k + 1);
                son[k] = i;
                i += 2;
                j += 1;
            }
            for (i, &k) in son.iter().enumerate() {
                prnt[k] = i;
                if k < T {
                    prnt[k + 1] = i;
                }
            }
        }
        let mut n = prnt[c + T];
        loop {
            freq[n] += 1;
            let kf = freq[n];
            if kf > freq[n + 1] {
                let mut l = n + 1;
                while l < T && kf > freq[l + 1] {
                    l += 1;
                }
                freq[n] = freq[l];
                freq[l] = kf;
                let i = son[n];
                prnt[i] = l;
                if i < T {
                    prnt[i + 1] = l;
                }
                let j = son[l];
                son[l] = i;
                prnt[j] = n;
                if j < T {
                    prnt[j + 1] = n;
                }
                son[n] = j;
                n = l;
            }
            n = prnt[n];
            if n == 0 {
                break;
            }
        }
        if c < 256 {
            out.push(c as u8);
        } else {
            let hi = b.sym(&ptree)? as usize;
            let dist = (hi << 6 | b.read(6) as usize) + 1;
            copy_match(&mut out, dist, c - 256 + 3, osize);
        }
        if b.overrun() {
            return None;
        }
    }
    Some(out)
}
