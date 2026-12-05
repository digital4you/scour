//! TLSH digests and distances: version `T1`, 128 buckets, 1-byte checksum, sliding window of
//! 5 bytes, the variant the `tlsh` tool (4.x) prints by default (72 characters).
//!
//! Based on Oliver, Cheng, Chen, "TLSH - A Locality Sensitive Hash" (2013): triplets of the
//! 5-byte window hashed into buckets with the Pearson hash, bucket counts coded by their
//! quartile, a length and quartile-ratio header, and the distance (header differences plus the
//! code's bit-pair differences). Details the paper leaves open (digest layout and nibble order,
//! the length table, the 50-byte minimum, the quartile-ratio arithmetic, the distance weights)
//! follow the Apache-2.0 reference implementation (github.com/trendmicro/tlsh, `tlsh_impl.cpp`);
//! the result was checked byte for byte against `tlsh` 4.12.1 (see the README).

/// Pearson's permutation table ("Fast Hashing of Variable-Length Text Strings", CACM 1990), as
/// TLSH uses it.
const V_TABLE: [u8; 256] = [
    1, 87, 49, 12, 176, 178, 102, 166, 121, 193, 6, 84, 249, 230, 44, 163, 14, 197, 213, 181, 161, 85, 218, 80, 64, 239, 24, 226, 236, 142, 38, 200,
    110, 177, 104, 103, 141, 253, 255, 50, 77, 101, 81, 18, 45, 96, 31, 222, 25, 107, 190, 70, 86, 237, 240, 34, 72, 242, 20, 214, 244, 227, 149, 235,
    97, 234, 57, 22, 60, 250, 82, 175, 208, 5, 127, 199, 111, 62, 135, 248, 174, 169, 211, 58, 66, 154, 106, 195, 245, 171, 17, 187, 182, 179, 0, 243,
    132, 56, 148, 75, 128, 133, 158, 100, 130, 126, 91, 13, 153, 246, 216, 219, 119, 68, 223, 78, 83, 88, 201, 99, 122, 11, 92, 32, 136, 114, 52, 10,
    138, 30, 48, 183, 156, 35, 61, 26, 143, 74, 251, 94, 129, 162, 63, 152, 170, 7, 115, 167, 241, 206, 3, 150, 55, 59, 151, 220, 90, 53, 23, 131,
    125, 173, 15, 238, 79, 95, 89, 16, 105, 137, 225, 224, 217, 160, 37, 123, 118, 73, 2, 157, 46, 116, 9, 145, 134, 228, 207, 212, 202, 215, 69, 229,
    27, 188, 67, 124, 168, 252, 42, 4, 29, 108, 21, 247, 19, 205, 39, 203, 233, 40, 186, 147, 198, 192, 155, 33, 164, 191, 98, 204, 165, 180, 117, 76,
    140, 36, 210, 172, 41, 54, 159, 8, 185, 232, 113, 196, 231, 47, 146, 120, 51, 65, 28, 144, 254, 221, 93, 189, 194, 139, 112, 43, 71, 109, 184, 209,
];

/// Header part of the distance for two length bytes (`len_diff`).
pub fn length_cost(a: u8, b: u8) -> u32 {
    let l = mod_diff(a as u32, b as u32, 256);
    if l <= 1 { l } else { l * 12 }
}

/// Header part of the distance for two quartile ratios.
pub fn ratio_cost(a: u8, b: u8) -> u32 {
    let q = mod_diff(a as u32, b as u32, 16);
    if q <= 1 { q } else { (q - 1) * 12 }
}

/// Shortest input with a digest.
pub const MIN_LEN: usize = 50;
/// Length of the printed digest (`T1` and 70 hex digits).
pub const DIGEST_LEN: usize = 72;
const CODE_SIZE: usize = 32;
const EFF_BUCKETS: usize = 128;

#[inline(always)]
fn pearson(salt: u8, a: u8, b: u8, c: u8) -> u8 {
    let h = V_TABLE[salt as usize];
    let h = V_TABLE[(h ^ a) as usize];
    let h = V_TABLE[(h ^ b) as usize];
    V_TABLE[(h ^ c) as usize]
}

/// A decoded digest. `code` is in computation order (bucket group 0 first).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Tlsh {
    pub checksum: u8,
    pub lvalue: u8,
    pub q1: u8,
    pub q2: u8,
    pub code: [u8; CODE_SIZE],
}

/// The length byte: logarithmic in the input length (base 1.5 up to 656 bytes, 1.3 up to 3,199,
/// 1.1 above).
fn l_capturing(len: u64) -> u8 {
    let l = (len as f32).ln() as f64;
    let i = if len <= 656 {
        (l / 0.405_465_1).floor()
    } else if len <= 3199 {
        (l / 0.262_364_26 - 8.72777).floor()
    } else {
        (l / 0.095_310_18 - 62.5472).floor()
    };
    (i as i64 & 0xff) as u8
}

/// The digest of `data`, or `None` when it has none (shorter than [`MIN_LEN`], or too uniform:
/// at most half of the buckets used).
pub fn hash(data: &[u8]) -> Option<Tlsh> {
    if data.len() < MIN_LEN {
        return None;
    }
    let mut buckets = [0u32; 256];
    let mut checksum = 0u8;
    // Window: w0 is the newest byte.
    let (mut w1, mut w2, mut w3, mut w4) = (data[3], data[2], data[1], data[0]);
    for &w0 in &data[4..] {
        checksum = pearson(0, w0, w1, checksum);
        buckets[pearson(2, w0, w1, w2) as usize] += 1;
        buckets[pearson(3, w0, w1, w3) as usize] += 1;
        buckets[pearson(5, w0, w2, w3) as usize] += 1;
        buckets[pearson(7, w0, w2, w4) as usize] += 1;
        buckets[pearson(11, w0, w1, w4) as usize] += 1;
        buckets[pearson(13, w0, w3, w4) as usize] += 1;
        w4 = w3;
        w3 = w2;
        w2 = w1;
        w1 = w0;
    }
    let b = &buckets[..EFF_BUCKETS];
    if b.iter().filter(|&&c| c > 0).count() <= EFF_BUCKETS / 2 {
        return None;
    }
    let mut sorted = [0u32; EFF_BUCKETS];
    sorted.copy_from_slice(b);
    sorted.sort_unstable();
    let (q1, q2, q3) = (sorted[EFF_BUCKETS / 4 - 1], sorted[EFF_BUCKETS / 2 - 1], sorted[EFF_BUCKETS - EFF_BUCKETS / 4 - 1]);
    if q3 == 0 {
        return None;
    }
    let mut code = [0u8; CODE_SIZE];
    for (i, c) in code.iter_mut().enumerate() {
        let mut h = 0u8;
        for j in 0..4 {
            let k = b[4 * i + j];
            let v = if q3 < k {
                3
            } else if q2 < k {
                2
            } else if q1 < k {
                1
            } else {
                0
            };
            h |= v << (j * 2);
        }
        *c = h;
    }
    // Single-precision arithmetic, as the reference.
    let ratio = |q: u32| (((q as f32) * 100.0f32 / q3 as f32) as u32 % 16) as u8;
    Some(Tlsh { checksum, lvalue: l_capturing(data.len() as u64), q1: ratio(q1), q2: ratio(q2), code })
}

fn swap(b: u8) -> u8 {
    b.rotate_left(4)
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

impl Tlsh {
    /// The printed form: `T1`, then checksum, length and quartile byte with swapped nibbles,
    /// then the code from the last byte to the first, upper-case hex.
    pub fn to_hex(&self) -> String {
        let mut raw = [0u8; 3 + CODE_SIZE];
        raw[0] = swap(self.checksum);
        raw[1] = swap(self.lvalue);
        raw[2] = self.q1 << 4 | self.q2;
        for i in 0..CODE_SIZE {
            raw[3 + i] = self.code[CODE_SIZE - 1 - i];
        }
        let mut s = String::with_capacity(DIGEST_LEN);
        s.push_str("T1");
        for b in raw {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 15) as usize] as char);
        }
        s
    }

    /// Parse a printed digest (`T1` + 70 hex digits, or the 70 digits of the older form without
    /// the version; either case).
    pub fn parse(s: &str) -> Option<Tlsh> {
        let s = s.trim();
        let hexpart = match s.len() {
            72 if s.starts_with("T1") || s.starts_with("t1") => &s[2..],
            70 => s,
            _ => return None,
        };
        let mut raw = [0u8; 3 + CODE_SIZE];
        let hb = hexpart.as_bytes();
        for (i, r) in raw.iter_mut().enumerate() {
            let hi = (hb[2 * i] as char).to_digit(16)?;
            let lo = (hb[2 * i + 1] as char).to_digit(16)?;
            *r = (hi << 4 | lo) as u8;
        }
        let mut code = [0u8; CODE_SIZE];
        for i in 0..CODE_SIZE {
            code[i] = raw[3 + CODE_SIZE - 1 - i];
        }
        Some(Tlsh { checksum: swap(raw[0]), lvalue: swap(raw[1]), q1: raw[2] >> 4, q2: raw[2] & 15, code })
    }

    /// The TLSH distance (0 for identical digests; larger is less similar; no upper bound
    /// worth stating). `len_diff` includes the length byte, as `tlsh` does by default.
    pub fn distance(&self, o: &Tlsh, len_diff: bool) -> u32 {
        self.header_distance(o, len_diff) + code_distance(&Planes::from_code(&self.code), &Planes::from_code(&o.code))
    }

    /// The part of [`Tlsh::distance`] from the header (length, quartile ratios, checksum).
    pub fn header_distance(&self, o: &Tlsh, len_diff: bool) -> u32 {
        let l = if len_diff { length_cost(self.lvalue, o.lvalue) } else { 0 };
        l + ratio_cost(self.q1, o.q1) + ratio_cost(self.q2, o.q2) + (self.checksum != o.checksum) as u32
    }
}

fn mod_diff(x: u32, y: u32, range: u32) -> u32 {
    let (dl, dr) = if y > x { (y - x, x + range - y) } else { (x - y, y + range - x) };
    dl.min(dr)
}

/// A code as two 128-bit planes: bit `k` of `hi` / `lo` is the high / low bit of bucket pair
/// `k` (pair `k` is bits `2 * (k % 4)` of code byte `k / 4`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Planes {
    pub hi: u128,
    pub lo: u128,
}

impl Planes {
    pub fn from_code(code: &[u8; CODE_SIZE]) -> Planes {
        let (mut hi, mut lo) = (0u128, 0u128);
        for (i, &b) in code.iter().enumerate() {
            for j in 0..4 {
                let v = (b >> (2 * j)) & 3;
                let k = 4 * i + j;
                hi |= ((v >> 1) as u128) << k;
                lo |= ((v & 1) as u128) << k;
            }
        }
        Planes { hi, lo }
    }
}

/// Bit-pair distance of two codes: per pair the difference of the two 2-bit values, 6 for
/// 0 against 3.
pub fn code_distance(a: &Planes, b: &Planes) -> u32 {
    let dh = a.hi ^ b.hi;
    let dl = a.lo ^ b.lo;
    let both = dh & dl;
    // Both bits differ: 0/3 (equal bits within the pair) costs 6, 1/2 costs 1.
    let mixed = a.hi ^ a.lo;
    (!dh & dl).count_ones() + 2 * (dh & !dl).count_ones() + 6 * (both & !mixed).count_ones() + (both & mixed).count_ones()
}
