//! Whole-object digests computed together in one pass.

/// MD5 and SHA-256 of `data` in one pass: the two compression functions run block by block, so
/// the SHA-256 rounds execute while the MD5 rounds (one long dependency chain) wait.
pub fn md5_sha256(data: &[u8]) -> ([u8; 16], [u8; 32]) {
    let mut md5 = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut sha = [
        0x6a09_e667u32, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19,
    ];
    let (blocks, rest) = data.as_chunks::<64>();
    for b in blocks {
        md5_block(&mut md5, b);
        sha2::block_api::compress256(&mut sha, std::slice::from_ref(b));
    }
    // Padding (identical for both but for the byte order of the bit length): 0x80, zeros, length.
    let mut tail = [[0u8; 64]; 2];
    let flat = tail.as_flattened_mut();
    flat[..rest.len()].copy_from_slice(rest);
    flat[rest.len()] = 0x80;
    let n = if rest.len() < 56 { 1 } else { 2 };
    let bits = (data.len() as u64).wrapping_mul(8);
    tail[n - 1][56..].copy_from_slice(&bits.to_le_bytes());
    for b in &tail[..n] { md5_block(&mut md5, b); }
    tail[n - 1][56..].copy_from_slice(&bits.to_be_bytes());
    sha2::block_api::compress256(&mut sha, &tail[..n]);
    let mut out_md5 = [0u8; 16];
    for (o, w) in out_md5.as_chunks_mut::<4>().0.iter_mut().zip(md5) { o.copy_from_slice(&w.to_le_bytes()); }
    let mut out_sha = [0u8; 32];
    for (o, w) in out_sha.as_chunks_mut::<4>().0.iter_mut().zip(sha) { o.copy_from_slice(&w.to_be_bytes()); }
    (out_md5, out_sha)
}

/// MD5 round constants (RFC 1321; table as in the `md-5` crate, MIT OR Apache-2.0).
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

/// The value of `x`, opaque to the optimiser: it keeps the parts of a step that do not depend on
/// the previous step's result summed before that result arrives (left alone, the compiler adds
/// the round constant last, on the dependency chain that bounds MD5's speed).
#[inline(always)]
fn early(x: u32) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut x = x;
        // SAFETY: the template is a comment: no instructions, no memory access.
        unsafe { std::arch::asm!("/* {0:e} */", inout(reg) x, options(pure, nomem, nostack, preserves_flags)) };
        x
    }
    #[cfg(not(target_arch = "x86_64"))]
    x
}

/// One MD5 compression. Each step adds the newest word `b` as late as possible: the chain per step
/// is 5 operations in rounds 1 and 4 and 4 in rounds 2 and 3.
#[inline(always)]
fn md5_block(state: &mut [u32; 4], block: &[u8; 64]) {
    let (blk, _) = block.as_chunks::<4>();
    let m: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes(blk[i]));
    let [mut a, mut b, mut c, mut d] = *state;
    macro_rules! f { ($a:ident, $b:ident, $c:ident, $d:ident, $i:expr, $s:expr) => {
        $a = $b.wrapping_add(early($a.wrapping_add(m[$i]).wrapping_add(K[$i])).wrapping_add($d ^ ($b & early($c ^ $d))).rotate_left($s));
    } }
    macro_rules! g { ($a:ident, $b:ident, $c:ident, $d:ident, $j:expr, $i:expr, $s:expr) => {
        $a = $b.wrapping_add(early($a.wrapping_add(m[$i]).wrapping_add(K[$j]).wrapping_add($c & !$d)).wrapping_add($b & $d).rotate_left($s));
    } }
    macro_rules! h { ($a:ident, $b:ident, $c:ident, $d:ident, $j:expr, $i:expr, $s:expr) => {
        $a = $b.wrapping_add(early($a.wrapping_add(m[$i]).wrapping_add(K[$j])).wrapping_add($b ^ early($c ^ $d)).rotate_left($s));
    } }
    macro_rules! i { ($a:ident, $b:ident, $c:ident, $d:ident, $j:expr, $i:expr, $s:expr) => {
        $a = $b.wrapping_add(early($a.wrapping_add(m[$i]).wrapping_add(K[$j])).wrapping_add($c ^ ($b | !$d)).rotate_left($s));
    } }
    f!(a, b, c, d, 0, 7); f!(d, a, b, c, 1, 12); f!(c, d, a, b, 2, 17); f!(b, c, d, a, 3, 22);
    f!(a, b, c, d, 4, 7); f!(d, a, b, c, 5, 12); f!(c, d, a, b, 6, 17); f!(b, c, d, a, 7, 22);
    f!(a, b, c, d, 8, 7); f!(d, a, b, c, 9, 12); f!(c, d, a, b, 10, 17); f!(b, c, d, a, 11, 22);
    f!(a, b, c, d, 12, 7); f!(d, a, b, c, 13, 12); f!(c, d, a, b, 14, 17); f!(b, c, d, a, 15, 22);
    g!(a, b, c, d, 16, 1, 5); g!(d, a, b, c, 17, 6, 9); g!(c, d, a, b, 18, 11, 14); g!(b, c, d, a, 19, 0, 20);
    g!(a, b, c, d, 20, 5, 5); g!(d, a, b, c, 21, 10, 9); g!(c, d, a, b, 22, 15, 14); g!(b, c, d, a, 23, 4, 20);
    g!(a, b, c, d, 24, 9, 5); g!(d, a, b, c, 25, 14, 9); g!(c, d, a, b, 26, 3, 14); g!(b, c, d, a, 27, 8, 20);
    g!(a, b, c, d, 28, 13, 5); g!(d, a, b, c, 29, 2, 9); g!(c, d, a, b, 30, 7, 14); g!(b, c, d, a, 31, 12, 20);
    h!(a, b, c, d, 32, 5, 4); h!(d, a, b, c, 33, 8, 11); h!(c, d, a, b, 34, 11, 16); h!(b, c, d, a, 35, 14, 23);
    h!(a, b, c, d, 36, 1, 4); h!(d, a, b, c, 37, 4, 11); h!(c, d, a, b, 38, 7, 16); h!(b, c, d, a, 39, 10, 23);
    h!(a, b, c, d, 40, 13, 4); h!(d, a, b, c, 41, 0, 11); h!(c, d, a, b, 42, 3, 16); h!(b, c, d, a, 43, 6, 23);
    h!(a, b, c, d, 44, 9, 4); h!(d, a, b, c, 45, 12, 11); h!(c, d, a, b, 46, 15, 16); h!(b, c, d, a, 47, 2, 23);
    i!(a, b, c, d, 48, 0, 6); i!(d, a, b, c, 49, 7, 10); i!(c, d, a, b, 50, 14, 15); i!(b, c, d, a, 51, 5, 21);
    i!(a, b, c, d, 52, 12, 6); i!(d, a, b, c, 53, 3, 10); i!(c, d, a, b, 54, 10, 15); i!(b, c, d, a, 55, 1, 21);
    i!(a, b, c, d, 56, 8, 6); i!(d, a, b, c, 57, 15, 10); i!(c, d, a, b, 58, 6, 15); i!(b, c, d, a, 59, 13, 21);
    i!(a, b, c, d, 60, 4, 6); i!(d, a, b, c, 61, 11, 10); i!(c, d, a, b, 62, 2, 15); i!(b, c, d, a, 63, 9, 21);
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
}
