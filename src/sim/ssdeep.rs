//! ssdeep (context triggered piecewise hashing) digests and their 0-100 match score.
//!
//! Implemented from the published description: Kornblum, "Identifying almost identical files
//! using context triggered piecewise hashing" (Digital Investigation 3S, 2006), which builds on
//! Tridgell's spamsum: a 7-byte rolling hash decides where a piece ends (when it is
//! `-1 mod blocksize`), each piece contributes one base64 character of an FNV-style hash, the
//! block size starts at the smallest `3 * 2^k` with `64 * blocksize >= size` and halves while
//! the first part has fewer than 32 pieces; the digest is `BLOCKSIZE:PART1:PART2` with the
//! parts at the block size and twice it (at most 64 and 32 characters). Two digests are
//! compared when their block sizes are equal or differ by a factor of two, after runs of more
//! than three equal characters are cut to three: parts without a common 7-character substring
//! score 0, otherwise the score is 100 minus the scaled edit distance, capped for small block
//! sizes. Details the paper leaves open (the end-of-input character, the edit-distance weights,
//! the scaling arithmetic) were settled by black-box comparison with `ssdeep` 2.14.1; the GPL
//! reference implementation was not consulted.

const ROLLING_WINDOW: usize = 7;
const MIN_BLOCKSIZE: u64 = 3;
const SPAMSUM_LENGTH: usize = 64;
const HASH_PRIME: u32 = 0x0100_0193;
const HASH_INIT: u32 = 0x2802_1967;
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// Block sizes 3 * 2^0 .. 3 * 2^30.
const NUM_BLOCKHASHES: usize = 31;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Digest {
    pub block_size: u64,
    pub part1: String,
    pub part2: String,
}

impl std::fmt::Display for Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.block_size, self.part1, self.part2)
    }
}

impl Digest {
    /// Parse `BLOCKSIZE:PART1:PART2` (anything after a `,` is ignored, as in ssdeep's output).
    pub fn parse(s: &str) -> Option<Digest> {
        let s = s.split(',').next()?.trim();
        let mut it = s.splitn(3, ':');
        let bs: u64 = it.next()?.parse().ok()?;
        let (p1, p2) = (it.next()?, it.next()?);
        let ok = |p: &str| p.len() <= SPAMSUM_LENGTH && p.bytes().all(|c| B64.contains(&c));
        if !(MIN_BLOCKSIZE..=MIN_BLOCKSIZE << (NUM_BLOCKHASHES - 1)).contains(&bs) || !(bs / MIN_BLOCKSIZE).is_power_of_two() || !bs.is_multiple_of(MIN_BLOCKSIZE) || !ok(p1) || !ok(p2) {
            return None;
        }
        Some(Digest { block_size: bs, part1: p1.to_string(), part2: p2.to_string() })
    }
}

struct Roll {
    window: [u8; ROLLING_WINDOW],
    h1: u32,
    h2: u32,
    h3: u32,
    n: usize,
}

impl Roll {
    #[inline(always)]
    fn push(&mut self, c: u8) -> u32 {
        let c32 = c as u32;
        self.h2 = self.h2.wrapping_sub(self.h1).wrapping_add(ROLLING_WINDOW as u32 * c32);
        self.h1 = self.h1.wrapping_add(c32).wrapping_sub(self.window[self.n] as u32);
        self.window[self.n] = c;
        self.n = if self.n + 1 == ROLLING_WINDOW { 0 } else { self.n + 1 };
        self.h3 = (self.h3 << 5) ^ c32;
        self.h1.wrapping_add(self.h2).wrapping_add(self.h3)
    }
}

/// Pieces at one block size; the running piece hashes live in `hash`'s arrays `h` (first part:
/// reset while fewer than 63 pieces are complete) and `hh` (second part: reset while fewer than
/// 31 are complete). `last`/`hlast` hold the character written at the latest trigger once the
/// part is full.
#[derive(Clone)]
struct Block {
    done: Vec<u8>,
    hdone: usize,
    last: Option<u8>,
    hlast: Option<u8>,
}

impl Block {
    fn new() -> Block {
        Block { done: Vec::with_capacity(SPAMSUM_LENGTH), hdone: 0, last: None, hlast: None }
    }
}

/// The ssdeep digest of `data` (every input has one; the empty input gives `3::`).
pub fn hash(data: &[u8]) -> Digest {
    let total = data.len() as u64;
    let mut roll = Roll { window: [0; ROLLING_WINDOW], h1: 0, h2: 0, h3: 0, n: 0 };
    // Blocks `start..start + blocks.len()`. A block is added when the last one triggers for the
    // first time: until then every larger block size has the same state. A block is dropped once
    // the input is too long for it to be chosen and the next one already has 32 pieces.
    let mut start = 0usize;
    let mut blocks: Vec<Block> = vec![Block::new()];
    // Piece hashes by absolute block index (structure of arrays: the per-byte update is one
    // tight loop over the live blocks). The second-part hash `hh` equals `h` until a block's
    // second part is full (both reset at the same triggers); it is kept separately only for
    // the `ndiv` blocks from `start` on where it has diverged (the smallest block sizes fill
    // first, so these are a prefix).
    let mut h = [HASH_INIT; NUM_BLOCKHASHES];
    let mut hh = [HASH_INIT; NUM_BLOCKHASHES];
    let mut ndiv = 0usize;
    // The digest uses the block size guessed from the total length or a smaller one, and the
    // next one for its second part: larger block sizes are never needed, so none is kept.
    let mut guess = 0usize;
    while (MIN_BLOCKSIZE << guess) * (SPAMSUM_LENGTH as u64) < total && guess + 1 < NUM_BLOCKHASHES {
        guess += 1;
    }
    let top = (guess + 1).min(NUM_BLOCKHASHES - 1);
    let mut rh = 0u32;
    let mut seen = 0u64;
    for &c in data {
        rh = roll.push(c);
        seen += 1;
        let end = start + blocks.len();
        for x in h[start..end].iter_mut() {
            *x = x.wrapping_mul(HASH_PRIME) ^ c as u32;
        }
        for y in hh[start..start + ndiv].iter_mut() {
            *y = y.wrapping_mul(HASH_PRIME) ^ c as u32;
        }
        let r1 = rh as u64 + 1;
        let mut i = 0;
        while i < blocks.len() {
            let bi = start + i;
            // rh % bs == bs - 1 with bs = 3 * 2^bi; larger block sizes trigger only if this one does.
            if r1 & ((1u64 << bi) - 1) != 0 || !r1.is_multiple_of(3) {
                break;
            }
            if blocks[i].done.is_empty() && blocks[i].last.is_none() && i + 1 == blocks.len() && bi < top {
                // Never reset so far: the next block size has the same state.
                h[bi + 1] = h[bi];
                blocks.push(Block::new());
            }
            let b = &mut blocks[i];
            let hv = h[bi];
            if b.hdone < SPAMSUM_LENGTH / 2 - 1 {
                b.hdone += 1;
            } else {
                if i >= ndiv {
                    // The second part is full from now on: its hash stops resetting.
                    hh[bi] = hv;
                    ndiv = i + 1;
                }
                b.hlast = Some(B64[(hh[bi] % 64) as usize]);
            }
            let ch = B64[(hv % 64) as usize];
            if b.done.len() < SPAMSUM_LENGTH - 1 {
                b.done.push(ch);
                h[bi] = HASH_INIT;
            } else {
                b.last = Some(ch);
            }
            i += 1;
        }
        // Blocks change only at triggers; dropping later than possible changes nothing.
        if i > 0 {
            while blocks.len() > 2 && (MIN_BLOCKSIZE << start) * (SPAMSUM_LENGTH as u64) < seen && blocks[1].done.len() >= SPAMSUM_LENGTH / 2 {
                blocks.remove(0);
                start += 1;
                ndiv = ndiv.saturating_sub(1);
            }
        }
    }
    let mut bi = guess.clamp(start, start + blocks.len() - 1);
    while bi > start && blocks[bi - start].done.len() < SPAMSUM_LENGTH / 2 {
        bi -= 1;
    }
    let b = &blocks[bi - start];
    let mut p1 = b.done.clone();
    if rh != 0 {
        p1.push(B64[(h[bi] % 64) as usize]);
    } else if let Some(c) = b.last {
        p1.push(c);
    }
    // The block above has the same state when it was never added (no trigger at `bi`).
    let bi2 = if bi + 1 < start + blocks.len() { bi + 1 } else { bi };
    let b2 = &blocks[bi2 - start];
    let mut p2 = b2.done[..b2.hdone.min(b2.done.len())].to_vec();
    if rh != 0 {
        let v = if bi2 - start < ndiv { hh[bi2] } else { h[bi2] };
        p2.push(B64[(v % 64) as usize]);
    } else if let Some(c) = b2.hlast {
        p2.push(c);
    }
    Digest { block_size: MIN_BLOCKSIZE << bi, part1: String::from_utf8(p1).unwrap_or_default(), part2: String::from_utf8(p2).unwrap_or_default() }
}

/// Whether a digest can match at all under scour's matching rule: its first part keeps at least
/// seven characters after run elimination (tiny or uniform data gives shorter parts, and
/// identical short parts would otherwise score 100).
pub fn comparable(d: &Digest) -> bool {
    eliminate_sequences(d.part1.as_bytes()).len() >= 7
}

/// Cut runs of more than three equal characters to three.
pub fn eliminate_sequences(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for (i, &c) in s.iter().enumerate() {
        if i < 3 || c != s[i - 1] || c != s[i - 2] || c != s[i - 3] {
            out.push(c);
        }
    }
    out
}

/// Whether `a` and `b` share a substring of [`ROLLING_WINDOW`] characters.
fn has_common_substring(a: &[u8], b: &[u8]) -> bool {
    if a.len() < ROLLING_WINDOW || b.len() < ROLLING_WINDOW {
        return false;
    }
    a.windows(ROLLING_WINDOW).any(|w| b.windows(ROLLING_WINDOW).any(|v| v == w))
}

/// Edit distance with insertions and deletions costing 1 and substitutions 2.
fn edit_distance(a: &[u8], b: &[u8]) -> u32 {
    let mut prev: Vec<u32> = (0..=b.len() as u32).collect();
    let mut cur = vec![0u32; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        cur[0] = i as u32 + 1;
        for (j, &cb) in b.iter().enumerate() {
            let sub = prev[j] + if ca == cb { 0 } else { 2 };
            cur[j + 1] = sub.min(prev[j + 1] + 1).min(cur[j] + 1);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

fn score_strings(a: &[u8], b: &[u8], block_size: u64) -> u32 {
    if a.len() > SPAMSUM_LENGTH || b.len() > SPAMSUM_LENGTH || !has_common_substring(a, b) {
        return 0;
    }
    let mut score = edit_distance(a, b) as u64;
    score = score * SPAMSUM_LENGTH as u64 / (a.len() + b.len()) as u64;
    score = 100 * score / SPAMSUM_LENGTH as u64;
    if score >= 100 {
        return 0;
    }
    let mut score = 100 - score;
    let cap_from = (99 + ROLLING_WINDOW as u64) / ROLLING_WINDOW as u64 * MIN_BLOCKSIZE;
    if block_size < cap_from {
        let cap = block_size / MIN_BLOCKSIZE * a.len().min(b.len()) as u64;
        score = score.min(cap);
    }
    score as u32
}

/// The ssdeep match score of two digests, 0 (no relation found) to 100.
pub fn compare(x: &Digest, y: &Digest) -> u32 {
    let (b1, b2) = (x.block_size, y.block_size);
    if b1 != b2 && b1 != b2 * 2 && b2 != b1 * 2 {
        return 0;
    }
    let (x1, x2) = (eliminate_sequences(x.part1.as_bytes()), eliminate_sequences(x.part2.as_bytes()));
    let (y1, y2) = (eliminate_sequences(y.part1.as_bytes()), eliminate_sequences(y.part2.as_bytes()));
    if b1 == b2 && x1 == y1 {
        return 100;
    }
    if b1 == b2 {
        score_strings(&x1, &y1, b1).max(score_strings(&x2, &y2, b1 * 2))
    } else if b1 == b2 * 2 {
        score_strings(&x1, &y2, b1)
    } else {
        score_strings(&x2, &y1, b2)
    }
}
