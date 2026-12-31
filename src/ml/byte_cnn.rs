//! Pure-Rust Int8 Multi-Scale Gated 1D Byte-CNN (`MalConv-Nano`, `.scnn` v1 format).
//!
//! End-to-end raw-byte deep neural malware specialist with **zero external ML crates**:
//! - Extracts a deterministic 3-region viewport (`Header 4 KB`, `EntryPoint/Code 4 KB`,
//!   `Tail/Overlay 4 KB`) with an explicit `PAD = 256` token so `0x00` bytes are never
//!   confused with padding, even on 32 MB+ binaries.
//! - Evaluates two parallel Int8-quantized Gated Linear Unit (`Conv1d + GLU`) branches:
//!   - **Fine Branch** (`k=16, s=16`, 32 gated channels): opcodes, magic headers, string fragments
//!   - **Coarse Branch** (`k=64, s=32`, 32 gated channels): packer stubs, entropy transitions, layouts
//! - Runs pure `i8 * i8 -> i32` inner-loop dot products (auto-vectorized to AVX2/NEON SIMD),
//!   finishing in `< 1 ms` per binary on 1 CPU thread in ~72 KiB total footprint.
//! - Produces calibrated probabilities plus exact per-region attribution (`header`,
//!   `entry_code`, `tail_overlay`).

use anyhow::{bail, Context, Result};
use std::path::Path;
use std::time::Instant;

pub const SCNN_MAGIC: [u8; 8] = *b"SCNN\x01\x00\x00\x00";
pub const PAD_TOKEN: u16 = 256;
pub const REGION_NAMES: [&str; 3] = ["header", "entry_code", "tail_overlay"];

#[derive(Clone, Debug)]
pub struct Conv1dI8 {
    pub out_ch: usize,
    pub kernel: usize,
    pub stride: usize,
    pub emb_dim: usize,
    /// Layout: `[out_ch, kernel * emb_dim]` row-major.
    pub weights_q: Vec<i8>,
    pub row_scales: Vec<f32>,
    pub bias: Vec<f32>,
}

#[derive(Clone, Debug)]
pub struct LinearI8 {
    pub out_dim: usize,
    pub in_dim: usize,
    pub weights_q: Vec<i8>,
    pub row_scales: Vec<f32>,
    pub bias: Vec<f32>,
}

impl LinearI8 {
    pub fn forward(&self, input: &[f32], out: &mut [f32]) {
        debug_assert_eq!(input.len(), self.in_dim);
        debug_assert_eq!(out.len(), self.out_dim);
        let in_dim = self.in_dim;
        for o in 0..self.out_dim {
            let row = &self.weights_q[o * in_dim..(o + 1) * in_dim];
            let (mut a0, mut a1, mut a2, mut a3) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
            let (mut a4, mut a5, mut a6, mut a7) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
            let mut j = 0usize;
            while j + 8 <= in_dim {
                unsafe {
                    a0 += *input.get_unchecked(j) * (*row.get_unchecked(j) as f32);
                    a1 += *input.get_unchecked(j + 1) * (*row.get_unchecked(j + 1) as f32);
                    a2 += *input.get_unchecked(j + 2) * (*row.get_unchecked(j + 2) as f32);
                    a3 += *input.get_unchecked(j + 3) * (*row.get_unchecked(j + 3) as f32);
                    a4 += *input.get_unchecked(j + 4) * (*row.get_unchecked(j + 4) as f32);
                    a5 += *input.get_unchecked(j + 5) * (*row.get_unchecked(j + 5) as f32);
                    a6 += *input.get_unchecked(j + 6) * (*row.get_unchecked(j + 6) as f32);
                    a7 += *input.get_unchecked(j + 7) * (*row.get_unchecked(j + 7) as f32);
                }
                j += 8;
            }
            let mut acc = (a0 + a1) + (a2 + a3) + (a4 + a5) + (a6 + a7);
            while j < in_dim {
                acc += input[j] * (row[j] as f32);
                j += 1;
            }
            out[o] = acc * self.row_scales[o] + self.bias[o];
        }
    }
}

#[derive(Clone, Debug)]
pub struct LayerNorm {
    pub gamma: Vec<f32>,
    pub beta: Vec<f32>,
}

impl LayerNorm {
    #[inline]
    pub fn apply_in_place(&self, x: &mut [f32]) {
        let n = x.len() as f32;
        if n <= 0.0 {
            return;
        }
        let mut mean = 0.0f32;
        for &v in x.iter() {
            mean += v;
        }
        mean /= n;
        let mut var = 0.0f32;
        for &v in x.iter() {
            let d = v - mean;
            var += d * d;
        }
        let inv_std = 1.0f32 / (var / n + 1e-5f32).sqrt();
        for i in 0..x.len() {
            x[i] = (x[i] - mean) * inv_std * self.gamma[i] + self.beta[i];
        }
    }
}

#[inline]
fn sigmoid_f32(x: f32) -> f32 {
    if x >= 0.0 {
        1.0 / (1.0 + (-x).exp())
    } else {
        let e = x.exp();
        e / (1.0 + e)
    }
}

#[inline]
fn silu_in_place(x: &mut [f32]) {
    for v in x.iter_mut() {
        *v *= sigmoid_f32(*v);
    }
}

/// Pure-Rust Int8 Multi-Scale Gated 1D Byte-CNN (`MalConv-Nano`).
#[derive(Clone, Debug)]
pub struct ByteCnnModel {
    pub metadata: String,
    pub blake3: [u8; 32],
    pub window_len: usize,
    pub num_regions: usize,
    pub emb_vocab: usize,
    pub emb_dim: usize,
    pub temperature: f32,
    pub bias_offset: f32,
    pub threshold_report: f32,
    pub threshold_alert: f32,
    pub emb_scale: f32,
    /// Layout: `[emb_vocab, emb_dim]`.
    pub emb_q: Vec<i8>,
    pub fine_conv: Conv1dI8,
    pub coarse_conv: Conv1dI8,
    pub ln1: LayerNorm,
    pub fc1: LinearI8,
    pub ln2: LayerNorm,
    pub fc2: LinearI8,
}

#[derive(Clone, Debug)]
pub struct ByteCnnReport {
    pub score: f32,
    pub logit: f32,
    pub threshold_report: f32,
    pub threshold_alert: f32,
    pub suspicious: bool,
    pub malicious: bool,
    pub entry_offset: usize,
    pub top_region: &'static str,
    /// Independent per-region neural probabilities `[header, entry_code, tail_overlay]`.
    pub region_scores: [f32; 3],
    pub elapsed_us: u64,
}

impl ByteCnnReport {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        format!(
            "{{\"score\":{:.4},\"logit\":{:.4},\"threshold_report\":{:.3},\"threshold_alert\":{:.3},\"suspicious\":{},\"malicious\":{},\"entry_offset\":{},\"top_region\":{},\"region_scores\":{{\"header\":{:.4},\"entry_code\":{:.4},\"tail_overlay\":{:.4}}},\"elapsed_us\":{}}}",
            self.score,
            self.logit,
            self.threshold_report,
            self.threshold_alert,
            self.suspicious,
            self.malicious,
            self.entry_offset,
            q(self.top_region),
            self.region_scores[0],
            self.region_scores[1],
            self.region_scores[2],
            self.elapsed_us,
        )
    }
}

/// Locate the executable entry point file offset for ELF, PE, or Mach-O binaries.
/// Returns `None` for non-executable or malformed headers so callers fall back to file midpoint.
pub fn find_entry_offset(data: &[u8]) -> Option<usize> {
    let len = data.len();
    if len < 64 {
        return None;
    }

    // 1. ELF (32-bit or 64-bit, little-endian or big-endian)
    if data.starts_with(b"\x7fELF") {
        let class = data[4];
        let le = data[5] != 2;
        let r16 = |o: usize| -> u16 {
            let b = [data[o], data[o + 1]];
            if le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) }
        };
        let r32 = |o: usize| -> u32 {
            let b = [data[o], data[o + 1], data[o + 2], data[o + 3]];
            if le { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) }
        };
        let r64 = |o: usize| -> u64 {
            let b = [
                data[o], data[o + 1], data[o + 2], data[o + 3],
                data[o + 4], data[o + 5], data[o + 6], data[o + 7],
            ];
            if le { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) }
        };
        if class == 2 && len >= 64 {
            let e_entry = r64(24);
            let e_phoff = usize::try_from(r64(32)).unwrap_or(usize::MAX);
            let e_phentsize = r16(54) as usize;
            let e_phnum = (r16(56) as usize).min(64);
            if e_entry != 0 && e_phentsize >= 56 {
                for i in 0..e_phnum {
                    let Some(off) = i.checked_mul(e_phentsize).and_then(|d| e_phoff.checked_add(d)) else {
                        break;
                    };
                    if off.checked_add(56).is_none_or(|end| end > len) {
                        break;
                    }
                    let p_type = r32(off);
                    if p_type == 1 {
                        // PT_LOAD
                        let p_offset = r64(off + 8);
                        let p_vaddr = r64(off + 16);
                        let p_filesz = r64(off + 32);
                        if e_entry >= p_vaddr && e_entry < p_vaddr.saturating_add(p_filesz) {
                            let file_off = p_offset.saturating_add(e_entry - p_vaddr);
                            if let Ok(fo) = usize::try_from(file_off) && fo < len {
                                return Some(fo);
                            }
                        }
                    }
                }
            }
        } else if class == 1 && len >= 52 {
            let e_entry = r32(24) as u64;
            let e_phoff = r32(28) as usize;
            let e_phentsize = r16(42) as usize;
            let e_phnum = (r16(44) as usize).min(64);
            if e_entry != 0 && e_phentsize >= 32 {
                for i in 0..e_phnum {
                    let Some(off) = i.checked_mul(e_phentsize).and_then(|d| e_phoff.checked_add(d)) else {
                        break;
                    };
                    if off.checked_add(32).is_none_or(|end| end > len) {
                        break;
                    }
                    let p_type = r32(off);
                    if p_type == 1 {
                        let p_offset = r32(off + 4) as u64;
                        let p_vaddr = r32(off + 8) as u64;
                        let p_filesz = r32(off + 16) as u64;
                        if e_entry >= p_vaddr && e_entry < p_vaddr.saturating_add(p_filesz) {
                            let file_off = p_offset.saturating_add(e_entry - p_vaddr);
                            if let Ok(fo) = usize::try_from(file_off) && fo < len {
                                return Some(fo);
                            }
                        }
                    }
                }
            }
        }
        return None;
    }

    // 2. PE (Win32 / Win64 / .NET)
    if data.starts_with(b"MZ") {
        let pe_off = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
        if pe_off.checked_add(44).is_some_and(|end| end <= len) && &data[pe_off..pe_off + 4] == b"PE\x00\x00" {
            let num_sec = (u16::from_le_bytes([data[pe_off + 6], data[pe_off + 7]]) as usize).min(96);
            let opt_size = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
            let ep_rva = u32::from_le_bytes([
                data[pe_off + 24 + 16],
                data[pe_off + 24 + 17],
                data[pe_off + 24 + 18],
                data[pe_off + 24 + 19],
            ]) as u64;
            let sec_base = pe_off.checked_add(24).and_then(|p| p.checked_add(opt_size))?;
            if ep_rva != 0 {
                for i in 0..num_sec {
                    let Some(s) = i.checked_mul(40).and_then(|d| sec_base.checked_add(d)) else {
                        break;
                    };
                    if s.checked_add(40).is_none_or(|end| end > len) {
                        break;
                    }
                    let vsize = u32::from_le_bytes([data[s + 8], data[s + 9], data[s + 10], data[s + 11]]) as u64;
                    let vaddr = u32::from_le_bytes([data[s + 12], data[s + 13], data[s + 14], data[s + 15]]) as u64;
                    let rsize = u32::from_le_bytes([data[s + 16], data[s + 17], data[s + 18], data[s + 19]]) as u64;
                    let roff = u32::from_le_bytes([data[s + 20], data[s + 21], data[s + 22], data[s + 23]]) as u64;
                    let span = vsize.max(rsize);
                    if ep_rva >= vaddr && ep_rva < vaddr.saturating_add(span) {
                        let file_off = roff.saturating_add(ep_rva - vaddr);
                        if let Ok(fo) = usize::try_from(file_off) && fo < len {
                            return Some(fo);
                        }
                    }
                }
            }
        }
        return None;
    }

    // 3. Mach-O 64-bit little-endian (`LC_MAIN = 0x80000028`)
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if magic == 0xfeed_facf && len >= 32 {
        let ncmds = (u32::from_le_bytes([data[16], data[17], data[18], data[19]]) as usize).min(128);
        let mut pos = 32usize;
        for _ in 0..ncmds {
            if pos.checked_add(8).is_none_or(|end| end > len) {
                break;
            }
            let cmd = u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
            let cmdsize = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]) as usize;
            if cmdsize < 8 || pos.checked_add(cmdsize).is_none_or(|end| end > len) {
                break;
            }
            if cmd == 0x8000_0028 && cmdsize >= 16 {
                let entryoff = u64::from_le_bytes([
                    data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11],
                    data[pos + 12], data[pos + 13], data[pos + 14], data[pos + 15],
                ]);
                if let Ok(eo) = usize::try_from(entryoff) && eo < len {
                    return Some(eo);
                }
            }
            pos += cmdsize;
        }
    }

    None
}

/// Extract deterministic `[Header, Entry/Code, Tail/Overlay]` slices of length `window_len`
/// padded with `PAD_TOKEN (256)` on the right, plus the resolved `entry_offset`.
/// Bit-for-bit identical to the Python training preprocessor.
pub fn extract_regions(data: &[u8], window_len: usize) -> (Vec<u16>, usize) {
    let mut out = vec![PAD_TOKEN; 3 * window_len];
    let len = data.len();
    if len == 0 {
        return (out, 0);
    }

    // Region 0: Header [0..min(len, W)]
    let n0 = len.min(window_len);
    for i in 0..n0 {
        out[i] = data[i] as u16;
    }

    // Region 1: EntryPoint / Code (or midpoint fallback)
    let entry_off = match find_entry_offset(data) {
        Some(ep) => ep.min(len.saturating_sub(window_len)),
        None if len > window_len => (len / 2).saturating_sub(window_len / 2),
        None => 0,
    };
    let n1 = (len - entry_off).min(window_len);
    let base1 = window_len;
    for i in 0..n1 {
        out[base1 + i] = data[entry_off + i] as u16;
    }

    // Region 2: Tail / Overlay
    let start2 = len.saturating_sub(window_len);
    let n2 = len - start2;
    let base2 = 2 * window_len;
    for i in 0..n2 {
        out[base2 + i] = data[start2 + i] as u16;
    }

    (out, entry_off)
}

#[inline]
fn dot_i8_scalar(a: &[i8], b: &[i8]) -> i32 {
    debug_assert_eq!(a.len(), b.len());
    let n = a.len();
    let (mut s0, mut s1, mut s2, mut s3) = (0i32, 0i32, 0i32, 0i32);
    let (mut s4, mut s5, mut s6, mut s7) = (0i32, 0i32, 0i32, 0i32);
    let mut i = 0usize;
    while i + 8 <= n {
        unsafe {
            s0 += (*a.get_unchecked(i) as i32) * (*b.get_unchecked(i) as i32);
            s1 += (*a.get_unchecked(i + 1) as i32) * (*b.get_unchecked(i + 1) as i32);
            s2 += (*a.get_unchecked(i + 2) as i32) * (*b.get_unchecked(i + 2) as i32);
            s3 += (*a.get_unchecked(i + 3) as i32) * (*b.get_unchecked(i + 3) as i32);
            s4 += (*a.get_unchecked(i + 4) as i32) * (*b.get_unchecked(i + 4) as i32);
            s5 += (*a.get_unchecked(i + 5) as i32) * (*b.get_unchecked(i + 5) as i32);
            s6 += (*a.get_unchecked(i + 6) as i32) * (*b.get_unchecked(i + 6) as i32);
            s7 += (*a.get_unchecked(i + 7) as i32) * (*b.get_unchecked(i + 7) as i32);
        }
        i += 8;
    }
    let mut sum = (s0 + s1) + (s2 + s3) + (s4 + s5) + (s6 + s7);
    while i < n {
        sum += (a[i] as i32) * (b[i] as i32);
        i += 1;
    }
    sum
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
#[inline(always)]
unsafe fn dot_i8_sse41(a: &[i8], b: &[i8]) -> i32 {
    use std::arch::x86_64::*;
    let n = a.len();
    let pa = a.as_ptr();
    let pb = b.as_ptr();
    let mut acc0 = _mm_setzero_si128();
    let mut acc1 = _mm_setzero_si128();
    let mut i = 0usize;
    while i + 16 <= n {
        unsafe {
            let va0 = _mm_cvtepi8_epi16(_mm_loadl_epi64(pa.add(i) as *const __m128i));
            let vb0 = _mm_cvtepi8_epi16(_mm_loadl_epi64(pb.add(i) as *const __m128i));
            acc0 = _mm_add_epi32(acc0, _mm_madd_epi16(va0, vb0));

            let va1 = _mm_cvtepi8_epi16(_mm_loadl_epi64(pa.add(i + 8) as *const __m128i));
            let vb1 = _mm_cvtepi8_epi16(_mm_loadl_epi64(pb.add(i + 8) as *const __m128i));
            acc1 = _mm_add_epi32(acc1, _mm_madd_epi16(va1, vb1));
        }
        i += 16;
    }
    let s128 = _mm_add_epi32(acc0, acc1);
    let shuf = _mm_shuffle_epi32(s128, 0b01_00_11_10);
    let s2 = _mm_add_epi32(s128, shuf);
    let shuf2 = _mm_shuffle_epi32(s2, 0b00_01_00_01);
    let mut total = _mm_cvtsi128_si32(_mm_add_epi32(s2, shuf2));
    while i < n {
        unsafe {
            total += (*pa.add(i) as i32) * (*pb.add(i) as i32);
        }
        i += 1;
    }
    total
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline(always)]
unsafe fn dot_i8_avx2(a: &[i8], b: &[i8]) -> i32 {
    use std::arch::x86_64::*;
    let n = a.len();
    let pa = a.as_ptr();
    let pb = b.as_ptr();
    let mut acc0 = _mm256_setzero_si256();
    let mut acc1 = _mm256_setzero_si256();
    let mut i = 0usize;
    while i + 32 <= n {
        unsafe {
            let va0 = _mm256_cvtepi8_epi16(_mm_loadu_si128(pa.add(i) as *const __m128i));
            let vb0 = _mm256_cvtepi8_epi16(_mm_loadu_si128(pb.add(i) as *const __m128i));
            acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(va0, vb0));

            let va1 = _mm256_cvtepi8_epi16(_mm_loadu_si128(pa.add(i + 16) as *const __m128i));
            let vb1 = _mm256_cvtepi8_epi16(_mm_loadu_si128(pb.add(i + 16) as *const __m128i));
            acc1 = _mm256_add_epi32(acc1, _mm256_madd_epi16(va1, vb1));
        }
        i += 32;
    }
    while i + 16 <= n {
        unsafe {
            let va = _mm256_cvtepi8_epi16(_mm_loadu_si128(pa.add(i) as *const __m128i));
            let vb = _mm256_cvtepi8_epi16(_mm_loadu_si128(pb.add(i) as *const __m128i));
            acc0 = _mm256_add_epi32(acc0, _mm256_madd_epi16(va, vb));
        }
        i += 16;
    }
    let sum256 = _mm256_add_epi32(acc0, acc1);
    let lo = _mm256_castsi256_si128(sum256);
    let hi = _mm256_extracti128_si256(sum256, 1);
    let s128 = _mm_add_epi32(lo, hi);
    let shuf = _mm_shuffle_epi32(s128, 0b01_00_11_10);
    let s2 = _mm_add_epi32(s128, shuf);
    let shuf2 = _mm_shuffle_epi32(s2, 0b00_01_00_01);
    let mut total = _mm_cvtsi128_si32(_mm_add_epi32(s2, shuf2));
    while i < n {
        unsafe {
            total += (*pa.add(i) as i32) * (*pb.add(i) as i32);
        }
        i += 1;
    }
    total
}

/// ARM64 (`aarch64`) baseline NEON SIMD Int8 dot product (fallback when `dotprod` is unavailable).
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline(always)]
unsafe fn dot_i8_neon(a: &[i8], b: &[i8]) -> i32 {
    use std::arch::aarch64::*;
    let n = a.len().min(b.len());
    let pa = a.as_ptr();
    let pb = b.as_ptr();
    let mut acc0 = vdupq_n_s32(0);
    let mut acc1 = vdupq_n_s32(0);
    let mut i = 0usize;
    while i + 16 <= n {
        unsafe {
            let va = vld1q_s8(pa.add(i));
            let vb = vld1q_s8(pb.add(i));
            let p_lo = vmull_s8(vget_low_s8(va), vget_low_s8(vb));
            let p_hi = vmull_high_s8(va, vb);
            acc0 = vpadalq_s16(acc0, p_lo);
            acc1 = vpadalq_s16(acc1, p_hi);
        }
        i += 16;
    }
    let mut total = vaddvq_s32(vaddq_s32(acc0, acc1));
    while i < n {
        unsafe {
            total += (*pa.add(i) as i32) * (*pb.add(i) as i32);
        }
        i += 1;
    }
    total
}

/// ARM64 (`aarch64`) NEON `dotprod` (`SDOT`) Int8 dot product (Apple Silicon, AWS Graviton 2/3/4,
/// Cortex-A76+). Uses `vdotq_s32` (stabilized in Rust 1.98) for 16 i8x8->i32 MACs per instruction.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,dotprod")]
#[inline(always)]
unsafe fn dot_i8_neon_dotprod(a: &[i8], b: &[i8]) -> i32 {
    use std::arch::aarch64::*;
    let n = a.len().min(b.len());
    let pa = a.as_ptr();
    let pb = b.as_ptr();
    let mut acc0 = vdupq_n_s32(0);
    let mut acc1 = vdupq_n_s32(0);
    let mut i = 0usize;
    while i + 32 <= n {
        unsafe {
            let va0 = vld1q_s8(pa.add(i));
            let vb0 = vld1q_s8(pb.add(i));
            acc0 = vdotq_s32(acc0, va0, vb0);
            let va1 = vld1q_s8(pa.add(i + 16));
            let vb1 = vld1q_s8(pb.add(i + 16));
            acc1 = vdotq_s32(acc1, va1, vb1);
        }
        i += 32;
    }
    while i + 16 <= n {
        unsafe {
            let va = vld1q_s8(pa.add(i));
            let vb = vld1q_s8(pb.add(i));
            acc0 = vdotq_s32(acc0, va, vb);
        }
        i += 16;
    }
    let mut total = vaddvq_s32(vaddq_s32(acc0, acc1));
    while i < n {
        unsafe {
            total += (*pa.add(i) as i32) * (*pb.add(i) as i32);
        }
        i += 1;
    }
    total
}

impl ByteCnnModel {
    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon,dotprod")]
    unsafe fn eval_conv_glu_region_neon_dotprod(&self, conv: &Conv1dI8, emb_reg: &[i8], out_pool: &mut [f32]) {
        let pairs = conv.out_ch / 2;
        let k_len = conv.kernel * conv.emb_dim;
        let stride_bytes = conv.stride * conv.emb_dim;
        let steps = (self.window_len - conv.kernel) / conv.stride + 1;
        let inv_steps = 1.0f32 / (steps as f32);

        let (max_buf, mean_buf) = out_pool.split_at_mut(pairs);
        max_buf.fill(f32::NEG_INFINITY);
        mean_buf.fill(0.0);

        let mut combined_scale = [0.0f32; 128];
        for f in 0..conv.out_ch {
            combined_scale[f] = self.emb_scale * conv.row_scales[f];
        }

        for t in 0..steps {
            let x_win = &emb_reg[t * stride_bytes..t * stride_bytes + k_len];
            for c in 0..pairs {
                let w_val = &conv.weights_q[c * k_len..(c + 1) * k_len];
                let w_gate = &conv.weights_q[(pairs + c) * k_len..(pairs + c + 1) * k_len];
                let dv = unsafe { dot_i8_neon_dotprod(x_win, w_val) };
                let dg = unsafe { dot_i8_neon_dotprod(x_win, w_gate) };
                let v = (dv as f32) * combined_scale[c] + conv.bias[c];
                let g = (dg as f32) * combined_scale[pairs + c] + conv.bias[pairs + c];
                let act = v * sigmoid_f32(g);
                if act > max_buf[c] {
                    max_buf[c] = act;
                }
                mean_buf[c] += act;
            }
        }
        for m in mean_buf.iter_mut() {
            *m *= inv_steps;
        }
    }

    #[cfg(target_arch = "aarch64")]
    #[target_feature(enable = "neon")]
    unsafe fn eval_conv_glu_region_neon(&self, conv: &Conv1dI8, emb_reg: &[i8], out_pool: &mut [f32]) {
        let pairs = conv.out_ch / 2;
        let k_len = conv.kernel * conv.emb_dim;
        let stride_bytes = conv.stride * conv.emb_dim;
        let steps = (self.window_len - conv.kernel) / conv.stride + 1;
        let inv_steps = 1.0f32 / (steps as f32);

        let (max_buf, mean_buf) = out_pool.split_at_mut(pairs);
        max_buf.fill(f32::NEG_INFINITY);
        mean_buf.fill(0.0);

        let mut combined_scale = [0.0f32; 128];
        for f in 0..conv.out_ch {
            combined_scale[f] = self.emb_scale * conv.row_scales[f];
        }

        for t in 0..steps {
            let x_win = &emb_reg[t * stride_bytes..t * stride_bytes + k_len];
            for c in 0..pairs {
                let w_val = &conv.weights_q[c * k_len..(c + 1) * k_len];
                let w_gate = &conv.weights_q[(pairs + c) * k_len..(pairs + c + 1) * k_len];
                let dv = unsafe { dot_i8_neon(x_win, w_val) };
                let dg = unsafe { dot_i8_neon(x_win, w_gate) };
                let v = (dv as f32) * combined_scale[c] + conv.bias[c];
                let g = (dg as f32) * combined_scale[pairs + c] + conv.bias[pairs + c];
                let act = v * sigmoid_f32(g);
                if act > max_buf[c] {
                    max_buf[c] = act;
                }
                mean_buf[c] += act;
            }
        }
        for m in mean_buf.iter_mut() {
            *m *= inv_steps;
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    unsafe fn eval_conv_glu_region_avx2(&self, conv: &Conv1dI8, emb_reg: &[i8], out_pool: &mut [f32]) {
        let pairs = conv.out_ch / 2;
        let k_len = conv.kernel * conv.emb_dim;
        let stride_bytes = conv.stride * conv.emb_dim;
        let steps = (self.window_len - conv.kernel) / conv.stride + 1;
        let inv_steps = 1.0f32 / (steps as f32);

        let (max_buf, mean_buf) = out_pool.split_at_mut(pairs);
        max_buf.fill(f32::NEG_INFINITY);
        mean_buf.fill(0.0);

        let mut combined_scale = [0.0f32; 128];
        for f in 0..conv.out_ch {
            combined_scale[f] = self.emb_scale * conv.row_scales[f];
        }

        for t in 0..steps {
            let x_win = &emb_reg[t * stride_bytes..t * stride_bytes + k_len];
            for c in 0..pairs {
                let w_val = &conv.weights_q[c * k_len..(c + 1) * k_len];
                let w_gate = &conv.weights_q[(pairs + c) * k_len..(pairs + c + 1) * k_len];
                let dv = unsafe { dot_i8_avx2(x_win, w_val) };
                let dg = unsafe { dot_i8_avx2(x_win, w_gate) };
                let v = (dv as f32) * combined_scale[c] + conv.bias[c];
                let g = (dg as f32) * combined_scale[pairs + c] + conv.bias[pairs + c];
                let act = v * sigmoid_f32(g);
                if act > max_buf[c] {
                    max_buf[c] = act;
                }
                mean_buf[c] += act;
            }
        }
        for m in mean_buf.iter_mut() {
            *m *= inv_steps;
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sse4.1")]
    unsafe fn eval_conv_glu_region_sse41(&self, conv: &Conv1dI8, emb_reg: &[i8], out_pool: &mut [f32]) {
        let pairs = conv.out_ch / 2;
        let k_len = conv.kernel * conv.emb_dim;
        let stride_bytes = conv.stride * conv.emb_dim;
        let steps = (self.window_len - conv.kernel) / conv.stride + 1;
        let inv_steps = 1.0f32 / (steps as f32);

        let (max_buf, mean_buf) = out_pool.split_at_mut(pairs);
        max_buf.fill(f32::NEG_INFINITY);
        mean_buf.fill(0.0);

        let mut combined_scale = [0.0f32; 128];
        for f in 0..conv.out_ch {
            combined_scale[f] = self.emb_scale * conv.row_scales[f];
        }

        for t in 0..steps {
            let x_win = &emb_reg[t * stride_bytes..t * stride_bytes + k_len];
            for c in 0..pairs {
                let w_val = &conv.weights_q[c * k_len..(c + 1) * k_len];
                let w_gate = &conv.weights_q[(pairs + c) * k_len..(pairs + c + 1) * k_len];
                let dv = unsafe { dot_i8_sse41(x_win, w_val) };
                let dg = unsafe { dot_i8_sse41(x_win, w_gate) };
                let v = (dv as f32) * combined_scale[c] + conv.bias[c];
                let g = (dg as f32) * combined_scale[pairs + c] + conv.bias[pairs + c];
                let act = v * sigmoid_f32(g);
                if act > max_buf[c] {
                    max_buf[c] = act;
                }
                mean_buf[c] += act;
            }
        }
        for m in mean_buf.iter_mut() {
            *m *= inv_steps;
        }
    }

    /// Evaluate one Conv1d + GLU branch over one packed `i8` embedded region `[window_len * emb_dim]`,
    /// writing `[max_pool(pairs), mean_pool(pairs)]` into `out_pool` (length `2 * pairs`).
    #[allow(unreachable_code)]
    fn eval_conv_glu_region(&self, conv: &Conv1dI8, emb_reg: &[i8], out_pool: &mut [f32]) {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            unsafe {
                self.eval_conv_glu_region_avx2(conv, emb_reg, out_pool);
            }
            return;
        }
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("sse4.1") {
            unsafe {
                self.eval_conv_glu_region_sse41(conv, emb_reg, out_pool);
            }
            return;
        }
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("dotprod") {
                unsafe {
                    self.eval_conv_glu_region_neon_dotprod(conv, emb_reg, out_pool);
                }
            } else {
                unsafe {
                    self.eval_conv_glu_region_neon(conv, emb_reg, out_pool);
                }
            }
            return;
        }
        let pairs = conv.out_ch / 2;
        debug_assert_eq!(out_pool.len(), 2 * pairs);
        let k_len = conv.kernel * conv.emb_dim;
        let stride_bytes = conv.stride * conv.emb_dim;
        let steps = (self.window_len - conv.kernel) / conv.stride + 1;
        let inv_steps = 1.0f32 / (steps as f32);

        let (max_buf, mean_buf) = out_pool.split_at_mut(pairs);
        for v in max_buf.iter_mut() {
            *v = f32::NEG_INFINITY;
        }
        for v in mean_buf.iter_mut() {
            *v = 0.0;
        }

        // Precompute combined `emb_scale * row_scale[f]` once per filter.
        let mut combined_scale = [0.0f32; 128];
        for f in 0..conv.out_ch {
            combined_scale[f] = self.emb_scale * conv.row_scales[f];
        }

        for t in 0..steps {
            let x_win = &emb_reg[t * stride_bytes..t * stride_bytes + k_len];
            for c in 0..pairs {
                let w_val = &conv.weights_q[c * k_len..(c + 1) * k_len];
                let w_gate = &conv.weights_q[(pairs + c) * k_len..(pairs + c + 1) * k_len];
                let v = (dot_i8_scalar(x_win, w_val) as f32) * combined_scale[c] + conv.bias[c];
                let g = (dot_i8_scalar(x_win, w_gate) as f32) * combined_scale[pairs + c] + conv.bias[pairs + c];
                let act = v * sigmoid_f32(g);
                if act > max_buf[c] {
                    max_buf[c] = act;
                }
                mean_buf[c] += act;
            }
        }
        for m in mean_buf.iter_mut() {
            *m *= inv_steps;
        }
    }

    fn eval_head_from_normed(&self, normed_pooled: &[f32]) -> f32 {
        let mut h = vec![0.0f32; self.fc1.out_dim];
        self.fc1.forward(normed_pooled, &mut h);
        self.ln2.apply_in_place(&mut h);
        silu_in_place(&mut h);
        let mut out = [0.0f32; 1];
        self.fc2.forward(&h, &mut out);
        (out[0] + self.bias_offset) / self.temperature
    }

    /// Run full multi-region Int8 `MalConv-Nano` inference on raw file bytes.
    pub fn evaluate(&self, data: &[u8]) -> ByteCnnReport {
        let t0 = Instant::now();
        let (tokens, entry_offset) = extract_regions(data, self.window_len);
        let fine_pairs = self.fine_conv.out_ch / 2;
        let coarse_pairs = self.coarse_conv.out_ch / 2;
        let reg_dim = 2 * fine_pairs + 2 * coarse_pairs;
        let total_dim = self.num_regions * reg_dim;

        let mut pooled = vec![0.0f32; total_dim];
        let mut emb_reg = vec![0i8; self.window_len * self.emb_dim];

        for r in 0..self.num_regions {
            let r_toks = &tokens[r * self.window_len..(r + 1) * self.window_len];
            // Materialize contiguous `i8` embeddings for this region (`32 KiB`, fits in L1 cache!)
            for (i, &tok) in r_toks.iter().enumerate() {
                let src = (tok as usize) * self.emb_dim;
                let dst = i * self.emb_dim;
                emb_reg[dst..dst + self.emb_dim].copy_from_slice(&self.emb_q[src..src + self.emb_dim]);
            }
            let r_out = &mut pooled[r * reg_dim..(r + 1) * reg_dim];
            let (fine_out, coarse_out) = r_out.split_at_mut(2 * fine_pairs);
            self.eval_conv_glu_region(&self.fine_conv, &emb_reg, fine_out);
            self.eval_conv_glu_region(&self.coarse_conv, &emb_reg, coarse_out);
        }

        // LayerNorm + Classification Head
        self.ln1.apply_in_place(&mut pooled);
        let logit = self.eval_head_from_normed(&pooled);
        let score = sigmoid_f32(logit);

        // Exact per-region attribution (~4 us): score each 128-dim block isolated
        let mut region_scores = [0.0f32; 3];
        let mut masked = vec![0.0f32; total_dim];
        for (r, slot) in region_scores.iter_mut().enumerate().take(self.num_regions.min(3)) {
            masked.fill(0.0);
            let s = r * reg_dim;
            masked[s..s + reg_dim].copy_from_slice(&pooled[s..s + reg_dim]);
            *slot = sigmoid_f32(self.eval_head_from_normed(&masked));
        }
        let mut best_idx = 0usize;
        for r in 1..3 {
            if region_scores[r] > region_scores[best_idx] {
                best_idx = r;
            }
        }

        ByteCnnReport {
            score,
            logit,
            threshold_report: self.threshold_report,
            threshold_alert: self.threshold_alert,
            suspicious: score >= self.threshold_report,
            malicious: score >= self.threshold_alert,
            entry_offset,
            top_region: REGION_NAMES[best_idx],
            region_scores,
            elapsed_us: t0.elapsed().as_micros() as u64,
        }
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("reading .scnn byte-CNN model {}", path.display()))?;
        Self::from_bytes(&bytes)
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        let mut body = Vec::with_capacity(80 * 1024);
        let meta_b = self.metadata.as_bytes();
        body.extend_from_slice(&(meta_b.len() as u32).to_le_bytes());
        body.extend_from_slice(meta_b);

        for v in [
            self.window_len as u32,
            self.num_regions as u32,
            self.emb_vocab as u32,
            self.emb_dim as u32,
            self.fine_conv.kernel as u32,
            self.fine_conv.stride as u32,
            (self.fine_conv.out_ch / 2) as u32,
            self.coarse_conv.kernel as u32,
            self.coarse_conv.stride as u32,
            (self.coarse_conv.out_ch / 2) as u32,
            self.fc1.out_dim as u32,
        ] {
            body.extend_from_slice(&v.to_le_bytes());
        }
        for f in [
            self.temperature,
            self.bias_offset,
            self.threshold_report,
            self.threshold_alert,
            self.emb_scale,
        ] {
            body.extend_from_slice(&f.to_le_bytes());
        }
        for &w in &self.emb_q {
            body.push(w as u8);
        }
        write_conv(&self.fine_conv, &mut body);
        write_conv(&self.coarse_conv, &mut body);
        write_ln(&self.ln1, &mut body);
        write_linear(&self.fc1, &mut body);
        write_ln(&self.ln2, &mut body);
        write_linear(&self.fc2, &mut body);

        let hash = *blake3::hash(&body).as_bytes();
        let mut out = Vec::with_capacity(40 + body.len());
        out.extend_from_slice(&SCNN_MAGIC);
        out.extend_from_slice(&hash);
        out.extend_from_slice(&body);
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 44 || bytes[..8] != SCNN_MAGIC {
            bail!("invalid .scnn header (expected SCNN v1)");
        }
        let mut expected_hash = [0u8; 32];
        expected_hash.copy_from_slice(&bytes[8..40]);
        let body = &bytes[40..];
        let actual_hash = *blake3::hash(body).as_bytes();
        if actual_hash != expected_hash {
            bail!("corrupted .scnn model: BLAKE3 integrity check failed");
        }

        let mut cur = body;
        let meta_len = take_u32(&mut cur)? as usize;
        if meta_len > 4096 {
            bail!("unreasonable .scnn metadata length {meta_len}");
        }
        let metadata = String::from_utf8(take_bytes(&mut cur, meta_len)?.to_vec())
            .context("invalid UTF-8 .scnn metadata")?;

        let window_len = take_u32(&mut cur)? as usize;
        let num_regions = take_u32(&mut cur)? as usize;
        let emb_vocab = take_u32(&mut cur)? as usize;
        let emb_dim = take_u32(&mut cur)? as usize;
        let fine_k = take_u32(&mut cur)? as usize;
        let fine_s = take_u32(&mut cur)? as usize;
        let fine_pairs = take_u32(&mut cur)? as usize;
        let coarse_k = take_u32(&mut cur)? as usize;
        let coarse_s = take_u32(&mut cur)? as usize;
        let coarse_pairs = take_u32(&mut cur)? as usize;
        let hidden_dim = take_u32(&mut cur)? as usize;

        if !(64..=65536).contains(&window_len) || num_regions != 3 || emb_vocab != 257 || emb_dim == 0 || emb_dim > 64 {
            bail!("unsupported .scnn geometry: W={window_len} R={num_regions} V={emb_vocab} E={emb_dim}");
        }
        if fine_pairs == 0 || fine_pairs > 64 || coarse_pairs == 0 || coarse_pairs > 64 || hidden_dim == 0 || hidden_dim > 1024 {
            bail!("unsupported .scnn channel counts: fine={fine_pairs} coarse={coarse_pairs} hid={hidden_dim}");
        }
        if fine_k == 0 || fine_k > window_len || fine_s == 0 || fine_s > window_len
            || coarse_k == 0 || coarse_k > window_len || coarse_s == 0 || coarse_s > window_len
        {
            bail!("unsupported .scnn conv kernel/stride: fine=({fine_k},{fine_s}) coarse=({coarse_k},{coarse_s}) W={window_len}");
        }

        let temperature = take_f32(&mut cur)?.max(1e-3);
        let bias_offset = take_f32(&mut cur)?;
        let threshold_report = take_f32(&mut cur)?;
        let threshold_alert = take_f32(&mut cur)?;
        let emb_scale = take_f32(&mut cur)?;

        let emb_raw = take_bytes(&mut cur, emb_vocab * emb_dim)?;
        let emb_q: Vec<i8> = emb_raw.iter().map(|&b| b as i8).collect();

        let fine_conv = read_conv(&mut cur, 2 * fine_pairs, fine_k, fine_s, emb_dim)?;
        let coarse_conv = read_conv(&mut cur, 2 * coarse_pairs, coarse_k, coarse_s, emb_dim)?;

        let reg_dim = 2 * fine_pairs + 2 * coarse_pairs;
        let total_dim = num_regions * reg_dim;
        let ln1 = read_ln(&mut cur, total_dim)?;
        let fc1 = read_linear(&mut cur, hidden_dim, total_dim)?;
        let ln2 = read_ln(&mut cur, hidden_dim)?;
        let fc2 = read_linear(&mut cur, 1, hidden_dim)?;

        Ok(Self {
            metadata,
            blake3: actual_hash,
            window_len,
            num_regions,
            emb_vocab,
            emb_dim,
            temperature,
            bias_offset,
            threshold_report,
            threshold_alert,
            emb_scale,
            emb_q,
            fine_conv,
            coarse_conv,
            ln1,
            fc1,
            ln2,
            fc2,
        })
    }
}

fn write_conv(c: &Conv1dI8, out: &mut Vec<u8>) {
    for &w in &c.weights_q {
        out.push(w as u8);
    }
    for &s in &c.row_scales {
        out.extend_from_slice(&s.to_le_bytes());
    }
    for &b in &c.bias {
        out.extend_from_slice(&b.to_le_bytes());
    }
}

fn read_conv(cur: &mut &[u8], out_ch: usize, kernel: usize, stride: usize, emb_dim: usize) -> Result<Conv1dI8> {
    let raw = take_bytes(cur, out_ch * kernel * emb_dim)?;
    let weights_q: Vec<i8> = raw.iter().map(|&b| b as i8).collect();
    let mut row_scales = Vec::with_capacity(out_ch);
    for _ in 0..out_ch {
        row_scales.push(take_f32(cur)?);
    }
    let mut bias = Vec::with_capacity(out_ch);
    for _ in 0..out_ch {
        bias.push(take_f32(cur)?);
    }
    Ok(Conv1dI8 {
        out_ch,
        kernel,
        stride,
        emb_dim,
        weights_q,
        row_scales,
        bias,
    })
}

fn write_ln(ln: &LayerNorm, out: &mut Vec<u8>) {
    for &g in &ln.gamma {
        out.extend_from_slice(&g.to_le_bytes());
    }
    for &b in &ln.beta {
        out.extend_from_slice(&b.to_le_bytes());
    }
}

fn read_ln(cur: &mut &[u8], dim: usize) -> Result<LayerNorm> {
    let mut gamma = Vec::with_capacity(dim);
    for _ in 0..dim {
        gamma.push(take_f32(cur)?);
    }
    let mut beta = Vec::with_capacity(dim);
    for _ in 0..dim {
        beta.push(take_f32(cur)?);
    }
    Ok(LayerNorm { gamma, beta })
}

fn write_linear(l: &LinearI8, out: &mut Vec<u8>) {
    for &w in &l.weights_q {
        out.push(w as u8);
    }
    for &s in &l.row_scales {
        out.extend_from_slice(&s.to_le_bytes());
    }
    for &b in &l.bias {
        out.extend_from_slice(&b.to_le_bytes());
    }
}

fn read_linear(cur: &mut &[u8], out_dim: usize, in_dim: usize) -> Result<LinearI8> {
    let raw = take_bytes(cur, out_dim * in_dim)?;
    let weights_q: Vec<i8> = raw.iter().map(|&b| b as i8).collect();
    let mut row_scales = Vec::with_capacity(out_dim);
    for _ in 0..out_dim {
        row_scales.push(take_f32(cur)?);
    }
    let mut bias = Vec::with_capacity(out_dim);
    for _ in 0..out_dim {
        bias.push(take_f32(cur)?);
    }
    Ok(LinearI8 {
        out_dim,
        in_dim,
        weights_q,
        row_scales,
        bias,
    })
}

fn take_bytes<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if cur.len() < n {
        bail!("unexpected EOF in .scnn model (needed {n} bytes)");
    }
    let (h, t) = cur.split_at(n);
    *cur = t;
    Ok(h)
}

fn take_u32(cur: &mut &[u8]) -> Result<u32> {
    let b = take_bytes(cur, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn take_f32(cur: &mut &[u8]) -> Result<f32> {
    let b = take_bytes(cur, 4)?;
    Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scnn_roundtrip_and_entry_locator() {
        let model = ByteCnnModel {
            metadata: "unit-test-nano".into(),
            blake3: [0u8; 32],
            window_len: 128,
            num_regions: 3,
            emb_vocab: 257,
            emb_dim: 8,
            temperature: 1.0,
            bias_offset: 0.0,
            threshold_report: 0.75,
            threshold_alert: 0.95,
            emb_scale: 0.01,
            emb_q: vec![5i8; 257 * 8],
            fine_conv: Conv1dI8 {
                out_ch: 8,
                kernel: 16,
                stride: 16,
                emb_dim: 8,
                weights_q: vec![3i8; 8 * 16 * 8],
                row_scales: vec![0.01; 8],
                bias: vec![0.1; 8],
            },
            coarse_conv: Conv1dI8 {
                out_ch: 8,
                kernel: 64,
                stride: 32,
                emb_dim: 8,
                weights_q: vec![2i8; 8 * 64 * 8],
                row_scales: vec![0.01; 8],
                bias: vec![-0.05; 8],
            },
            ln1: LayerNorm { gamma: vec![1.0; 48], beta: vec![0.0; 48] },
            fc1: LinearI8 {
                out_dim: 8,
                in_dim: 48,
                weights_q: vec![4i8; 8 * 48],
                row_scales: vec![0.01; 8],
                bias: vec![0.0; 8],
            },
            ln2: LayerNorm { gamma: vec![1.0; 8], beta: vec![0.0; 8] },
            fc2: LinearI8 {
                out_dim: 1,
                in_dim: 8,
                weights_q: vec![10i8; 8],
                row_scales: vec![0.02],
                bias: vec![0.25],
            },
        };
        let bytes = model.serialize().unwrap();
        let loaded = ByteCnnModel::from_bytes(&bytes).unwrap();
        assert_eq!(loaded.metadata, "unit-test-nano");

        // Corrupted byte fails BLAKE3 check
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() ^= 0xff;
        assert!(ByteCnnModel::from_bytes(&bad).is_err());

        // Evaluate synthetic ELF
        let mut elf = vec![0x90u8; 4096];
        elf[..4].copy_from_slice(b"\x7fELF");
        let rep = loaded.evaluate(&elf);
        assert!(rep.score.is_finite() && rep.score > 0.0 && rep.score < 1.0);
        assert!(rep.to_json().contains("\"top_region\":"));

        // Verify SSE4.1 & AVX2 Int8 dot products match scalar bit-for-bit across all sizes
        #[cfg(target_arch = "x86_64")]
        {
            for len in [1usize, 15, 16, 31, 32, 128, 512, 519] {
                let a: Vec<i8> = (0..len).map(|i| ((i * 37) as i32 % 255 - 127) as i8).collect();
                let b: Vec<i8> = (0..len).map(|i| ((i * 53) as i32 % 255 - 127) as i8).collect();
                let s_ref = dot_i8_scalar(&a, &b);
                if std::arch::is_x86_feature_detected!("sse4.1") {
                    assert_eq!(s_ref, unsafe { dot_i8_sse41(&a, &b) }, "SSE4.1 mismatch at len={len}");
                }
                if std::arch::is_x86_feature_detected!("avx2") {
                    assert_eq!(s_ref, unsafe { dot_i8_avx2(&a, &b) }, "AVX2 mismatch at len={len}");
                }
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            for len in [1usize, 15, 16, 31, 32, 128, 512, 519] {
                let a: Vec<i8> = (0..len).map(|i| ((i * 37) as i32 % 255 - 127) as i8).collect();
                let b: Vec<i8> = (0..len).map(|i| ((i * 53) as i32 % 255 - 127) as i8).collect();
                let s_ref = dot_i8_scalar(&a, &b);
                assert_eq!(s_ref, unsafe { dot_i8_neon(&a, &b) }, "NEON mismatch at len={len}");
                if std::arch::is_aarch64_feature_detected!("dotprod") {
                    assert_eq!(s_ref, unsafe { dot_i8_neon_dotprod(&a, &b) }, "NEON dotprod mismatch at len={len}");
                }
            }
        }
    }

    #[test]
    fn embedded_malconv_nano_loads_and_scores_cleanly() {
        let cnn = crate::ml::embedded_byte_cnn().expect("embedded malconv_nano.scnn loads & passes BLAKE3");
        assert_eq!(cnn.window_len, 4096);
        assert_eq!(cnn.num_regions, 3);
        let mut elf = vec![0u8; 4096];
        elf[..4].copy_from_slice(b"\x7fELF");
        let rep = cnn.evaluate(&elf);
        assert!(rep.score.is_finite() && rep.score >= 0.0 && rep.score <= 1.0);
    }

    #[test]
    fn find_entry_offset_rejects_max_header_offsets_without_overflow() {
        // Fuzz regression: ELF64 with e_phoff = u64::MAX previously overflowed `off + 56`.
        let mut elf64 = vec![0u8; 128];
        elf64[..4].copy_from_slice(b"\x7fELF");
        elf64[4] = 2; // 64-bit
        elf64[5] = 1; // LE
        elf64[24..32].copy_from_slice(&1u64.to_le_bytes()); // e_entry
        elf64[32..40].copy_from_slice(&u64::MAX.to_le_bytes()); // e_phoff = MAX
        elf64[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf64[56..58].copy_from_slice(&4u16.to_le_bytes()); // e_phnum
        assert_eq!(find_entry_offset(&elf64), None);

        // PE with pe_off = u32::MAX
        let mut pe = vec![0u8; 128];
        pe[..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(find_entry_offset(&pe), None);

        // Mach-O 64 with cmdsize = u32::MAX
        let mut macho = vec![0u8; 128];
        macho[..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        macho[16..20].copy_from_slice(&2u32.to_le_bytes());
        macho[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(find_entry_offset(&macho), None);
    }
}
