//! Pure-Rust Int8-Quantized Residual Tabular MLP (`TabularMlp`).
//!
//! Provides smooth diagonal hyperplane diversity alongside axis-aligned GBDT and CatBoost
//! oblivious trees with zero external ML crates. Weights are stored as per-output-channel
//! symmetric `i8` + `f32` scale (~230 KB for generic 728-dim, ~830 KB for PE 2616-dim),
//! evaluating in ~30-70 us via auto-vectorized FMA inner loops.

use anyhow::{bail, Result};
use std::path::Path;

pub const SMLP_MAGIC: [u8; 8] = *b"SMLP\x01\x00\x00\x00";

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
            // 8-wide unrolled accumulator so LLVM emits AVX2/NEON FMA loops cleanly.
            let mut a0 = 0.0f32;
            let mut a1 = 0.0f32;
            let mut a2 = 0.0f32;
            let mut a3 = 0.0f32;
            let mut a4 = 0.0f32;
            let mut a5 = 0.0f32;
            let mut a6 = 0.0f32;
            let mut a7 = 0.0f32;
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

    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.out_dim as u32).to_le_bytes());
        out.extend_from_slice(&(self.in_dim as u32).to_le_bytes());
        for &w in &self.weights_q {
            out.push(w as u8);
        }
        for &s in &self.row_scales {
            out.extend_from_slice(&s.to_le_bytes());
        }
        for &b in &self.bias {
            out.extend_from_slice(&b.to_le_bytes());
        }
    }

    fn read_from(cur: &mut &[u8]) -> Result<Self> {
        let out_dim = take_u32(cur)? as usize;
        let in_dim = take_u32(cur)? as usize;
        if out_dim == 0 || in_dim == 0 || out_dim > 4096 || in_dim > 8192 {
            bail!("unreasonable LinearI8 dims {out_dim}x{in_dim}");
        }
        let n_w = out_dim * in_dim;
        let raw_w = take_bytes(cur, n_w)?;
        let weights_q: Vec<i8> = raw_w.iter().map(|&b| b as i8).collect();
        let mut row_scales = Vec::with_capacity(out_dim);
        for _ in 0..out_dim {
            row_scales.push(take_f32(cur)?);
        }
        let mut bias = Vec::with_capacity(out_dim);
        for _ in 0..out_dim {
            bias.push(take_f32(cur)?);
        }
        Ok(Self {
            out_dim,
            in_dim,
            weights_q,
            row_scales,
            bias,
        })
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

    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.gamma.len() as u32).to_le_bytes());
        for &g in &self.gamma {
            out.extend_from_slice(&g.to_le_bytes());
        }
        for &b in &self.beta {
            out.extend_from_slice(&b.to_le_bytes());
        }
    }

    fn read_from(cur: &mut &[u8]) -> Result<Self> {
        let dim = take_u32(cur)? as usize;
        if dim == 0 || dim > 4096 {
            bail!("unreasonable LayerNorm dim {dim}");
        }
        let mut gamma = Vec::with_capacity(dim);
        for _ in 0..dim {
            gamma.push(take_f32(cur)?);
        }
        let mut beta = Vec::with_capacity(dim);
        for _ in 0..dim {
            beta.push(take_f32(cur)?);
        }
        Ok(Self { gamma, beta })
    }
}

#[inline]
fn silu_in_place(x: &mut [f32]) {
    for v in x.iter_mut() {
        let z = *v;
        *v = z / (1.0f32 + (-z).exp());
    }
}

/// Residual Tabular MLP:
/// `SignedLog1p + Standardize + Clip[-8,8] -> Linear(D->H1)+LN+SiLU -> ResBlock(H1) -> Linear(H1->H2)+LN+SiLU -> Linear(H2->1)`
#[derive(Clone, Debug)]
pub struct TabularMlp {
    pub in_dim: usize,
    pub mean: Vec<f32>,
    pub inv_std: Vec<f32>,
    pub fc_in: LinearI8,
    pub ln_in: LayerNorm,
    pub res_fc1: LinearI8,
    pub res_ln1: LayerNorm,
    pub res_fc2: LinearI8,
    pub res_ln2: LayerNorm,
    pub fc_mid: LinearI8,
    pub ln_mid: LayerNorm,
    pub fc_out: LinearI8,
}

impl TabularMlp {
    pub fn predict_logit(&self, features: &[f32]) -> f64 {
        let d = self.in_dim;
        let h1_dim = self.fc_in.out_dim;
        let h2_dim = self.fc_mid.out_dim;

        // Zero-allocation fast path for standard Scour-ML v3 dimensions (d <= 2624, h1 <= 512, h2 <= 256)
        if d <= 2624 && h1_dim <= 512 && h2_dim <= 256 {
            let mut x_buf = [0.0f32; 2624];
            let x = &mut x_buf[..d];
            for i in 0..d {
                let raw = features.get(i).copied().unwrap_or(0.0);
                let sl = if raw.is_finite() {
                    if raw >= 0.0 { raw.ln_1p() } else { -(-raw).ln_1p() }
                } else {
                    0.0
                };
                x[i] = ((sl - self.mean[i]) * self.inv_std[i]).clamp(-8.0, 8.0);
            }
            let mut h1_buf = [0.0f32; 512];
            let mut r1_buf = [0.0f32; 512];
            let mut r2_buf = [0.0f32; 512];
            let mut h2_buf = [0.0f32; 256];
            let h1 = &mut h1_buf[..h1_dim];
            let r1 = &mut r1_buf[..h1_dim];
            let r2 = &mut r2_buf[..h1_dim];
            let h2 = &mut h2_buf[..h2_dim];

            self.fc_in.forward(x, h1);
            self.ln_in.apply_in_place(h1);
            silu_in_place(h1);

            self.res_fc1.forward(h1, r1);
            self.res_ln1.apply_in_place(r1);
            silu_in_place(r1);

            self.res_fc2.forward(r1, r2);
            self.res_ln2.apply_in_place(r2);
            for i in 0..h1_dim {
                h1[i] += r2[i];
            }
            silu_in_place(h1);

            self.fc_mid.forward(h1, h2);
            self.ln_mid.apply_in_place(h2);
            silu_in_place(h2);

            let mut out = [0.0f32; 1];
            self.fc_out.forward(h2, &mut out);
            return out[0] as f64;
        }

        let mut x = vec![0.0f32; d];
        for i in 0..d {
            let raw = features.get(i).copied().unwrap_or(0.0);
            let sl = if raw.is_finite() {
                if raw >= 0.0 { raw.ln_1p() } else { -(-raw).ln_1p() }
            } else {
                0.0
            };
            x[i] = ((sl - self.mean[i]) * self.inv_std[i]).clamp(-8.0, 8.0);
        }

        let mut h1 = vec![0.0f32; h1_dim];
        self.fc_in.forward(&x, &mut h1);
        self.ln_in.apply_in_place(&mut h1);
        silu_in_place(&mut h1);

        let mut r1 = vec![0.0f32; h1_dim];
        self.res_fc1.forward(&h1, &mut r1);
        self.res_ln1.apply_in_place(&mut r1);
        silu_in_place(&mut r1);

        let mut r2 = vec![0.0f32; h1_dim];
        self.res_fc2.forward(&r1, &mut r2);
        self.res_ln2.apply_in_place(&mut r2);
        for i in 0..h1_dim {
            h1[i] += r2[i];
        }
        silu_in_place(&mut h1);

        let mut h2 = vec![0.0f32; h2_dim];
        self.fc_mid.forward(&h1, &mut h2);
        self.ln_mid.apply_in_place(&mut h2);
        silu_in_place(&mut h2);

        let mut out = [0.0f32; 1];
        self.fc_out.forward(&h2, &mut out);
        out[0] as f64
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.in_dim as u32).to_le_bytes());
        for &m in &self.mean {
            out.extend_from_slice(&m.to_le_bytes());
        }
        for &s in &self.inv_std {
            out.extend_from_slice(&s.to_le_bytes());
        }
        self.fc_in.write_to(out);
        self.ln_in.write_to(out);
        self.res_fc1.write_to(out);
        self.res_ln1.write_to(out);
        self.res_fc2.write_to(out);
        self.res_ln2.write_to(out);
        self.fc_mid.write_to(out);
        self.ln_mid.write_to(out);
        self.fc_out.write_to(out);
    }

    pub fn read_from(cur: &mut &[u8]) -> Result<Self> {
        let in_dim = take_u32(cur)? as usize;
        if in_dim == 0 || in_dim > 8192 {
            bail!("unreasonable TabularMlp in_dim {in_dim}");
        }
        let mut mean = Vec::with_capacity(in_dim);
        for _ in 0..in_dim {
            mean.push(take_f32(cur)?);
        }
        let mut inv_std = Vec::with_capacity(in_dim);
        for _ in 0..in_dim {
            inv_std.push(take_f32(cur)?);
        }
        let fc_in = LinearI8::read_from(cur)?;
        let ln_in = LayerNorm::read_from(cur)?;
        let res_fc1 = LinearI8::read_from(cur)?;
        let res_ln1 = LayerNorm::read_from(cur)?;
        let res_fc2 = LinearI8::read_from(cur)?;
        let res_ln2 = LayerNorm::read_from(cur)?;
        let fc_mid = LinearI8::read_from(cur)?;
        let ln_mid = LayerNorm::read_from(cur)?;
        let fc_out = LinearI8::read_from(cur)?;

        let h1 = fc_in.out_dim;
        let h2 = fc_mid.out_dim;
        if fc_in.in_dim != in_dim
            || ln_in.gamma.len() != h1
            || res_fc1.in_dim != h1
            || res_fc1.out_dim != h1
            || res_ln1.gamma.len() != h1
            || res_fc2.in_dim != h1
            || res_fc2.out_dim != h1
            || res_ln2.gamma.len() != h1
            || fc_mid.in_dim != h1
            || ln_mid.gamma.len() != h2
            || fc_out.in_dim != h2
            || fc_out.out_dim != 1
        {
            bail!("TabularMlp layer dimension mismatch");
        }
        Ok(Self {
            in_dim,
            mean,
            inv_std,
            fc_in,
            ln_in,
            res_fc1,
            res_ln1,
            res_fc2,
            res_ln2,
            fc_mid,
            ln_mid,
            fc_out,
        })
    }

    pub fn load_smlp_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        if bytes.len() < 8 || bytes[..8] != SMLP_MAGIC {
            bail!("invalid .smlp magic in {}", path.display());
        }
        let mut cur = &bytes[8..];
        Self::read_from(&mut cur)
    }
}

fn take_bytes<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if cur.len() < n {
        bail!("truncated TabularMlp payload (need {n}, have {})", cur.len());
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
