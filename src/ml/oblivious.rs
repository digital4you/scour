//! Pure-Rust CatBoost-style Oblivious (Symmetric) Decision Tree Forest (`ObliviousForest`).
//!
//! Every tree of depth `d` tests the same `(feature, border)` condition at every node on level `k`
//! (`0..d`), assembling a `d`-bit leaf index completely branchlessly in ~15-25 ns per tree.
//! Supports compact binary serialization inside `.scml` v2 bundles and standalone `.scob` files.

use anyhow::{bail, Result};
use std::path::Path;

pub const SCOB_MAGIC: [u8; 8] = *b"SCOB\x01\x00\x00\x00";
const MAX_OBLIVIOUS_DEPTH: usize = 10;

/// CatBoost-compatible symmetric/oblivious decision tree ensemble.
#[derive(Clone, Debug)]
pub struct ObliviousForest {
    pub feature_dim: u32,
    pub scale: f32,
    pub bias: f32,
    /// Depth `d` (`1..=10`) of each tree.
    pub depths: Vec<u8>,
    /// Flat array of split feature indices (`sum(depths)` entries).
    pub split_features: Vec<u16>,
    /// Flat array of split float borders (`val > border` sets bit `k`, matching CatBoost).
    pub split_borders: Vec<f32>,
    /// Flat array of leaf logits (`sum(1 << depths[t])` entries).
    pub leaves: Vec<f32>,
    max_feature: usize,
}

impl ObliviousForest {
    pub fn new(
        feature_dim: u32,
        scale: f32,
        bias: f32,
        depths: Vec<u8>,
        split_features: Vec<u16>,
        split_borders: Vec<f32>,
        leaves: Vec<f32>,
    ) -> Result<Self> {
        let mut m = Self {
            feature_dim,
            scale,
            bias,
            depths,
            split_features,
            split_borders,
            leaves,
            max_feature: 0,
        };
        m.validate_and_finalize()?;
        Ok(m)
    }

    fn validate_and_finalize(&mut self) -> Result<()> {
        if self.depths.len() > 50_000 {
            bail!("unreasonable oblivious tree count {}", self.depths.len());
        }
        let mut exp_splits = 0usize;
        let mut exp_leaves = 0usize;
        for &d in &self.depths {
            let du = d as usize;
            if du == 0 || du > MAX_OBLIVIOUS_DEPTH {
                bail!("unsupported oblivious tree depth {d} (expected 1..={MAX_OBLIVIOUS_DEPTH})");
            }
            exp_splits += du;
            exp_leaves += 1usize << du;
        }
        if self.split_features.len() != exp_splits || self.split_borders.len() != exp_splits {
            bail!(
                "oblivious split array mismatch (expected {exp_splits}, got {}/{})",
                self.split_features.len(),
                self.split_borders.len()
            );
        }
        if self.leaves.len() != exp_leaves {
            bail!(
                "oblivious leaf array mismatch (expected {exp_leaves}, got {})",
                self.leaves.len()
            );
        }
        self.max_feature = self.split_features.iter().copied().max().unwrap_or(0) as usize;
        Ok(())
    }

    pub fn num_trees(&self) -> usize {
        self.depths.len()
    }

    /// Branchless pure-Rust symmetric tree evaluation matching CatBoost `RawFormulaVal` bit-for-bit.
    #[inline]
    pub fn predict_logit(&self, features: &[f32]) -> f64 {
        if self.depths.is_empty() {
            return self.bias as f64;
        }
        let feats_ok = features.len() > self.max_feature;
        let sf = &self.split_features;
        let sb = &self.split_borders;
        let lv = &self.leaves;

        let mut sum = 0.0f64;
        let mut s_off = 0usize;
        let mut l_off = 0usize;

        if feats_ok {
            for &d in &self.depths {
                let du = d as usize;
                let idx = match du {
                    6 => unsafe {
                        let b0 = (*features.get_unchecked(*sf.get_unchecked(s_off) as usize) > *sb.get_unchecked(s_off)) as usize;
                        let b1 = (*features.get_unchecked(*sf.get_unchecked(s_off + 1) as usize) > *sb.get_unchecked(s_off + 1)) as usize;
                        let b2 = (*features.get_unchecked(*sf.get_unchecked(s_off + 2) as usize) > *sb.get_unchecked(s_off + 2)) as usize;
                        let b3 = (*features.get_unchecked(*sf.get_unchecked(s_off + 3) as usize) > *sb.get_unchecked(s_off + 3)) as usize;
                        let b4 = (*features.get_unchecked(*sf.get_unchecked(s_off + 4) as usize) > *sb.get_unchecked(s_off + 4)) as usize;
                        let b5 = (*features.get_unchecked(*sf.get_unchecked(s_off + 5) as usize) > *sb.get_unchecked(s_off + 5)) as usize;
                        b0 | (b1 << 1) | (b2 << 2) | (b3 << 3) | (b4 << 4) | (b5 << 5)
                    },
                    7 => unsafe {
                        let b0 = (*features.get_unchecked(*sf.get_unchecked(s_off) as usize) > *sb.get_unchecked(s_off)) as usize;
                        let b1 = (*features.get_unchecked(*sf.get_unchecked(s_off + 1) as usize) > *sb.get_unchecked(s_off + 1)) as usize;
                        let b2 = (*features.get_unchecked(*sf.get_unchecked(s_off + 2) as usize) > *sb.get_unchecked(s_off + 2)) as usize;
                        let b3 = (*features.get_unchecked(*sf.get_unchecked(s_off + 3) as usize) > *sb.get_unchecked(s_off + 3)) as usize;
                        let b4 = (*features.get_unchecked(*sf.get_unchecked(s_off + 4) as usize) > *sb.get_unchecked(s_off + 4)) as usize;
                        let b5 = (*features.get_unchecked(*sf.get_unchecked(s_off + 5) as usize) > *sb.get_unchecked(s_off + 5)) as usize;
                        let b6 = (*features.get_unchecked(*sf.get_unchecked(s_off + 6) as usize) > *sb.get_unchecked(s_off + 6)) as usize;
                        b0 | (b1 << 1) | (b2 << 2) | (b3 << 3) | (b4 << 4) | (b5 << 5) | (b6 << 6)
                    },
                    8 => unsafe {
                        let b0 = (*features.get_unchecked(*sf.get_unchecked(s_off) as usize) > *sb.get_unchecked(s_off)) as usize;
                        let b1 = (*features.get_unchecked(*sf.get_unchecked(s_off + 1) as usize) > *sb.get_unchecked(s_off + 1)) as usize;
                        let b2 = (*features.get_unchecked(*sf.get_unchecked(s_off + 2) as usize) > *sb.get_unchecked(s_off + 2)) as usize;
                        let b3 = (*features.get_unchecked(*sf.get_unchecked(s_off + 3) as usize) > *sb.get_unchecked(s_off + 3)) as usize;
                        let b4 = (*features.get_unchecked(*sf.get_unchecked(s_off + 4) as usize) > *sb.get_unchecked(s_off + 4)) as usize;
                        let b5 = (*features.get_unchecked(*sf.get_unchecked(s_off + 5) as usize) > *sb.get_unchecked(s_off + 5)) as usize;
                        let b6 = (*features.get_unchecked(*sf.get_unchecked(s_off + 6) as usize) > *sb.get_unchecked(s_off + 6)) as usize;
                        let b7 = (*features.get_unchecked(*sf.get_unchecked(s_off + 7) as usize) > *sb.get_unchecked(s_off + 7)) as usize;
                        b0 | (b1 << 1) | (b2 << 2) | (b3 << 3) | (b4 << 4) | (b5 << 5) | (b6 << 6) | (b7 << 7)
                    },
                    _ => {
                        let mut acc = 0usize;
                        for k in 0..du {
                            let v = unsafe { *features.get_unchecked(*sf.get_unchecked(s_off + k) as usize) };
                            let b = unsafe { *sb.get_unchecked(s_off + k) };
                            acc |= ((v > b) as usize) << k;
                        }
                        acc
                    }
                };
                sum += unsafe { *lv.get_unchecked(l_off + idx) } as f64;
                s_off += du;
                l_off += 1usize << du;
            }
        } else {
            for &d in &self.depths {
                let du = d as usize;
                let mut idx = 0usize;
                for k in 0..du {
                    let fidx = sf[s_off + k] as usize;
                    let v = features.get(fidx).copied().unwrap_or(0.0);
                    idx |= ((v > sb[s_off + k]) as usize) << k;
                }
                sum += lv[l_off + idx] as f64;
                s_off += du;
                l_off += 1usize << du;
            }
        }

        sum * (self.scale as f64) + (self.bias as f64)
    }

    pub fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.feature_dim.to_le_bytes());
        out.extend_from_slice(&self.scale.to_le_bytes());
        out.extend_from_slice(&self.bias.to_le_bytes());
        out.extend_from_slice(&(self.depths.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.split_features.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.leaves.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.depths);
        for &f in &self.split_features {
            out.extend_from_slice(&f.to_le_bytes());
        }
        for &b in &self.split_borders {
            out.extend_from_slice(&b.to_le_bytes());
        }
        for &l in &self.leaves {
            out.extend_from_slice(&l.to_le_bytes());
        }
    }

    pub fn read_from(cur: &mut &[u8]) -> Result<Self> {
        let feature_dim = take_u32(cur)?;
        let scale = take_f32(cur)?;
        let bias = take_f32(cur)?;
        let n_trees = take_u32(cur)? as usize;
        let n_splits = take_u32(cur)? as usize;
        let n_leaves = take_u32(cur)? as usize;
        if n_trees > 50_000 || n_splits > 500_000 || n_leaves > 5_000_000 {
            bail!("unreasonable oblivious forest dimensions");
        }
        let depths = take_bytes(cur, n_trees)?.to_vec();
        let mut split_features = Vec::with_capacity(n_splits);
        for _ in 0..n_splits {
            split_features.push(take_u16(cur)?);
        }
        let mut split_borders = Vec::with_capacity(n_splits);
        for _ in 0..n_splits {
            split_borders.push(take_f32(cur)?);
        }
        let mut leaves = Vec::with_capacity(n_leaves);
        for _ in 0..n_leaves {
            leaves.push(take_f32(cur)?);
        }
        Self::new(feature_dim, scale, bias, depths, split_features, split_borders, leaves)
    }

    pub fn load_scob_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        if bytes.len() < 8 || bytes[..8] != SCOB_MAGIC {
            bail!("invalid .scob magic in {}", path.display());
        }
        let mut cur = &bytes[8..];
        Self::read_from(&mut cur)
    }
}

fn take_bytes<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if cur.len() < n {
        bail!("truncated oblivious forest payload (need {n}, have {})", cur.len());
    }
    let (h, t) = cur.split_at(n);
    *cur = t;
    Ok(h)
}
fn take_u16(cur: &mut &[u8]) -> Result<u16> {
    let b = take_bytes(cur, 2)?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}
fn take_u32(cur: &mut &[u8]) -> Result<u32> {
    let b = take_bytes(cur, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn take_f32(cur: &mut &[u8]) -> Result<f32> {
    let b = take_bytes(cur, 4)?;
    Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
