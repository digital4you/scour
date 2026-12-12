//! Compact pure-Rust Gradient Boosted Decision Tree (GBDT) engine and `.scml` binary
//! model bundle format.
//!
//! Supports LightGBM binary-classification (`binary sigmoid:1`) ensembles with numerical
//! and bitset categorical splits, exact NaN/zero missing-value handling, and zero-overhead
//! Saabas feature-group contribution attribution during the same tree walk.

use super::mlp::TabularMlp;
use super::oblivious::ObliviousForest;
use anyhow::{bail, Context, Result};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use std::io::{Read, Write};
use std::path::Path;

pub const SCML_MAGIC: [u8; 8] = *b"SCML\x01\x00\x00\x00";
pub const SCML_MAGIC_V2: [u8; 8] = *b"SCML\x02\x00\x00\x00";
/// Safety cap on decompressed `.scml` payload (256 MiB for multi-family v3 bundles).
const MAX_PAYLOAD_BYTES: usize = 256 << 20;

/// Specialist model routing tag stored in `.scml` bundles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ModelKind {
    Win32 = 1,
    Win64 = 2,
    DotNet = 3,
    Elf = 4,
    Pdf = 5,
    Apk = 6,
    PeFallback = 7,
    AllFallback = 8,
    Script = 9,
    PdfStruct = 10,
    ApkStruct = 11,
    ByteCnn = 12,
}

impl ModelKind {
    pub fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::Win32,
            2 => Self::Win64,
            3 => Self::DotNet,
            4 => Self::Elf,
            5 => Self::Pdf,
            6 => Self::Apk,
            7 => Self::PeFallback,
            8 => Self::AllFallback,
            9 => Self::Script,
            10 => Self::PdfStruct,
            11 => Self::ApkStruct,
            12 => Self::ByteCnn,
            other => bail!("unknown .scml model kind {other}"),
        })
    }

    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "win32" | "pe32" => Self::Win32,
            "win64" | "pe64" => Self::Win64,
            "dotnet" | "dot_net" | ".net" | "clr" => Self::DotNet,
            "elf" => Self::Elf,
            "pdf" => Self::Pdf,
            "apk" => Self::Apk,
            "pe" | "pe_fallback" => Self::PeFallback,
            "all" | "fallback" | "all_fallback" => Self::AllFallback,
            "script" | "scripts" => Self::Script,
            "pdf_struct" | "pdf-struct" => Self::PdfStruct,
            "apk_struct" | "apk-struct" => Self::ApkStruct,
            "byte_cnn" | "byte-cnn" | "malconv" => Self::ByteCnn,
            other => bail!("unknown ML specialist kind {other:?}: use win32, win64, dotnet, elf, pdf, apk, script, pdf_struct, apk_struct, byte_cnn, pe, or all"),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Win32 => "win32",
            Self::Win64 => "win64",
            Self::DotNet => "dotnet",
            Self::Elf => "elf",
            Self::Pdf => "pdf",
            Self::Apk => "apk",
            Self::PeFallback => "pe",
            Self::AllFallback => "all",
            Self::Script => "script",
            Self::PdfStruct => "pdf_struct",
            Self::ApkStruct => "apk_struct",
            Self::ByteCnn => "byte_cnn",
        }
    }

    /// Signature indicator prefix used in alerts and reports (e.g. `ML.Win64.Suspicious`).
    pub fn indicator_family(self) -> &'static str {
        match self {
            Self::Win32 => "Win32",
            Self::Win64 => "Win64",
            Self::DotNet => "DotNet",
            Self::Elf => "ELF",
            Self::Pdf | Self::PdfStruct => "PDF",
            Self::Apk | Self::ApkStruct => "APK",
            Self::PeFallback => "PE",
            Self::AllFallback => "Generic",
            Self::Script => "Script",
            Self::ByteCnn => "ByteCNN",
        }
    }

    /// Whether this specialist needs full 2,568-dim PE features (`true`) or 696-dim format-agnostic features (`false`).
    pub fn needs_pe_features(self) -> bool {
        matches!(self, Self::Win32 | Self::Win64 | Self::DotNet | Self::PeFallback | Self::AllFallback)
    }
}

/// Human-readable feature groups for Saabas explainability attribution.
pub const NUM_FEATURE_GROUPS: usize = 13;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum FeatureGroup {
    General = 0,
    ByteHist = 1,
    ByteEntropy = 2,
    Strings = 3,
    Header = 4,
    Sections = 5,
    Imports = 6,
    Exports = 7,
    DataDirs = 8,
    RichHeader = 9,
    Authenticode = 10,
    PeAnomalies = 11,
    DerivedStats = 12,
}

impl FeatureGroup {
    pub const ALL: [FeatureGroup; NUM_FEATURE_GROUPS] = [
        Self::General,
        Self::ByteHist,
        Self::ByteEntropy,
        Self::Strings,
        Self::Header,
        Self::Sections,
        Self::Imports,
        Self::Exports,
        Self::DataDirs,
        Self::RichHeader,
        Self::Authenticode,
        Self::PeAnomalies,
        Self::DerivedStats,
    ];

    #[inline]
    pub fn of_index_for_kind(idx: usize, kind: ModelKind) -> usize {
        if kind == ModelKind::Script {
            return match idx {
                0..16 => Self::General as usize,
                16..28 => Self::ByteEntropy as usize,
                28..92 | 96..116 => Self::Strings as usize,
                _ => Self::DerivedStats as usize,
            };
        }
        if !kind.needs_pe_features() && idx >= 696 {
            return Self::DerivedStats as usize;
        }
        match idx {
            0..7 => Self::General as usize,
            7..263 => Self::ByteHist as usize,
            263..519 => Self::ByteEntropy as usize,
            519..696 => Self::Strings as usize,
            696..770 => Self::Header as usize,
            770..994 => Self::Sections as usize,
            994..2276 => Self::Imports as usize,
            2276..2405 => Self::Exports as usize,
            2405..2439 => Self::DataDirs as usize,
            2439..2472 => Self::RichHeader as usize,
            2472..2480 => Self::Authenticode as usize,
            2480..2568 => Self::PeAnomalies as usize,
            _ => Self::DerivedStats as usize,
        }
    }

    pub fn name(idx: usize) -> &'static str {
        match idx {
            0 => "file_meta",
            1 => "byte_distribution",
            2 => "byte_entropy",
            3 => "strings",
            4 => "pe_header",
            5 => "pe_sections",
            6 => "pe_imports",
            7 => "pe_exports",
            8 => "pe_data_dirs",
            9 => "rich_header",
            10 => "authenticode",
            11 => "pe_anomalies",
            _ => "scour_v2_stats",
        }
    }
}

/// Compact internal decision node (24 bytes, cache-line friendly).
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Node {
    /// For numerical splits: split threshold (`val <= threshold` goes left).
    /// For categorical splits: `cat_offset` encoded via `f64::from_bits(offset as u64)`.
    pub threshold: f64,
    /// Child node index (`>= 0`) or bitwise-inverted leaf index (`< 0`, leaf = `!idx`).
    pub left: i32,
    pub right: i32,
    /// Expected subtree logit (weighted average of descendant leaves) for Saabas attribution.
    pub expected: f32,
    /// Feature column index into the feature vector.
    pub feature: u16,
    /// Bit 0: categorical split
    /// Bit 1: default_left
    /// Bits 2..3: missing_type (0=None, 1=Zero, 2=NaN)
    /// Bits 4..15: categorical bitset length in u32 words (for categorical splits)
    pub flags: u16,
}

const FLAG_CATEGORICAL: u16 = 1 << 0;
const FLAG_DEFAULT_LEFT: u16 = 1 << 1;

#[derive(Clone, Debug)]
pub struct EvalOutput {
    /// Raw log-odds sum across all trees.
    pub logit: f64,
    /// Calibrated probability `sigmoid(logit)` in `[0.0, 1.0]`.
    pub score: f32,
    /// Per-feature-group logit contributions (Saabas exact decomposition; sums with `base_logit` to `logit`).
    pub group_contribs: [f32; NUM_FEATURE_GROUPS],
}

impl EvalOutput {
    /// Return top `k` positively contributing feature groups sorted descending by contribution.
    pub fn top_positive_groups(&self, k: usize) -> Vec<(&'static str, f32)> {
        let mut pairs: Vec<(&'static str, f32)> = self
            .group_contribs
            .iter()
            .enumerate()
            .filter(|(_, v)| **v > 0.05)
            .map(|(i, v)| (FeatureGroup::name(i), *v))
            .collect();
        pairs.sort_by(|a, b| b.1.total_cmp(&a.1));
        pairs.truncate(k);
        pairs
    }
}

/// Compact 16-byte cache-line-aligned hot decision node (4 nodes per 64B cache line).
/// Built at model load time from `Node` with exact IEEE-754 `f32` thresholds (bit-for-bit
/// identical to `f64` for every `f32` feature value) and BFS level-order packing per tree.
#[derive(Clone, Copy, Debug)]
#[repr(C, align(16))]
pub struct FastNode {
    /// Numerical splits: `f32::to_bits(t_f32)` where `val <= t_f32` iff `(val as f64) <= threshold`.
    /// Categorical splits: `cat_offset as u32`.
    pub thresh_or_cat: u32,
    /// Child `FastNode` index (`>= 0`) or bitwise-inverted leaf index (`< 0`, leaf = `!idx`).
    pub left: i32,
    pub right: i32,
    /// Feature column index into the feature vector.
    pub feature: u16,
    /// Same bit layout as `Node::flags`.
    pub flags: u16,
}

/// Convert an `f64` LightGBM split threshold to the exact largest `f32` such that
/// for EVERY `f32` value `x`, `x <= f64_to_exact_f32_le(t)` is bit-for-bit identical
/// to `(x as f64) <= t`.
#[inline]
pub(crate) fn f64_to_exact_f32_le(t: f64) -> f32 {
    if t.is_nan() {
        return f32::NAN;
    }
    if t >= f32::MAX as f64 {
        return f32::INFINITY;
    }
    if t < -(f32::MAX as f64) {
        return f32::NEG_INFINITY;
    }
    let f = t as f32;
    if (f as f64) > t {
        f.next_down()
    } else {
        f
    }
}

/// Scour-ML v3 multi-family, cascaded, and OOD-disagreement sidecar attached to a `GbdtModel`.
#[derive(Clone, Debug)]
pub struct GodSidecar {
    /// Ultra-fast Stage-1 Gatekeeper GBDT (~150-200 trees, L48) clearing obvious clean files in ~25 us.
    pub stage1_gate: Option<Box<GbdtModel>>,
    /// Logit threshold below which Stage-1 Gate exits early (calibrated at >=99.95% recall).
    pub stage1_gate_logit: f32,
    /// Optional CatBoost-style branchless Oblivious (Symmetric) Decision Tree Forest.
    pub oblivious: Option<ObliviousForest>,
    /// Meta-fusion weight on `oblivious` logit.
    pub weight_oblivious: f32,
    /// Optional Int8-Quantized Residual Tabular MLP.
    pub mlp: Option<TabularMlp>,
    /// Meta-fusion weight on `mlp` logit.
    pub weight_mlp: f32,
    /// Meta-fusion weight on parent `GbdtModel` (multi-view + focal leaf-wise ensemble) logit.
    pub weight_gbdt: f32,
    /// Chronologically calibrated meta-fusion bias offset.
    pub meta_bias: f32,
    /// Optional separate Structure-View / Byte-View tree boundaries `(end_tree_idx, raw_weight)`
    /// inside parent `GbdtModel` so runtime disagreement can detect byte-padded / spoofed evasion.
    pub view_spans: Vec<(u32, f32)>,
}

/// Output of `GbdtModel::evaluate_god`: fused probability + logit + cross-family OOD disagreement.
#[derive(Clone, Copy, Debug)]
pub struct GodEval {
    pub logit: f64,
    pub score: f32,
    /// Standard deviation of logits across independent model families / views (high => OOD/evasion).
    pub disagreement: f32,
    /// Whether Stage-1 fast gate cleared the file without running Stage-2.
    pub stage1_cleared: bool,
}

impl GodSidecar {
    fn write_to(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.stage1_gate_logit.to_le_bytes());
        out.extend_from_slice(&self.weight_gbdt.to_le_bytes());
        out.extend_from_slice(&self.weight_oblivious.to_le_bytes());
        out.extend_from_slice(&self.weight_mlp.to_le_bytes());
        out.extend_from_slice(&self.meta_bias.to_le_bytes());

        out.extend_from_slice(&(self.view_spans.len() as u16).to_le_bytes());
        for &(end_t, w) in &self.view_spans {
            out.extend_from_slice(&end_t.to_le_bytes());
            out.extend_from_slice(&w.to_le_bytes());
        }

        match &self.stage1_gate {
            Some(g) => {
                out.push(1);
                g.write_core(out);
            }
            None => out.push(0),
        }
        match &self.oblivious {
            Some(cb) => {
                out.push(1);
                cb.write_to(out);
            }
            None => out.push(0),
        }
        match &self.mlp {
            Some(m) => {
                out.push(1);
                m.write_to(out);
            }
            None => out.push(0),
        }
    }

    fn read_from(cur: &mut &[u8]) -> Result<Self> {
        let stage1_gate_logit = take_f32(cur)?;
        let weight_gbdt = take_f32(cur)?;
        let weight_oblivious = take_f32(cur)?;
        let weight_mlp = take_f32(cur)?;
        let meta_bias = take_f32(cur)?;

        let n_spans = take_u16(cur)? as usize;
        if n_spans > 64 {
            bail!("unreasonable view_spans count {n_spans}");
        }
        let mut view_spans = Vec::with_capacity(n_spans);
        for _ in 0..n_spans {
            let end_t = take_u32(cur)?;
            let w = take_f32(cur)?;
            view_spans.push((end_t, w));
        }

        let stage1_gate = if take_u8(cur)? != 0 {
            Some(Box::new(GbdtModel::read_core(cur)?))
        } else {
            None
        };
        let oblivious = if take_u8(cur)? != 0 {
            Some(ObliviousForest::read_from(cur)?)
        } else {
            None
        };
        let mlp = if take_u8(cur)? != 0 {
            Some(TabularMlp::read_from(cur)?)
        } else {
            None
        };

        Ok(Self {
            stage1_gate,
            stage1_gate_logit,
            oblivious,
            weight_oblivious,
            mlp,
            weight_mlp,
            weight_gbdt,
            meta_bias,
            view_spans,
        })
    }
}

#[derive(Clone, Debug)]
pub struct GbdtModel {
    pub kind: ModelKind,
    pub feature_dim: u32,
    pub threshold_report: f32,
    pub threshold_alert: f32,
    pub base_logit: f32,
    pub tree_roots: Vec<i32>,
    pub nodes: Vec<Node>,
    pub leaves: Vec<f32>,
    pub cat_words: Vec<u32>,
    /// Optional Scour-ML v3 tri-family / cascaded sidecar (None for v1/v2 bundles).
    pub sidecar: Option<Box<GodSidecar>>,
    // Runtime hot-path acceleration structures (built at load time; zero `.scml` format change):
    fast_roots: Vec<i32>,
    fast_nodes: Vec<FastNode>,
    /// Exact upper bound on remaining tree sum `sum(max_leaf[k..N]) + 1e-5` in `fast_roots` order.
    suffix_max_pos: Vec<f64>,
    max_feature: usize,
    has_zero_missing: bool,
}

impl GbdtModel {
    /// Build compact 16B cache-aligned `FastNode` array in descending tree-magnitude order
    /// with BFS level-order packing per tree and exact safe-prefix pruning bounds.
    fn build_fast_index(&mut self) {
        let n_trees = self.tree_roots.len();
        let mut max_feat = 0usize;
        let mut has_zero_missing = false;
        for n in &self.nodes {
            max_feat = max_feat.max(n.feature as usize);
            if (n.flags & FLAG_CATEGORICAL) == 0 && ((n.flags >> 2) & 3) == 1 {
                has_zero_missing = true;
            }
        }
        self.max_feature = max_feat;
        self.has_zero_missing = has_zero_missing;

        // Compute exact (min_leaf, max_leaf) per tree so highest-magnitude trees run first.
        let mut tree_meta: Vec<(usize, f32, f32)> = Vec::with_capacity(n_trees);
        let mut stack: Vec<i32> = Vec::with_capacity(256);
        for (ti, &root) in self.tree_roots.iter().enumerate() {
            let mut mn = f32::INFINITY;
            let mut mx = f32::NEG_INFINITY;
            stack.clear();
            stack.push(root);
            while let Some(idx) = stack.pop() {
                if idx < 0 {
                    let v = self.leaves[(!idx) as usize];
                    if v < mn {
                        mn = v;
                    }
                    if v > mx {
                        mx = v;
                    }
                } else {
                    let n = self.nodes[idx as usize];
                    stack.push(n.left);
                    stack.push(n.right);
                }
            }
            if !mx.is_finite() {
                mn = 0.0;
                mx = 0.0;
            }
            tree_meta.push((ti, mx - mn, mx));
        }

        // Order trees descending by leaf span (high-signal early trees from all ensemble members first).
        tree_meta.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        // Exact suffix upper bound: for any input x, sum(trees[k..N]) <= suffix_max_pos[k].
        let mut suffix_max_pos = vec![0.0f64; n_trees + 1];
        let mut acc = 0.0f64;
        for k in (0..n_trees).rev() {
            acc += tree_meta[k].2 as f64;
            suffix_max_pos[k] = acc + 1e-5;
        }
        self.suffix_max_pos = suffix_max_pos;

        // Pack each tree's nodes in BFS level-order into 16B `FastNode`s so top levels share cache lines.
        let mut fast_roots = Vec::with_capacity(n_trees);
        let mut fast_nodes: Vec<FastNode> = Vec::with_capacity(self.nodes.len());
        let mut queue: Vec<i32> = Vec::with_capacity(256);
        let mut old_to_new: Vec<(i32, i32)> = Vec::with_capacity(256);

        for &(ti, _, _) in &tree_meta {
            let root = self.tree_roots[ti];
            if root < 0 {
                fast_roots.push(root);
                continue;
            }
            let base = fast_nodes.len() as i32;
            fast_roots.push(base);

            queue.clear();
            old_to_new.clear();
            queue.push(root);
            let mut qhead = 0usize;
            while qhead < queue.len() {
                let old_idx = queue[qhead];
                let new_idx = base + qhead as i32;
                old_to_new.push((old_idx, new_idx));
                let n = self.nodes[old_idx as usize];
                if n.left >= 0 {
                    queue.push(n.left);
                }
                if n.right >= 0 {
                    queue.push(n.right);
                }
                qhead += 1;
            }

            // Emit BFS-ordered FastNodes with remapped child indices.
            // Tree size is small (~63-191 nodes); sort old_to_new for O(log k) binary lookup.
            old_to_new.sort_unstable_by_key(|&(old_i, _)| old_i);
            let remap = |child: i32| -> i32 {
                if child < 0 {
                    child
                } else {
                    let pos = old_to_new.binary_search_by_key(&child, |&(o, _)| o).unwrap();
                    old_to_new[pos].1
                }
            };

            for &old_idx in &queue {
                let n = self.nodes[old_idx as usize];
                let thresh_or_cat = if (n.flags & FLAG_CATEGORICAL) != 0 {
                    n.threshold.to_bits() as u32
                } else {
                    f64_to_exact_f32_le(n.threshold).to_bits()
                };
                fast_nodes.push(FastNode {
                    thresh_or_cat,
                    left: remap(n.left),
                    right: remap(n.right),
                    feature: n.feature,
                    flags: n.flags,
                });
            }
        }

        self.fast_roots = fast_roots;
        self.fast_nodes = fast_nodes;
    }

    /// Fast 100% bit-exact evaluation without attribution (16B hot nodes + 8-lane ILP tree walk).
    #[inline]
    pub fn predict_score(&self, features: &[f32]) -> f32 {
        let logit = self.predict_logit(features);
        sigmoid(logit)
    }

    /// Full-ensemble exact log-odds sum using 8-lane pipeline-filled ILP traversal over 16B `FastNode`s.
    #[inline]
    pub fn predict_logit(&self, features: &[f32]) -> f64 {
        self.predict_logit_inner(features, f64::NEG_INFINITY).0
    }

    /// Exact safe-prefix early-exit log-odds evaluation.
    ///
    /// Evaluates trees in descending-magnitude chunks of 64 (8-lane ILP). At each chunk boundary,
    /// if `partial_sum + suffix_max_pos[done] < prune_below_logit`, it is mathematically impossible
    /// for the remaining trees to reach `prune_below_logit`, so traversal exits early and returns
    /// `(partial_sum, true)`. For every file that could possibly reach `prune_below_logit`, returns
    /// the 100% exact full-ensemble `(logit, false)`.
    #[inline]
    pub fn predict_logit_pruned(&self, features: &[f32], prune_below_logit: f64) -> (f64, bool) {
        self.predict_logit_inner(features, prune_below_logit)
    }

    fn predict_logit_inner(&self, features: &[f32], prune_below_logit: f64) -> (f64, bool) {
        let fast_path_ok = !self.has_zero_missing
            && features.len() > self.max_feature
            && !features.iter().any(|v| v.is_nan());

        if !fast_path_ok {
            return (self.predict_logit_general(features), false);
        }

        let roots = &self.fast_roots;
        let nodes = &self.fast_nodes;
        let leaves = &self.leaves;
        let cats = &self.cat_words;
        let suffix = &self.suffix_max_pos;
        let n_trees = roots.len();
        let enable_prune = prune_below_logit.is_finite();

        let mut sum = 0.0f64;
        let mut chunk_start = 0usize;
        const CHUNK: usize = 64;

        while chunk_start < n_trees {
            let chunk_end = (chunk_start + CHUNK).min(n_trees);
            let chunk_len = chunk_end - chunk_start;

            if chunk_len >= 8 {
                let mut lanes = [0i32; 8];
                for k in 0..8 {
                    lanes[k] = unsafe { *roots.get_unchecked(chunk_start + k) };
                }
                let mut next_t = chunk_start + 8;

                // Pipeline-filled 8-lane traversal: keeps 8 independent L2/L3 loads in flight!
                while next_t < chunk_end {
                    for lane in &mut lanes {
                        let idx = *lane;
                        if idx >= 0 {
                            let n = unsafe { *nodes.get_unchecked(idx as usize) };
                            let val = unsafe { *features.get_unchecked(n.feature as usize) };
                            let go_left = if (n.flags & FLAG_CATEGORICAL) == 0 {
                                val <= f32::from_bits(n.thresh_or_cat)
                            } else {
                                eval_cat_fast(n.thresh_or_cat, n.flags, val, cats)
                            };
                            *lane = if go_left { n.left } else { n.right };
                        } else {
                            sum += unsafe { *leaves.get_unchecked((!idx) as usize) } as f64;
                            *lane = unsafe { *roots.get_unchecked(next_t) };
                            next_t += 1;
                            if next_t == chunk_end {
                                break;
                            }
                        }
                    }
                }

                // Drain remaining <= 8 active lanes in this chunk.
                for lane in &mut lanes {
                    let mut idx = *lane;
                    while idx >= 0 {
                        let n = unsafe { *nodes.get_unchecked(idx as usize) };
                        let val = unsafe { *features.get_unchecked(n.feature as usize) };
                        let go_left = if (n.flags & FLAG_CATEGORICAL) == 0 {
                            val <= f32::from_bits(n.thresh_or_cat)
                        } else {
                            eval_cat_fast(n.thresh_or_cat, n.flags, val, cats)
                        };
                        idx = if go_left { n.left } else { n.right };
                    }
                    sum += unsafe { *leaves.get_unchecked((!idx) as usize) } as f64;
                }
            } else {
                for t in chunk_start..chunk_end {
                    let mut idx = unsafe { *roots.get_unchecked(t) };
                    while idx >= 0 {
                        let n = unsafe { *nodes.get_unchecked(idx as usize) };
                        let val = unsafe { *features.get_unchecked(n.feature as usize) };
                        let go_left = if (n.flags & FLAG_CATEGORICAL) == 0 {
                            val <= f32::from_bits(n.thresh_or_cat)
                        } else {
                            eval_cat_fast(n.thresh_or_cat, n.flags, val, cats)
                        };
                        idx = if go_left { n.left } else { n.right };
                    }
                    sum += unsafe { *leaves.get_unchecked((!idx) as usize) } as f64;
                }
            }

            chunk_start = chunk_end;
            if enable_prune && chunk_start < n_trees && sum + suffix[chunk_start] < prune_below_logit {
                return (sum, true);
            }
        }

        (sum, false)
    }

    /// Fallback general evaluator supporting arbitrary NaN/zero-missing/short feature vectors.
    fn predict_logit_general(&self, features: &[f32]) -> f64 {
        let mut sum = 0.0f64;
        let nodes = &self.nodes;
        let leaves = &self.leaves;
        let cats = &self.cat_words;
        for &root in &self.tree_roots {
            let mut idx = root;
            while idx >= 0 {
                let n = unsafe { *nodes.get_unchecked(idx as usize) };
                let val = features.get(n.feature as usize).copied().unwrap_or(0.0) as f64;
                let go_left = eval_split(&n, val, cats);
                idx = if go_left { n.left } else { n.right };
            }
            sum += unsafe { *leaves.get_unchecked((!idx) as usize) } as f64;
        }
        sum
    }

    /// Evaluate and compute exact Saabas per-feature-group logit contributions in a single pass.
    pub fn evaluate_explained(&self, features: &[f32]) -> EvalOutput {
        let mut sum = 0.0f64;
        let mut group_contribs = [0.0f32; NUM_FEATURE_GROUPS];
        let nodes = &self.nodes;
        let leaves = &self.leaves;
        let cats = &self.cat_words;

        for &root in &self.tree_roots {
            if root < 0 {
                sum += leaves[(!root) as usize] as f64;
                continue;
            }
            let mut idx = root;
            while idx >= 0 {
                let n = nodes[idx as usize];
                let val = features.get(n.feature as usize).copied().unwrap_or(0.0) as f64;
                let go_left = eval_split(&n, val, cats);
                let next = if go_left { n.left } else { n.right };
                let child_expected = if next >= 0 {
                    nodes[next as usize].expected
                } else {
                    leaves[(!next) as usize]
                };
                let delta = child_expected - n.expected;
                group_contribs[FeatureGroup::of_index_for_kind(n.feature as usize, self.kind)] += delta;
                idx = next;
            }
            sum += leaves[(!idx) as usize] as f64;
        }

        EvalOutput {
            logit: sum,
            score: sigmoid(sum),
            group_contribs,
        }
    }

    /// Evaluate a Scour-ML v3 God-Mode tri-family + cascaded specialist.
    ///
    /// - When a `GodSidecar` with a `stage1_gate` is attached and `!exact_mode`:
    ///   runs the ~180-tree L48 Stage-1 gate first (~25 us). If `gate_logit < stage1_gate_logit`,
    ///   returns immediately (`stage1_cleared = true`) without touching Stage-2 trees, CatBoost, or MLP.
    /// - Otherwise runs the full tri-family ensemble:
    ///   1. Multi-view + Focal leaf-wise LightGBM (`predict_logit`)
    ///   2. CatBoost-style branchless `ObliviousForest`
    ///   3. Int8-quantized Residual `TabularMlp`
    ///   Fuses logits with chronologically calibrated meta-weights + bias, and computes cross-family
    ///   logit standard deviation (`disagreement`) as a zero-overhead OOD / evasion detector!
    pub fn evaluate_god(&self, features: &[f32], prune_below_logit: f64, exact_mode: bool) -> GodEval {
        let Some(sc) = self.sidecar.as_deref() else {
            let (logit, _pruned) = if exact_mode {
                (self.predict_logit(features), false)
            } else {
                self.predict_logit_pruned(features, prune_below_logit)
            };
            return GodEval {
                logit,
                score: sigmoid(logit),
                disagreement: 0.0,
                stage1_cleared: false,
            };
        };

        // Pillar 2: Ultra-fast Stage-1 Gatekeeper (~25 us) clears obvious clean files safely.
        if !exact_mode
            && let Some(gate) = sc.stage1_gate.as_deref()
        {
            let g_logit = gate.predict_logit(features);
            if g_logit < sc.stage1_gate_logit as f64 {
                return GodEval {
                    logit: g_logit,
                    score: sigmoid(g_logit),
                    disagreement: 0.0,
                    stage1_cleared: true,
                };
            }
        }

        // Full Stage-2 God-Mode Tri-Family Evaluation:
        let lgb_logit = self.predict_logit(features);
        let mut fused = (sc.weight_gbdt as f64) * lgb_logit + (sc.meta_bias as f64);
        let mut family_logits = [0.0f64; 4];
        let mut max_fam_logit = lgb_logit;
        let mut n_fam = 0usize;
        family_logits[n_fam] = lgb_logit.clamp(-4.0, 4.0);
        n_fam += 1;

        if let Some(cb) = &sc.oblivious {
            let cb_logit = cb.predict_logit(features);
            fused += (sc.weight_oblivious as f64) * cb_logit;
            if cb_logit > max_fam_logit {
                max_fam_logit = cb_logit;
            }
            family_logits[n_fam] = cb_logit.clamp(-4.0, 4.0);
            n_fam += 1;
        }
        if let Some(mlp) = &sc.mlp {
            let mlp_logit = mlp.predict_logit(features);
            fused += (sc.weight_mlp as f64) * mlp_logit;
            if mlp_logit > max_fam_logit {
                max_fam_logit = mlp_logit;
            }
            family_logits[n_fam] = mlp_logit.clamp(-4.0, 4.0);
            n_fam += 1;
        }

        // Cross-family disagreement on bounded logits [-4, +4], gated on at least one family
        // leaning suspicious (`max_fam_logit > -0.5` or `fused > -1.5`). Prevents clean binaries
        // where all families strongly agree "clean" (-12 vs -4) from triggering OOD escalation.
        let mut disagreement = 0.0f32;
        if n_fam >= 2 && (max_fam_logit > -0.5 || fused > -1.5) {
            let mean: f64 = family_logits[..n_fam].iter().sum::<f64>() / (n_fam as f64);
            let var: f64 = family_logits[..n_fam]
                .iter()
                .map(|v| {
                    let d = *v - mean;
                    d * d
                })
                .sum::<f64>()
                / (n_fam as f64);
            disagreement = var.sqrt() as f32;
        }

        // Pillar 3: Cross-view disagreement check (Struct-View vs Byte-View) on ambiguous/suspicious files
        if sc.view_spans.len() >= 2 && (fused > -1.5 || max_fam_logit > -0.5) {
            let view_sigma = self.compute_view_disagreement(features, &sc.view_spans);
            if view_sigma > disagreement {
                disagreement = view_sigma;
            }
        }

        GodEval {
            logit: fused,
            score: sigmoid(fused),
            disagreement,
            stage1_cleared: false,
        }
    }

    /// Compute bounded logit standard deviation across distinct feature-subspace views stored in `tree_roots`.
    fn compute_view_disagreement(&self, features: &[f32], spans: &[(u32, f32)]) -> f32 {
        let mut view_logits = [0.0f64; 16];
        let mut n_views = 0usize;
        let mut max_view = f64::NEG_INFINITY;
        let nodes = &self.nodes;
        let leaves = &self.leaves;
        let cats = &self.cat_words;
        let mut start = 0usize;
        for &(end_u32, raw_w) in spans {
            let end = (end_u32 as usize).min(self.tree_roots.len());
            if end > start && raw_w.abs() > 1e-6 && n_views < view_logits.len() {
                let mut sum = 0.0f64;
                for &root in &self.tree_roots[start..end] {
                    let mut idx = root;
                    while idx >= 0 {
                        let n = unsafe { *nodes.get_unchecked(idx as usize) };
                        let val = features.get(n.feature as usize).copied().unwrap_or(0.0) as f64;
                        let go_left = eval_split(&n, val, cats);
                        idx = if go_left { n.left } else { n.right };
                    }
                    sum += unsafe { *leaves.get_unchecked((!idx) as usize) } as f64;
                }
                // Undo the merge weight so each view is on its natural log-odds scale
                let v_logit = sum / (raw_w as f64);
                if v_logit > max_view {
                    max_view = v_logit;
                }
                view_logits[n_views] = v_logit.clamp(-4.0, 4.0);
                n_views += 1;
            }
            start = end;
        }
        if n_views < 2 || max_view <= -0.5 {
            return 0.0;
        }
        let mean = view_logits[..n_views].iter().sum::<f64>() / (n_views as f64);
        let var = view_logits[..n_views]
            .iter()
            .map(|v| {
                let d = *v - mean;
                d * d
            })
            .sum::<f64>()
            / (n_views as f64);
        var.sqrt() as f32
    }

    /// Merge multiple diverse LightGBM models with equal `1/N` weights.
    pub fn merge_average(models: Vec<Self>) -> Result<Self> {
        if models.is_empty() {
            bail!("cannot merge empty model list");
        }
        if models.len() == 1 {
            return Ok(models.into_iter().next().unwrap());
        }
        let inv_n = 1.0f32 / (models.len() as f32);
        let weighted = models.into_iter().map(|m| (m, inv_n)).collect();
        Ok(Self::merge_weighted(weighted)?.0)
    }

    /// Merge multiple LightGBM models with arbitrary positive stacking weights `w_i`,
    /// preserving exact Saabas attribution and returning `(merged_model, view_spans)`.
    pub fn merge_weighted(models: Vec<(Self, f32)>) -> Result<(Self, Vec<(u32, f32)>)> {
        if models.is_empty() {
            bail!("cannot merge empty model list");
        }
        let first = &models[0].0;
        let kind = first.kind;
        let threshold_report = first.threshold_report;
        let threshold_alert = first.threshold_alert;
        let mut feature_dim = first.feature_dim;
        let mut base_logit = 0.0f32;
        let mut tree_roots: Vec<i32> = Vec::new();
        let mut nodes: Vec<Node> = Vec::new();
        let mut leaves: Vec<f32> = Vec::new();
        let mut cat_words: Vec<u32> = Vec::new();
        let mut view_spans: Vec<(u32, f32)> = Vec::with_capacity(models.len());

        for (m, w) in models {
            feature_dim = feature_dim.max(m.feature_dim);
            base_logit += m.base_logit * w;
            let node_off = nodes.len() as i32;
            let leaf_off = leaves.len() as i32;
            let cat_off = cat_words.len() as u64;

            for r in m.tree_roots {
                if r >= 0 {
                    tree_roots.push(r + node_off);
                } else {
                    tree_roots.push(!((!r) + leaf_off));
                }
            }
            for mut n in m.nodes {
                n.left = if n.left >= 0 { n.left + node_off } else { !((!n.left) + leaf_off) };
                n.right = if n.right >= 0 { n.right + node_off } else { !((!n.right) + leaf_off) };
                n.expected *= w;
                if (n.flags & FLAG_CATEGORICAL) != 0 {
                    let old_off = n.threshold.to_bits();
                    n.threshold = f64::from_bits(old_off + cat_off);
                }
                nodes.push(n);
            }
            for lv in m.leaves {
                leaves.push(lv * w);
            }
            cat_words.extend_from_slice(&m.cat_words);
            view_spans.push((tree_roots.len() as u32, w));
        }

        let mut merged = Self {
            kind,
            feature_dim,
            threshold_report,
            threshold_alert,
            base_logit,
            tree_roots,
            nodes,
            leaves,
            cat_words,
            sidecar: None,
            fast_roots: Vec::new(),
            fast_nodes: Vec::new(),
            suffix_max_pos: Vec::new(),
            max_feature: 0,
            has_zero_missing: false,
        };
        merged.build_fast_index();
        Ok((merged, view_spans))
    }

    /// Parse a LightGBM v4 text model file (`objective=binary sigmoid:1`).
    pub fn from_lgbm_text(
        text: &str,
        kind: ModelKind,
        threshold_report: f32,
        threshold_alert: f32,
    ) -> Result<Self> {
        let mut feature_dim = 0u32;
        let mut tree_roots: Vec<i32> = Vec::new();
        let mut nodes: Vec<Node> = Vec::new();
        let mut leaves: Vec<f32> = Vec::new();
        let mut cat_words: Vec<u32> = Vec::new();
        let mut base_logit = 0.0f64;

        struct RawTree {
            num_leaves: usize,
            split_feature: Vec<u16>,
            decision_type: Vec<u16>,
            threshold: Vec<f64>,
            left_child: Vec<i32>,
            right_child: Vec<i32>,
            leaf_value: Vec<f32>,
            leaf_count: Vec<u64>,
            cat_boundaries: Vec<usize>,
            cat_threshold: Vec<u32>,
        }

        let mut cur: Option<RawTree> = None;

        let flush = |t: RawTree,
                     tree_roots: &mut Vec<i32>,
                     nodes: &mut Vec<Node>,
                     leaves: &mut Vec<f32>,
                     cat_words: &mut Vec<u32>,
                     base_logit: &mut f64|
         -> Result<()> {
            let leaf_base = leaves.len();
            if t.leaf_value.len() != t.num_leaves {
                bail!("LightGBM tree leaf_value length {} != num_leaves {}", t.leaf_value.len(), t.num_leaves);
            }
            leaves.extend_from_slice(&t.leaf_value);

            if t.num_leaves <= 1 {
                let lv = t.leaf_value.first().copied().unwrap_or(0.0);
                *base_logit += lv as f64;
                tree_roots.push(!(leaf_base as i32));
                return Ok(());
            }

            let n_int = t.num_leaves - 1;
            if t.split_feature.len() != n_int
                || t.decision_type.len() != n_int
                || t.threshold.len() != n_int
                || t.left_child.len() != n_int
                || t.right_child.len() != n_int
            {
                bail!("LightGBM tree internal array length mismatch (expected {n_int})");
            }

            // Compute exact bottom-up expected logit for every internal node from leaf values + leaf counts.
            let mut expected = vec![0.0f64; n_int];
            let mut weight = vec![0.0f64; n_int];
            let mut computed = vec![false; n_int];

            // Iterative post-order traversal to avoid deep recursion on skewed trees.
            let mut stack: Vec<(usize, bool)> = vec![(0, false)];
            while let Some((u, expanded)) = stack.pop() {
                if expanded {
                    let lc = t.left_child[u];
                    let rc = t.right_child[u];
                    let (el, wl) = if lc >= 0 {
                        (expected[lc as usize], weight[lc as usize])
                    } else {
                        let li = (!lc) as usize;
                        (
                            t.leaf_value[li] as f64,
                            t.leaf_count.get(li).copied().unwrap_or(1).max(1) as f64,
                        )
                    };
                    let (er, wr) = if rc >= 0 {
                        (expected[rc as usize], weight[rc as usize])
                    } else {
                        let ri = (!rc) as usize;
                        (
                            t.leaf_value[ri] as f64,
                            t.leaf_count.get(ri).copied().unwrap_or(1).max(1) as f64,
                        )
                    };
                    let wtot = wl + wr;
                    expected[u] = if wtot > 0.0 { (el * wl + er * wr) / wtot } else { 0.5 * (el + er) };
                    weight[u] = wtot;
                    computed[u] = true;
                } else if !computed[u] {
                    stack.push((u, true));
                    let lc = t.left_child[u];
                    let rc = t.right_child[u];
                    if lc >= 0 {
                        stack.push((lc as usize, false));
                    }
                    if rc >= 0 {
                        stack.push((rc as usize, false));
                    }
                }
            }

            *base_logit += expected[0];
            let node_base = nodes.len();
            tree_roots.push(node_base as i32);

            for i in 0..n_int {
                let d = t.decision_type[i];
                let is_cat = (d & FLAG_CATEGORICAL) != 0;
                let (threshold, flags) = if is_cat {
                    let tidx = t.threshold[i] as usize;
                    let b0 = *t.cat_boundaries.get(tidx).context("missing cat_boundaries start")?;
                    let b1 = *t.cat_boundaries.get(tidx + 1).context("missing cat_boundaries end")?;
                    if b1 < b0 || b1 > t.cat_threshold.len() {
                        bail!("invalid cat_boundaries slice {b0}..{b1}");
                    }
                    let word_off = cat_words.len();
                    let word_len = b1 - b0;
                    if word_len >= (1 << 12) {
                        bail!("categorical bitset too wide ({word_len} words)");
                    }
                    cat_words.extend_from_slice(&t.cat_threshold[b0..b1]);
                    let fl = (d & 0x0f) | ((word_len as u16) << 4);
                    (f64::from_bits(word_off as u64), fl)
                } else {
                    (t.threshold[i], d & 0x0f)
                };

                let remap = |c: i32| -> i32 {
                    if c >= 0 {
                        (node_base as i32) + c
                    } else {
                        let li = (!c) as usize;
                        !((leaf_base + li) as i32)
                    }
                };

                nodes.push(Node {
                    threshold,
                    left: remap(t.left_child[i]),
                    right: remap(t.right_child[i]),
                    expected: expected[i] as f32,
                    feature: t.split_feature[i],
                    flags,
                });
            }
            Ok(())
        };

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("Tree=") {
                if let Some(prev) = cur.take() {
                    flush(prev, &mut tree_roots, &mut nodes, &mut leaves, &mut cat_words, &mut base_logit)?;
                }
                cur = Some(RawTree {
                    num_leaves: 0,
                    split_feature: Vec::new(),
                    decision_type: Vec::new(),
                    threshold: Vec::new(),
                    left_child: Vec::new(),
                    right_child: Vec::new(),
                    leaf_value: Vec::new(),
                    leaf_count: Vec::new(),
                    cat_boundaries: Vec::new(),
                    cat_threshold: Vec::new(),
                });
                continue;
            }
            if line == "end of trees" {
                break;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            if cur.is_none() {
                if k == "max_feature_idx" {
                    feature_dim = v.parse::<u32>().context("parsing max_feature_idx")? + 1;
                } else if k == "objective" && !v.starts_with("binary") && v != "custom" {
                    bail!("unsupported LightGBM objective {v:?} (expected binary sigmoid or custom log-odds)");
                }
                continue;
            }
            let t = cur.as_mut().unwrap();
            match k {
                "num_leaves" => t.num_leaves = v.parse().context("num_leaves")?,
                "split_feature" => {
                    t.split_feature = v.split_whitespace().map(|x| x.parse::<u16>()).collect::<std::result::Result<_, _>>()?;
                }
                "decision_type" => {
                    t.decision_type = v.split_whitespace().map(|x| x.parse::<u16>()).collect::<std::result::Result<_, _>>()?;
                }
                "threshold" => {
                    t.threshold = v.split_whitespace().map(|x| x.parse::<f64>()).collect::<std::result::Result<_, _>>()?;
                }
                "left_child" => {
                    t.left_child = v.split_whitespace().map(|x| x.parse::<i32>()).collect::<std::result::Result<_, _>>()?;
                }
                "right_child" => {
                    t.right_child = v.split_whitespace().map(|x| x.parse::<i32>()).collect::<std::result::Result<_, _>>()?;
                }
                "leaf_value" => {
                    t.leaf_value = v.split_whitespace().map(|x| x.parse::<f32>()).collect::<std::result::Result<_, _>>()?;
                }
                "leaf_count" => {
                    t.leaf_count = v.split_whitespace().map(|x| x.parse::<u64>()).collect::<std::result::Result<_, _>>()?;
                }
                "cat_boundaries" => {
                    t.cat_boundaries = v.split_whitespace().map(|x| x.parse::<usize>()).collect::<std::result::Result<_, _>>()?;
                }
                "cat_threshold" => {
                    t.cat_threshold = v.split_whitespace().map(|x| x.parse::<u32>()).collect::<std::result::Result<_, _>>()?;
                }
                _ => {}
            }
        }
        if let Some(prev) = cur.take() {
            flush(prev, &mut tree_roots, &mut nodes, &mut leaves, &mut cat_words, &mut base_logit)?;
        }
        if tree_roots.is_empty() {
            bail!("LightGBM model contained no trees");
        }
        // Validate every node index up-front so predict_logit can use bounds-checked/safe fast paths.
        let mut model = GbdtModel {
            kind,
            feature_dim,
            threshold_report,
            threshold_alert,
            base_logit: base_logit as f32,
            tree_roots,
            nodes,
            leaves,
            cat_words,
            sidecar: None,
            fast_roots: Vec::new(),
            fast_nodes: Vec::new(),
            suffix_max_pos: Vec::new(),
            max_feature: 0,
            has_zero_missing: false,
        };
        model.validate()?;
        model.build_fast_index();
        Ok(model)
    }

    pub fn validate(&self) -> Result<()> {
        let n_nodes = self.nodes.len() as i32;
        let n_leaves = self.leaves.len();
        let check_ref = |idx: i32| -> Result<()> {
            if idx >= 0 {
                if idx >= n_nodes {
                    bail!("node index {idx} out of range (len {n_nodes})");
                }
            } else {
                let li = (!idx) as usize;
                if li >= n_leaves {
                    bail!("leaf index {li} out of range (len {n_leaves})");
                }
            }
            Ok(())
        };
        for &r in &self.tree_roots {
            check_ref(r)?;
        }
        for n in &self.nodes {
            check_ref(n.left)?;
            check_ref(n.right)?;
            if (n.flags & FLAG_CATEGORICAL) != 0 {
                let off = n.threshold.to_bits() as usize;
                let len = (n.flags >> 4) as usize;
                if off.checked_add(len).is_none_or(|e| e > self.cat_words.len()) {
                    bail!("categorical slice {off}..+{} out of range ({})", len, self.cat_words.len());
                }
            }
        }
        Ok(())
    }

    fn write_core(&self, out: &mut Vec<u8>) {
        out.push(self.kind as u8);
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&self.feature_dim.to_le_bytes());
        out.extend_from_slice(&self.threshold_report.to_le_bytes());
        out.extend_from_slice(&self.threshold_alert.to_le_bytes());
        out.extend_from_slice(&self.base_logit.to_le_bytes());
        out.extend_from_slice(&(self.tree_roots.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.nodes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.leaves.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.cat_words.len() as u32).to_le_bytes());

        for &r in &self.tree_roots {
            out.extend_from_slice(&r.to_le_bytes());
        }
        for n in &self.nodes {
            out.extend_from_slice(&n.threshold.to_le_bytes());
            out.extend_from_slice(&n.left.to_le_bytes());
            out.extend_from_slice(&n.right.to_le_bytes());
            out.extend_from_slice(&n.expected.to_le_bytes());
            out.extend_from_slice(&n.feature.to_le_bytes());
            out.extend_from_slice(&n.flags.to_le_bytes());
        }
        for &lv in &self.leaves {
            out.extend_from_slice(&lv.to_le_bytes());
        }
        for &cw in &self.cat_words {
            out.extend_from_slice(&cw.to_le_bytes());
        }
    }

    fn write_to(&self, out: &mut Vec<u8>, v2: bool) {
        self.write_core(out);
        if v2 {
            match &self.sidecar {
                Some(sc) => {
                    out.push(1);
                    sc.write_to(out);
                }
                None => out.push(0),
            }
        }
    }

    fn read_core(cur: &mut &[u8]) -> Result<Self> {
        let kind = ModelKind::from_u8(take_u8(cur)?)?;
        let _pad = take_bytes(cur, 3)?;
        let feature_dim = take_u32(cur)?;
        let threshold_report = take_f32(cur)?;
        let threshold_alert = take_f32(cur)?;
        let base_logit = take_f32(cur)?;
        let n_trees = take_u32(cur)? as usize;
        let n_nodes = take_u32(cur)? as usize;
        let n_leaves = take_u32(cur)? as usize;
        let n_cats = take_u32(cur)? as usize;

        if n_trees == 0 || n_trees > 100_000 || n_nodes > 5_000_000 || n_leaves > 5_000_000 || n_cats > 1_000_000 {
            bail!("unreasonable GBDT dimensions ({n_trees} trees, {n_nodes} nodes, {n_leaves} leaves)");
        }

        let mut tree_roots = Vec::with_capacity(n_trees);
        for _ in 0..n_trees {
            tree_roots.push(take_i32(cur)?);
        }
        let mut nodes = Vec::with_capacity(n_nodes);
        for _ in 0..n_nodes {
            let threshold = take_f64(cur)?;
            let left = take_i32(cur)?;
            let right = take_i32(cur)?;
            let expected = take_f32(cur)?;
            let feature = take_u16(cur)?;
            let flags = take_u16(cur)?;
            nodes.push(Node { threshold, left, right, expected, feature, flags });
        }
        let mut leaves = Vec::with_capacity(n_leaves);
        for _ in 0..n_leaves {
            leaves.push(take_f32(cur)?);
        }
        let mut cat_words = Vec::with_capacity(n_cats);
        for _ in 0..n_cats {
            cat_words.push(take_u32(cur)?);
        }

        let mut m = Self {
            kind,
            feature_dim,
            threshold_report,
            threshold_alert,
            base_logit,
            tree_roots,
            nodes,
            leaves,
            cat_words,
            sidecar: None,
            fast_roots: Vec::new(),
            fast_nodes: Vec::new(),
            suffix_max_pos: Vec::new(),
            max_feature: 0,
            has_zero_missing: false,
        };
        m.validate()?;
        m.build_fast_index();
        Ok(m)
    }

    fn read_from(cur: &mut &[u8], v2: bool) -> Result<Self> {
        let mut m = Self::read_core(cur)?;
        if v2 && take_u8(cur)? != 0 {
            m.sidecar = Some(Box::new(GodSidecar::read_from(cur)?));
        }
        Ok(m)
    }
}

#[inline(always)]
fn eval_cat_fast(cat_off: u32, flags: u16, val: f32, cats: &[u32]) -> bool {
    if val < 0.0 {
        return false;
    }
    let ival = val as usize;
    let word_idx = ival >> 5;
    let len = (flags >> 4) as usize;
    if word_idx < len {
        let word = unsafe { *cats.get_unchecked(cat_off as usize + word_idx) };
        ((word >> (ival & 31)) & 1) != 0
    } else {
        false
    }
}

#[inline(always)]
fn eval_split(n: &Node, val: f64, cats: &[u32]) -> bool {
    let flags = n.flags;
    if (flags & FLAG_CATEGORICAL) != 0 {
        if val.is_nan() || val < 0.0 {
            return false;
        }
        let ival = val as usize;
        let word_idx = ival >> 5;
        let off = n.threshold.to_bits() as usize;
        let len = (flags >> 4) as usize;
        if word_idx < len {
            let word = unsafe { *cats.get_unchecked(off + word_idx) };
            ((word >> (ival & 31)) & 1) != 0
        } else {
            false
        }
    } else {
        let default_left = (flags & FLAG_DEFAULT_LEFT) != 0;
        let mtype = (flags >> 2) & 3;
        if val.is_nan() {
            match mtype {
                2 => default_left,
                1 => {
                    if 0.0 <= n.threshold {
                        default_left
                    } else {
                        false
                    }
                }
                _ => 0.0 <= n.threshold,
            }
        } else if mtype == 1 && val.abs() < 1e-35 {
            default_left
        } else {
            val <= n.threshold
        }
    }
}

#[inline]
pub fn sigmoid(x: f64) -> f32 {
    if x >= 0.0 {
        let z = (-x).exp();
        (1.0 / (1.0 + z)) as f32
    } else {
        let z = x.exp();
        (z / (1.0 + z)) as f32
    }
}

/// Multi-specialist `.scml` model bundle loaded into memory.
#[derive(Clone, Debug)]
pub struct MlBundle {
    pub metadata: String,
    pub blake3: [u8; 32],
    pub models: Vec<GbdtModel>,
}

impl MlBundle {
    pub fn new(metadata: impl Into<String>, models: Vec<GbdtModel>) -> Self {
        Self {
            metadata: metadata.into(),
            blake3: [0u8; 32],
            models,
        }
    }

    pub fn get(&self, kind: ModelKind) -> Option<&GbdtModel> {
        self.models.iter().find(|m| m.kind == kind)
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        let is_v2 = self.models.iter().any(|m| m.sidecar.is_some());
        let mut raw = Vec::new();
        let meta_bytes = self.metadata.as_bytes();
        if meta_bytes.len() > u16::MAX as usize {
            bail!("metadata too long");
        }
        raw.extend_from_slice(&(meta_bytes.len() as u16).to_le_bytes());
        raw.extend_from_slice(meta_bytes);
        raw.extend_from_slice(&(self.models.len() as u16).to_le_bytes());
        for m in &self.models {
            m.write_to(&mut raw, is_v2);
        }

        let hash = *blake3::hash(&raw).as_bytes();
        let mut out = Vec::with_capacity(44 + raw.len() / 2);
        out.extend_from_slice(if is_v2 { &SCML_MAGIC_V2 } else { &SCML_MAGIC });
        out.extend_from_slice(&hash);
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());

        let mut enc = DeflateEncoder::new(out, Compression::best());
        enc.write_all(&raw).context("compressing .scml payload")?;
        enc.finish().context("finishing .scml deflate stream")
    }

    pub fn write_file(&self, path: &Path) -> Result<usize> {
        let bytes = self.serialize()?;
        let tmp = path.with_extension("scml.tmp");
        std::fs::write(&tmp, &bytes).with_context(|| format!("writing {}", tmp.display()))?;
        std::fs::rename(&tmp, path).with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))?;
        Ok(bytes.len())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 44 {
            bail!("invalid .scml file (truncated header)");
        }
        let is_v2 = if bytes[..8] == SCML_MAGIC {
            false
        } else if bytes[..8] == SCML_MAGIC_V2 {
            true
        } else {
            bail!("invalid .scml file (bad magic)");
        };
        let mut expected_hash = [0u8; 32];
        expected_hash.copy_from_slice(&bytes[8..40]);
        let uncomp_len = u32::from_le_bytes(bytes[40..44].try_into().unwrap()) as usize;
        if uncomp_len == 0 || uncomp_len > MAX_PAYLOAD_BYTES {
            bail!("invalid .scml uncompressed payload size {uncomp_len}");
        }

        let dec = DeflateDecoder::new(&bytes[44..]);
        let mut raw = Vec::with_capacity(uncomp_len);
        dec.take((MAX_PAYLOAD_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .context("decompressing .scml payload")?;
        if raw.len() != uncomp_len {
            bail!(".scml payload size mismatch: expected {uncomp_len}, got {}", raw.len());
        }
        let actual_hash = *blake3::hash(&raw).as_bytes();
        if actual_hash != expected_hash {
            bail!(".scml integrity check failed (BLAKE3 mismatch)");
        }

        let mut cur = raw.as_slice();
        let meta_len = take_u16(&mut cur)? as usize;
        let meta_bytes = take_bytes(&mut cur, meta_len)?;
        let metadata = String::from_utf8(meta_bytes.to_vec()).context("non-UTF8 .scml metadata")?;
        let n_models = take_u16(&mut cur)? as usize;
        if n_models == 0 || n_models > 32 {
            bail!("invalid .scml model count {n_models}");
        }
        let mut models = Vec::with_capacity(n_models);
        for _ in 0..n_models {
            models.push(GbdtModel::read_from(&mut cur, is_v2)?);
        }
        if !cur.is_empty() {
            bail!("trailing {} bytes in .scml payload", cur.len());
        }
        Ok(Self {
            metadata,
            blake3: actual_hash,
            models,
        })
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).with_context(|| format!("reading ML model bundle {}", path.display()))?;
        Self::from_bytes(&bytes).with_context(|| format!("loading ML model bundle {}", path.display()))
    }

    pub fn summary(&self) -> String {
        let names: Vec<String> = self
            .models
            .iter()
            .map(|m| {
                if let Some(sc) = &m.sidecar {
                    let cb_t = sc.oblivious.as_ref().map(|c| c.num_trees()).unwrap_or(0);
                    let has_mlp = if sc.mlp.is_some() { "+mlp" } else { "" };
                    let has_g = if sc.stage1_gate.is_some() { "g+" } else { "" };
                    format!("{}({}{}t+{}cb{})", m.kind.name(), has_g, m.tree_roots.len(), cb_t, has_mlp)
                } else {
                    format!("{}({}t)", m.kind.name(), m.tree_roots.len())
                }
            })
            .collect();
        format!("{} specialists [{}]", self.models.len(), names.join(", "))
    }
}

fn take_bytes<'a>(cur: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if cur.len() < n {
        bail!("unexpected EOF in .scml payload");
    }
    let (head, tail) = cur.split_at(n);
    *cur = tail;
    Ok(head)
}

fn take_u8(cur: &mut &[u8]) -> Result<u8> {
    Ok(take_bytes(cur, 1)?[0])
}
fn take_u16(cur: &mut &[u8]) -> Result<u16> {
    Ok(u16::from_le_bytes(take_bytes(cur, 2)?.try_into().unwrap()))
}
fn take_u32(cur: &mut &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(take_bytes(cur, 4)?.try_into().unwrap()))
}
fn take_i32(cur: &mut &[u8]) -> Result<i32> {
    Ok(i32::from_le_bytes(take_bytes(cur, 4)?.try_into().unwrap()))
}
fn take_f32(cur: &mut &[u8]) -> Result<f32> {
    Ok(f32::from_le_bytes(take_bytes(cur, 4)?.try_into().unwrap()))
}
fn take_f64(cur: &mut &[u8]) -> Result<f64> {
    Ok(f64::from_le_bytes(take_bytes(cur, 8)?.try_into().unwrap()))
}
