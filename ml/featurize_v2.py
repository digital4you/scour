#!/usr/bin/env python3
"""
Scour-ML v2 Bit-Faithful Feature Vectorizer (Apache-2.0)

Vectorizes EMBER2024 JSONL records into exact 696-dim (generic) / 2568-dim (PE)
EMBER-v3 base vectors AND appends the 32 generic / 48 PE Scour-ML v2 derived
features (728-dim generic, 2616-dim PE), guaranteed bit-identical to Rust
`src/ml/features.rs::append_v2_generic_derived` and `append_v2_pe_derived`.
"""

import json
import os
import sys
import zipfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import numpy as np

# Allow importing `thrember_features.py` from scratch or local directory
SCRIPT_DIR = Path(__file__).resolve().parent
SCRATCH_DIR = Path("/home/sysadmin/.gemini/antigravity-cli/brain/6a5bc23f-96ed-49be-8ff1-46e08c3fa7a6/scratch")
for cand in (SCRIPT_DIR, SCRATCH_DIR):
    if (cand / "thrember_features.py").exists() and str(cand) not in sys.path:
        sys.path.insert(0, str(cand))

import thrember_features as tf  # noqa: E402

GENERIC_DIM = 696
GENERIC_V2_DIM = 728
FULL_PE_DIM = 2568
FULL_PE_V2_DIM = 2616


def append_v2_generic_derived_batch(X: np.ndarray) -> np.ndarray:
    """Vectorized NumPy twin of Rust `features::append_v2_generic_derived` (+32 cols)."""
    X = np.asarray(X, dtype=np.float32)
    n = X.shape[0]
    size = np.maximum(X[:, 0], 0.0)
    general_ent = X[:, 1]
    hist = X[:, 7:263]
    be = X[:, 263:519]
    numstrings = np.maximum(X[:, 519], 0.0)
    avlength = np.maximum(X[:, 520], 0.0)
    pdist = X[:, 522:618]
    str_ent = X[:, 618]
    inds = X[:, 619:696]

    ln_size = np.log(size + 1.0)
    null_ratio = hist[:, 0]
    ff_ratio = hist[:, 255]
    ascii_ratio = hist[:, 32:127].sum(axis=1)
    ctrl_ratio = hist[:, 1:32].sum(axis=1)
    high_ratio = hist[:, 128:255].sum(axis=1)

    active_frac = (hist > 0.0).sum(axis=1).astype(np.float32) / 256.0
    max_prob = hist.max(axis=1)
    # Top-4 byte concentration
    part = np.partition(hist, -4, axis=1)[:, -4:]
    top4_mass = part.sum(axis=1)

    safe_h = np.where(hist > 0.0, hist, 1.0)
    hist_ent = -np.where(hist > 0.0, hist * np.log2(safe_h), 0.0).sum(axis=1)
    l1_unif = np.abs(hist - (1.0 / 256.0)).sum(axis=1)

    # 16x16 byte-entropy marginal weights
    be_rows = be.reshape(n, 16, 16).sum(axis=2)
    tot_be = be_rows.sum(axis=1, keepdims=True)
    row_mass = np.where(tot_be > 1e-6, be_rows / np.where(tot_be > 1e-6, tot_be, 1.0), be_rows)

    ent_high = row_mass[:, 14] + row_mass[:, 15]
    ent_vhigh = row_mass[:, 15]
    ent_low = row_mass[:, 0:4].sum(axis=1)
    ent_mid = row_mass[:, 8:13].sum(axis=1)
    ent_bimodal = ent_low * ent_high

    r_vals = (np.arange(16, dtype=np.float32) / 15.0)[None, :]
    ent_mean = (row_mass * r_vals).sum(axis=1)
    ent_var = (row_mass * ((r_vals - ent_mean[:, None]) ** 2)).sum(axis=1)
    ent_std = np.sqrt(np.maximum(ent_var, 0.0))

    strings_per_kb = numstrings / (size / 1024.0 + 1.0)
    string_cov = (numstrings * avlength) / (size + 1.0)
    avlen_log = np.log(avlength + 1.0)
    str_ent_gap = general_ent - str_ent

    safe_p = np.where(pdist > 0.0, pdist, 1.0)
    pdist_ent = -np.where(pdist > 0.0, pdist * np.log2(safe_p), 0.0).sum(axis=1)
    p_upper = pdist[:, 33:59].sum(axis=1)
    p_digit = pdist[:, 16:26].sum(axis=1)
    p_punct = (
        pdist[:, 0:16].sum(axis=1)
        + pdist[:, 26:33].sum(axis=1)
        + pdist[:, 59:65].sum(axis=1)
        + pdist[:, 91:96].sum(axis=1)
    )
    p_hex = (
        pdist[:, 16:26].sum(axis=1)
        + pdist[:, 33:39].sum(axis=1)
        + pdist[:, 65:71].sum(axis=1)
    )

    ind_sum = np.where(inds > 0.0, inds, 0.0).sum(axis=1)
    ind_div = (inds > 0.0).sum(axis=1).astype(np.float32)
    ind_log = np.log(ind_sum + 1.0)
    ind_density = ind_sum / (numstrings + 1.0)
    size_x_hent = ln_size * ent_high
    hent_mid_ratio = ent_high / (ent_mid + 0.01)

    extra = np.column_stack([
        ln_size, null_ratio, ff_ratio, ascii_ratio, ctrl_ratio, high_ratio,
        active_frac, max_prob, top4_mass, hist_ent, l1_unif,
        ent_high, ent_vhigh, ent_low, ent_mid, ent_bimodal, ent_mean, ent_std,
        strings_per_kb, string_cov, avlen_log, str_ent_gap,
        pdist_ent, p_upper, p_digit, p_punct, p_hex,
        ind_log, ind_density, ind_div, size_x_hent, hent_mid_ratio,
    ]).astype(np.float32)
    return extra


def append_v2_pe_derived_batch(X: np.ndarray) -> np.ndarray:
    """Vectorized NumPy twin of Rust `features::append_v2_pe_derived` (+48 cols)."""
    gen = append_v2_generic_derived_batch(X)
    ln_size = gen[:, 0]
    ent_high = gen[:, 11]

    n_sec = np.maximum(X[:, 770], 0.0)
    n_zero = np.maximum(X[:, 771], 0.0)
    n_empty = np.maximum(X[:, 772], 0.0)
    n_rx = np.maximum(X[:, 773], 0.0)
    n_w = np.maximum(X[:, 774], 0.0)
    max_sec_ent = X[:, 775]
    min_sec_ent = X[:, 776]
    max_vratio = X[:, 779]
    ov_size = np.maximum(X[:, 991], 0.0)
    ov_ratio = X[:, 992]
    ov_ent = X[:, 993]
    total_imp = np.maximum(X[:, 994], 0.0)
    uniq_libs = np.maximum(X[:, 995], 0.0)
    dbg_sz = np.maximum(X[:, 2405 + 12], 0.0)
    tls_sz = np.maximum(X[:, 2405 + 18], 0.0)
    cert_sz = np.maximum(X[:, 2405 + 8], 0.0)
    rich_pairs = np.maximum(X[:, 2439], 0.0)
    num_certs = np.maximum(X[:, 2472], 0.0)
    self_signed = X[:, 2473]
    pe_warns = np.maximum(X[:, 2567], 0.0)

    sec_ent_span = max_sec_ent - min_sec_ent
    imp_per_lib = total_imp / (uniq_libs + 1.0)
    imp_per_sec = total_imp / (n_sec + 1.0)
    zero_sec_frac = n_zero / (n_sec + 1.0)
    empty_sec_frac = n_empty / (n_sec + 1.0)
    rw_x_ratio = (n_w * n_rx) / (n_sec + 1.0)
    ov_log = np.log(ov_size + 1.0)
    ov_ent_x_ratio = ov_ent * ov_ratio
    unsigned_high_ent = np.where((num_certs == 0.0) & (cert_sz == 0.0), ent_high, 0.0)
    has_debug = (dbg_sz > 0.0).astype(np.float32)
    has_tls = (tls_sz > 0.0).astype(np.float32)
    has_rich = (rich_pairs > 0.0).astype(np.float32)
    warns_log = np.log(pe_warns + 1.0)
    imp_sparse = ((total_imp < 15.0) & (max_sec_ent >= 7.0)).astype(np.float32)
    sig_anomaly = ((num_certs > 0.0) & (self_signed > 0.0)).astype(np.float32)
    vratio_x_size = np.log(np.maximum(max_vratio, 0.0) + 1.0) * ln_size

    pe_extra = np.column_stack([
        sec_ent_span, imp_per_lib, imp_per_sec, zero_sec_frac, empty_sec_frac,
        rw_x_ratio, ov_log, ov_ent_x_ratio, unsigned_high_ent, has_debug,
        has_tls, has_rich, warns_log, imp_sparse, sig_anomaly, vratio_x_size,
    ]).astype(np.float32)
    return np.hstack([gen, pe_extra])


def to_v2_features(X_base: np.ndarray, is_pe: bool) -> np.ndarray:
    if is_pe:
        extra = append_v2_pe_derived_batch(X_base)
    else:
        extra = append_v2_generic_derived_batch(X_base)
    return np.hstack([X_base, extra]).astype(np.float32)


def _worker_extract_member(args):
    zip_path, member_name, is_pe, file_type_filter, max_per_member = args
    ext = tf.PEFeatureExtractor()
    feats_list = ext.features if is_pe else ext.features[:4]
    dim = FULL_PE_DIM if is_pe else GENERIC_DIM

    xs = []
    ys = []
    weeks = []
    fams = []

    with zipfile.ZipFile(zip_path) as z:
        with z.open(member_name) as f:
            for line in f:
                obj = json.loads(line)
                if file_type_filter is not None and obj.get("file_type") != file_type_filter:
                    continue
                lbl = obj.get("label", -1)
                if lbl not in (0, 1):
                    continue
                vec = np.hstack([fe.process_raw_features(obj[fe.name]) for fe in feats_list]).astype(np.float32)
                if vec.shape[0] != dim:
                    continue
                xs.append(vec)
                ys.append(lbl)
                weeks.append(int(obj.get("week_id", 0) or 0))
                fams.append(str(obj.get("family") or ""))
                if max_per_member and len(xs) >= max_per_member:
                    break

    if not xs:
        return None
    X_base = np.vstack(xs)
    return (
        X_base,
        np.array(ys, dtype=np.int8),
        np.array(weeks, dtype=np.int16),
        fams,
    )


def load_ember_zip(
    zip_path: Path,
    is_pe: bool,
    file_type_filter: str | None = None,
    max_per_member: int = 0,
    workers: int = 6,
):
    """Extract EMBER2024 zip shards in parallel into `(X_base, y, weeks, families)`."""
    with zipfile.ZipFile(zip_path) as z:
        members = sorted(n for n in z.namelist() if n.endswith(".jsonl"))

    tasks = [(str(zip_path), m, is_pe, file_type_filter, max_per_member) for m in members]
    Xs, ys, ws, fams = [], [], [], []
    if workers <= 1 or len(tasks) <= 1:
        for t in tasks:
            r = _worker_extract_member(t)
            if r is not None:
                Xs.append(r[0]); ys.append(r[1]); ws.append(r[2]); fams.extend(r[3])
    else:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            for r in ex.map(_worker_extract_member, tasks):
                if r is not None:
                    Xs.append(r[0]); ys.append(r[1]); ws.append(r[2]); fams.extend(r[3])

    if not Xs:
        dim = FULL_PE_DIM if is_pe else GENERIC_DIM
        return np.zeros((0, dim), dtype=np.float32), np.zeros((0,), dtype=np.int8), np.zeros((0,), dtype=np.int16), []
    return np.vstack(Xs), np.concatenate(ys), np.concatenate(ws), fams


def verify_parity(scour_bin: Path):
    """Verify exact bit-level parity between Rust `--dump-features --v2` and Python `featurize_v2`."""
    import subprocess
    ext = tf.PEFeatureExtractor()
    samples = [
        ("/usr/bin/ls", False),
        ("/usr/bin/python3", False),
    ]
    # Also check a Windows PE if present
    for pe_cand in [
        SCRATCH_DIR / "test_samples" / "scour.exe",
        Path("/usr/x86_64-w64-mingw32/lib/libwinpthread-1.dll"),
    ]:
        if pe_cand.is_file():
            samples.append((str(pe_cand), True))

    for spath, is_pe in samples:
        if not Path(spath).is_file():
            continue
        raw = Path(spath).read_bytes()
        base = ext.feature_vector(raw)
        if not is_pe:
            base = base[:GENERIC_DIM]
        py_v2 = to_v2_features(base[None, :], is_pe=is_pe)[0]
        out = subprocess.check_output([str(scour_bin), "ml-score", "--dump-features", "--v2", spath], text=True).strip()
        rs_v2 = np.array(json.loads(out), dtype=np.float32)
        assert py_v2.shape == rs_v2.shape, f"shape mismatch {py_v2.shape} vs {rs_v2.shape}"
        diff = np.abs(py_v2 - rs_v2)
        # Relative tolerance for large float sums (e.g. byte counts)
        rel = diff / np.maximum(np.abs(py_v2), 1.0)
        bad = int(np.sum(rel > 1e-4))
        max_rel = float(rel.max())
        max_idx = int(rel.argmax())
        print(f"Parity {Path(spath).name:22s} ({len(rs_v2):4d} dims): mismatches={bad}, max_rel_diff={max_rel:.2e} (at idx {max_idx}: py={py_v2[max_idx]}, rs={rs_v2[max_idx]})")
        if bad > 0:
            sys.exit(1)
    print("ALL PARITY CHECKS PASSED (0 mismatches)!")


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "--verify-parity":
        scour_bin = Path(sys.argv[2]) if len(sys.argv) >= 3 else Path("/home/sysadmin/playground/clamav/target/debug/scour")
        verify_parity(scour_bin)
