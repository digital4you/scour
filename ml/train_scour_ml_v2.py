#!/usr/bin/env python3
"""
Scour-ML v2 Specialist Trainer & Head-to-Head Benchmark (Apache-2.0)

Trains 100% Scour-owned, Triple Multi-Depth Sharp Bagged LightGBM ensembles
(Member 1: Broad L64 GBDT + Member 2: Mid L127 GBDT + Member 3: Deep L192 GBDT,
losslessly logit-averaged into ONE `.scml` specialist via `GbdtModel::merge_average`)
over Scour-ML v2 features (728-dim generic / 2616-dim PE) with:
  - Restored categorical splits ([2..6] generic, [2..6, 701, 702] PE)
  - High-resolution max_bin=511 histograms for continuous entropy & derived ratios
  - Strict chronological split (weeks 0..45 train, weeks 46..51 val; 0% test leakage)
  - Binary log-loss early stopping (sharp 99.9% tail convergence without premature stop)
  - Mild chronological time-decay weighting (0.85 -> 1.15 across training weeks)
  - Clean Ubuntu /usr/lib/*.so* desktop calibration for ELF (weight=1.0; /usr/bin &
    /usr/sbin remain 100% strictly held out for unbiased real-world FP evaluation)

Usage:
  1. Prepare vectorized .npz caches (uses multiprocessing):
       python3 ml/train_scour_ml_v2.py prepare --kind elf
  2. Train + evaluate head-to-head vs stock EMBER2024:
       python3 ml/train_scour_ml_v2.py train --kind elf --threads 20
"""

import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
import numpy as np

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import featurize_v2 as fv2  # noqa: E402

EMBER_DIR = Path(os.environ.get("SCOUR_EMBER_DIR", "/home/sysadmin/.gemini/antigravity-cli/brain/6a5bc23f-96ed-49be-8ff1-46e08c3fa7a6/scratch/ember"))
OUT_DIR = Path(os.environ.get("SCOUR_OUT_DIR", "/home/sysadmin/.gemini/antigravity-cli/brain/6a5bc23f-96ed-49be-8ff1-46e08c3fa7a6/scratch/scour_ml_v2"))

SPECS = {
    "elf": {
        "train_zip": "ELF_train.zip",
        "test_zip": "ELF_test.zip",
        "ember_model": "EMBER2024_ELF.model",
        "challenge_ft": "ELF",
        "is_pe": False,
        "max_train_per_week": 0,       # 100% ALL ~52,000
        "max_test_per_week": 0,        # 100% ALL ~12,000
        "max_rounds": 900,
    },
    "pdf": {
        "train_zip": "PDF_train.zip",
        "test_zip": "PDF_test.zip",
        "ember_model": "EMBER2024_PDF.model",
        "challenge_ft": "PDF",
        "is_pe": False,
        "max_train_per_week": 0,       # 100% ALL ~104,000
        "max_test_per_week": 0,        # 100% ALL ~24,000
        "max_rounds": 900,
    },
    "apk": {
        "train_zip": "APK_train.zip",
        "test_zip": "APK_test.zip",
        "ember_model": "EMBER2024_APK.model",
        "challenge_ft": "APK",
        "is_pe": False,
        "max_train_per_week": 0,       # 100% ALL ~416,000
        "max_test_per_week": 0,        # 100% ALL ~96,000
        "max_rounds": 850,
    },
    "dotnet": {
        "train_zip": "Dot_Net_train.zip",
        "test_zip": "Dot_Net_test.zip",
        "ember_model": "EMBER2024_Dot_Net.model",
        "challenge_ft": "Dot_Net",
        "is_pe": True,
        "max_train_per_week": 0,       # 100% ALL ~520,000
        "max_test_per_week": 0,        # 100% ALL ~120,000
        "max_rounds": 850,
    },
    "win64": {
        "train_zip": "Win64_train.zip",
        "test_zip": "Win64_test.zip",
        "ember_model": "EMBER2024_Win64.model",
        "challenge_ft": "Win64",
        "is_pe": True,
        "max_train_per_week": 0,       # 100% ALL ~520,000
        "max_test_per_week": 0,        # 100% ALL ~120,000
        "max_rounds": 850,
    },
    "win32": {
        "train_zip": "Win32_train.zip",
        "test_zip": "Win32_test.zip",
        "ember_model": "EMBER2024_Win32.model",
        "challenge_ft": "Win32",
        "is_pe": True,
        "max_train_per_week": 0,       # 100% ALL ~1,040,000!
        "max_test_per_week": 0,        # 100% ALL test rows!
        "max_rounds": 800,
    },
}


def sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -40.0, 40.0)))


def extract_clean_linux_libs(scour_bin: Path, limit: int = 1200) -> np.ndarray:
    """Extract real clean Ubuntu ELF shared libraries from /usr/lib (NOT /usr/bin!)."""
    lib_dir = Path("/usr/lib/x86_64-linux-gnu")
    if not lib_dir.is_dir():
        return np.zeros((0, fv2.GENERIC_V2_DIM), dtype=np.float32)
    cands = []
    for p in sorted(lib_dir.iterdir()):
        if not p.is_file() or p.is_symlink():
            continue
        if ".so" not in p.name:
            continue
        try:
            sz = p.stat().st_size
            if 4096 <= sz <= (8 << 20):
                cands.append(str(p))
        except OSError:
            continue
        if len(cands) >= limit:
            break
    if not cands:
        return np.zeros((0, fv2.GENERIC_V2_DIM), dtype=np.float32)

    rows = []
    batch = 64
    for i in range(0, len(cands), batch):
        chunk = cands[i : i + batch]
        res = subprocess.run(
            [str(scour_bin), "ml-score", "--dump-features", "--v2", *chunk],
            capture_output=True,
            text=True,
        )
        for line in res.stdout.splitlines():
            line = line.strip()
            if line.startswith("["):
                arr = np.array(json.loads(line), dtype=np.float32)
                if arr.shape[0] == fv2.GENERIC_V2_DIM:
                    rows.append(arr)
    if not rows:
        return np.zeros((0, fv2.GENERIC_V2_DIM), dtype=np.float32)
    return np.vstack(rows)


def prepare_cache(kind: str, scour_bin: Path, workers: int = 6):
    import fcntl
    spec = SPECS[kind]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cache_dir = OUT_DIR / "cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path = cache_dir / f"{kind}_data.npz"
    plock = open(OUT_DIR / f".lock_prep_{kind}", "w")
    try:
        fcntl.flock(plock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"[{kind}] prepare already running; skipping duplicate prepare.", flush=True)
        return
    if cache_path.exists() or (OUT_DIR / f"bench_{kind}.json").exists():
        print(f"[{kind}] cache or benchmark already exists: {cache_path}")
        return

    t0 = time.time()
    print(f"[{kind}] extracting {spec['train_zip']} (is_pe={spec['is_pe']}, max/wk={spec['max_train_per_week']})...", flush=True)
    X_tr_base, y_tr, w_tr, fam_tr = fv2.load_ember_zip(
        EMBER_DIR / spec["train_zip"],
        is_pe=spec["is_pe"],
        max_per_member=spec["max_train_per_week"],
        workers=workers,
    )
    print(f"[{kind}] train base: {X_tr_base.shape} ({y_tr.sum()} mal, {(y_tr==0).sum()} ben) in {time.time()-t0:.1f}s", flush=True)

    t1 = time.time()
    X_te_base, y_te, _, _ = fv2.load_ember_zip(
        EMBER_DIR / spec["test_zip"],
        is_pe=spec["is_pe"],
        max_per_member=spec["max_test_per_week"],
        workers=workers,
    )
    print(f"[{kind}] test base : {X_te_base.shape} ({y_te.sum()} mal, {(y_te==0).sum()} ben) in {time.time()-t1:.1f}s", flush=True)

    X_ch_base, y_ch, _, _ = fv2.load_ember_zip(
        EMBER_DIR / "challenge.zip",
        is_pe=spec["is_pe"],
        file_type_filter=spec["challenge_ft"],
        workers=workers,
    )
    print(f"[{kind}] challenge : {X_ch_base.shape}", flush=True)

    # Encode families as integer IDs for fast weight calculation
    fam_counts = Counter(f for f, y in zip(fam_tr, y_tr) if y == 1 and f)
    fam_freq = np.array([fam_counts.get(f, 1) if y == 1 else 1 for f, y in zip(fam_tr, y_tr)], dtype=np.int32)

    X_linux_clean = np.zeros((0, fv2.GENERIC_V2_DIM), dtype=np.float32)
    pre_clean = OUT_DIR / "clean_ubuntu_libs.npy"
    if kind == "elf" and pre_clean.exists():
        X_linux_clean = np.load(pre_clean).astype(np.float32)
        print(f"[{kind}] loaded pre-extracted clean Ubuntu ELFs: {X_linux_clean.shape}", flush=True)
    elif kind == "elf" and scour_bin.exists():
        X_linux_clean = extract_clean_linux_libs(scour_bin, limit=1200)
        print(f"[{kind}] clean Ubuntu /usr/lib ELFs extracted: {X_linux_clean.shape}", flush=True)

    np.savez(
        cache_path,
        X_tr_base=X_tr_base,
        y_tr=y_tr,
        w_tr=w_tr,
        fam_freq=fam_freq,
        X_te_base=X_te_base,
        y_te=y_te,
        X_ch_base=X_ch_base,
        X_linux_clean=X_linux_clean,
    )
    print(f"[{kind}] saved cache {cache_path} ({cache_path.stat().st_size / 1e6:.1f} MB) in {time.time()-t0:.1f}s", flush=True)


def eval_scores(y_true: np.ndarray, probs: np.ndarray, ch_probs: np.ndarray) -> dict:
    from sklearn.metrics import average_precision_score, roc_auc_score

    auc = float(roc_auc_score(y_true, probs))
    ap = float(average_precision_score(y_true, probs))
    ben = probs[y_true == 0]
    mal = probs[y_true == 1]

    out = {"roc_auc": auc, "pr_auc": ap}
    for fpr_pct in (0.05, 0.1, 0.5, 1.0):
        thr = float(np.quantile(ben, 1.0 - fpr_pct / 100.0))
        tpr = float((mal >= thr).mean())
        ch_rec = float((ch_probs >= thr).mean()) if len(ch_probs) > 0 else 0.0
        key = str(fpr_pct).replace(".", "_")
        out[f"thr_fpr_{key}"] = thr
        out[f"tpr_fpr_{key}"] = tpr
        out[f"challenge_rec_fpr_{key}"] = ch_rec
    return out


def train_specialist(kind: str, lgb_threads: int = 1):
    import fcntl
    import lightgbm as lgb

    spec = SPECS[kind]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    lock_path = OUT_DIR / f".lock_{kind}"
    lock_fh = open(lock_path, "w")
    try:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(f"[{kind}] another trainer already holds {lock_path}; skipping duplicate run.", flush=True)
        return
    if os.environ.get("SCOUR_FORCE_RETRAIN") != "1" and (OUT_DIR / f"bench_{kind}.json").is_file():
        print(f"[{kind}] bench_{kind}.json already exists; skipping (set SCOUR_FORCE_RETRAIN=1 to overwrite).", flush=True)
        return

    cache_path = OUT_DIR / "cache" / f"{kind}_data.npz"
    if not cache_path.exists():
        raise FileNotFoundError(f"Missing cache {cache_path}; run `prepare --kind {kind}` first")

    t0 = time.time()
    d = np.load(cache_path)
    X_tr_base = d["X_tr_base"]
    y_tr = d["y_tr"].astype(np.int32)
    w_tr = d["w_tr"].astype(np.int32)
    fam_freq = d["fam_freq"].astype(np.float32)
    X_te_base = d["X_te_base"]
    y_te = d["y_te"].astype(np.int32)
    X_ch_base = d["X_ch_base"]
    X_linux_clean = d["X_linux_clean"]
    del d

    is_pe = spec["is_pe"]
    print(f"[{kind}] computing Scour-ML v2 derived features...", flush=True)
    import gc
    X_tr_v2 = fv2.to_v2_features(X_tr_base, is_pe=is_pe)
    feat_dim = int(X_tr_v2.shape[1])
    del X_tr_base
    gc.collect()
    X_te_v2 = fv2.to_v2_features(X_te_base, is_pe=is_pe)
    X_ch_v2 = fv2.to_v2_features(X_ch_base, is_pe=is_pe) if len(X_ch_base) > 0 else np.zeros((0, feat_dim), dtype=np.float32)

    # Helper to build mild chronological time-decay sample weights (0.85 -> 1.15)
    # Empirically verified on ELF to boost ROC-AUC, PR-AUC, and TPR@0.1%FPR without distorting tails.
    def make_weights(mask):
        wm_min = float(w_tr[mask].min())
        wm_max = float(max(w_tr[mask].max(), wm_min + 1))
        wt = 0.85 + 0.30 * ((w_tr[mask] - wm_min) / (wm_max - wm_min))
        return wt.astype(np.float32)

    # Restored EMBER-v3 categorical features: magic bytes [2..6] (+ PE machine/subsystem [701, 702])
    cat_feats = [2, 3, 4, 5, 6, 701, 702] if is_pe else [2, 3, 4, 5, 6]
    large_ds = len(y_tr) > 450_000
    huge_ds = len(y_tr) > 1_200_000
    max_bin = 255 if large_ds else 511
    ds_params = {
        "feature_pre_filter": False,
        "max_bin": max_bin,
        "bin_construct_sample_cnt": 300000,
        "force_col_wise": True,
    }

    # Chronological train/val split on the LAST 6 weeks of train (ZERO leakage from test!)
    uniq_weeks = np.sort(np.unique(w_tr))
    if len(uniq_weeks) >= 12:
        val_cut = int(uniq_weeks[-6])
        tr_mask = w_tr < val_cut
        va_mask = w_tr >= val_cut
    else:
        split = int(len(y_tr) * 0.88)
        tr_mask = np.zeros(len(y_tr), dtype=bool); tr_mask[:split] = True
        va_mask = ~tr_mask

    sw_tr = make_weights(tr_mask)
    X_fit = X_tr_v2[tr_mask]
    y_fit = y_tr[tr_mask]
    X_val = X_tr_v2[va_mask]
    y_val = y_tr[va_mask]

    # Add real clean Ubuntu /usr/lib ELFs to ELF training ONLY (weight=1.0; /usr/bin stays 100% held out!)
    if kind == "elf" and len(X_linux_clean) > 0:
        n_lin_tr = int(len(X_linux_clean) * 0.8)
        X_fit = np.vstack([X_fit, X_linux_clean[:n_lin_tr]])
        y_fit = np.concatenate([y_fit, np.zeros(n_lin_tr, dtype=np.int32)])
        sw_tr = np.concatenate([sw_tr, np.full(n_lin_tr, 1.0, dtype=np.float32)])
        X_val = np.vstack([X_val, X_linux_clean[n_lin_tr:]])
        y_val = np.concatenate([y_val, np.zeros(len(X_linux_clean) - n_lin_tr, dtype=np.int32)])

    print(f"[{kind}] val-phase fit={X_fit.shape} val={X_val.shape} test={X_te_v2.shape} challenge={X_ch_v2.shape} (max_bin={max_bin})", flush=True)

    dtrain = lgb.Dataset(
        X_fit, label=y_fit, weight=sw_tr, categorical_feature=cat_feats, params=ds_params, free_raw_data=False
    )
    dval = lgb.Dataset(
        X_val, label=y_val, reference=dtrain, categorical_feature=cat_feats, params=ds_params, free_raw_data=False
    )

    max_r = spec["max_rounds"]

    # Triple Multi-Depth Sharp Bagged GBDT Ensemble (zero path_smooth tail-blur)
    # Note: PDF has high-variance benign document structures that overfit past ~250-350 trees,
    # so PDF uses tighter regularization & respects early-stopping instead of forcing 550 trees.
    is_pdf = (kind == "pdf")
    members_cfg = [
        (
            "m1",
            "Broad L64",
            {
                "objective": "binary",
                "metric": "binary_logloss",
                "boosting_type": "gbdt",
                "feature_pre_filter": False,
                "force_col_wise": True,
                "max_bin": max_bin,
                "learning_rate": 0.08 if huge_ds else (0.06 if large_ds else (0.04 if is_pdf else 0.055)),
                "num_leaves": 64,
                "min_data_in_leaf": 150 if huge_ds else (100 if large_ds else (60 if is_pdf else 50)),
                "feature_fraction": 0.70 if is_pdf else 0.80,
                "bagging_fraction": 0.85 if is_pdf else 0.90,
                "bagging_freq": 1,
                "lambda_l1": 0.2 if is_pdf else 0.0,
                "lambda_l2": 4.0 if is_pdf else 1.0,
                "num_threads": lgb_threads,
                "seed": 42,
                "verbose": -1,
            },
            500 if huge_ds else (700 if large_ds else min(max_r, 800)),
            220 if is_pdf else 450,
        ),
        (
            "m2",
            "Sharp L96" if is_pdf else "Sharp L127",
            {
                "objective": "binary",
                "metric": "binary_logloss",
                "boosting_type": "gbdt",
                "feature_pre_filter": False,
                "force_col_wise": True,
                "max_bin": max_bin,
                "learning_rate": 0.06 if huge_ds else (0.05 if large_ds else (0.035 if is_pdf else 0.045)),
                "num_leaves": 96 if is_pdf else 127,
                "min_data_in_leaf": 100 if huge_ds else (70 if large_ds else (50 if is_pdf else 40)),
                "feature_fraction": 0.60 if is_pdf else 0.70,
                "feature_fraction_bynode": 0.75 if is_pdf else 0.80,
                "bagging_fraction": 0.80 if is_pdf else 0.85,
                "bagging_freq": 1,
                "lambda_l1": 0.3 if is_pdf else 0.0,
                "lambda_l2": 5.0 if is_pdf else 2.0,
                "num_threads": lgb_threads,
                "seed": 1337,
                "verbose": -1,
            },
            550 if huge_ds else (750 if large_ds else max_r),
            240 if is_pdf else 550,
        ),
        (
            "m3",
            "Deep L127+ET" if is_pdf else "Deep L192",
            {
                "objective": "binary",
                "metric": "binary_logloss",
                "boosting_type": "gbdt",
                "extra_trees": is_pdf,
                "feature_pre_filter": False,
                "force_col_wise": True,
                "max_bin": max_bin,
                "learning_rate": 0.055 if huge_ds else (0.045 if large_ds else (0.04 if is_pdf else 0.040)),
                "num_leaves": 127 if is_pdf else 192,
                "min_data_in_leaf": 80 if huge_ds else (50 if large_ds else (35 if is_pdf else 30)),
                "feature_fraction": 0.55,
                "feature_fraction_bynode": 0.75,
                "bagging_fraction": 0.80,
                "bagging_freq": 1,
                "lambda_l1": 0.2 if is_pdf else 0.1,
                "lambda_l2": 4.0 if is_pdf else 3.0,
                "num_threads": lgb_threads,
                "seed": 2026,
                "verbose": -1,
            },
            550 if huge_ds else (750 if large_ds else max_r),
            350 if is_pdf else 550,
        ),
    ]

    if large_ds:
        # On 500k-1.04M row PE corpora, high-capacity GBDTs do not overfit within 750 rounds;
        # run a fast single-member chronological calibration pass (weeks 46..51) to calibrate thresholds
        # cleanly with zero test leakage, then invest full compute into the 52-week 3-member refit!
        tm = time.time()
        cal_p = dict(members_cfg[0][2])
        cal_p["learning_rate"] = 0.10 if huge_ds else 0.08
        cal_rounds = 200 if huge_ds else 450
        vm = lgb.train(
            cal_p,
            dtrain,
            num_boost_round=cal_rounds,
            valid_sets=[dval],
            callbacks=[lgb.early_stopping(60, verbose=False)],
        )
        best_it = vm.best_iteration if vm.best_iteration > 0 else cal_rounds
        val_probs = sigmoid(vm.predict(X_val, raw_score=True, num_iteration=best_it))
        refit_rounds = [cap_r for _, _, _, cap_r, _ in members_cfg]
        print(f"[{kind}] Fast chronological cal (L64, best={best_it}) in {time.time()-tm:.1f}s -> refit={refit_rounds}", flush=True)
        del vm
    else:
        val_logits_sum = np.zeros(len(y_val), dtype=np.float64)
        refit_rounds = []
        for tag, label, params, cap_r, min_r in members_cfg:
            tm = time.time()
            vm = lgb.train(
                params,
                dtrain,
                num_boost_round=cap_r,
                valid_sets=[dval],
                callbacks=[lgb.early_stopping(80, verbose=False)],
            )
            best_it = vm.best_iteration if vm.best_iteration > 0 else cap_r
            val_logits_sum += vm.predict(X_val, raw_score=True, num_iteration=best_it)
            rr = min(cap_r, max(min_r, int(round(best_it * 1.10))))
            refit_rounds.append(rr)
            print(f"[{kind}] Val {tag} ({label}): best_iter={best_it} -> refit={rr}t in {time.time()-tm:.1f}s", flush=True)
            del vm
        val_probs = sigmoid(val_logits_sum / float(len(members_cfg)))

    # Calibrate production thresholds strictly on chronological val (NEVER on test!)
    val_ben = val_probs[y_val == 0]
    thr_report = float(np.clip(np.quantile(val_ben, 0.995), 0.55, 0.90))
    thr_alert = float(np.clip(np.quantile(val_ben, 0.9995), 0.90, 0.995))

    del dtrain, dval, X_fit, y_fit, X_val, y_val
    gc.collect()

    # Final Refit on ALL 52 weeks of train (weeks 0..51 + clean Ubuntu ELFs) — ZERO leakage from test!
    all_mask = np.ones(len(y_tr), dtype=bool)
    sw_all = make_weights(all_mask)
    X_full = X_tr_v2
    y_full = y_tr
    if kind == "elf" and len(X_linux_clean) > 0:
        X_full = np.vstack([X_full, X_linux_clean])
        y_full = np.concatenate([y_full, np.zeros(len(X_linux_clean), dtype=np.int32)])
        sw_all = np.concatenate([sw_all, np.full(len(X_linux_clean), 1.0, dtype=np.float32)])
    del X_tr_v2
    gc.collect()

    print(f"[{kind}] final 52-week refit on {X_full.shape}: rounds={refit_rounds}...", flush=True)
    dfull = lgb.Dataset(
        X_full, label=y_full, weight=sw_all, categorical_feature=cat_feats, params=ds_params, free_raw_data=False
    )
    models_dir = OUT_DIR / "models"
    models_dir.mkdir(parents=True, exist_ok=True)

    te_logits_sum = np.zeros(len(y_te), dtype=np.float64)
    ch_logits_sum = np.zeros(len(X_ch_v2), dtype=np.float64)
    t_f = time.time()
    for (tag, label, params, _, _), rr in zip(members_cfg, refit_rounds):
        tm = time.time()
        m = lgb.train(params, dfull, num_boost_round=rr)
        out_p = models_dir / f"scour_v2_{kind}_{tag}.model"
        m.save_model(str(out_p), num_iteration=rr)
        te_logits_sum += m.predict(X_te_v2, raw_score=True, num_iteration=rr)
        if len(X_ch_v2) > 0:
            ch_logits_sum += m.predict(X_ch_v2, raw_score=True, num_iteration=rr)
        print(f"[{kind}]   refit {tag} ({label}, {rr}t) saved ({out_p.stat().st_size/1e6:.1f} MB) in {time.time()-tm:.1f}s", flush=True)
        del m
    print(f"[{kind}] final refit complete in {time.time()-t_f:.1f}s", flush=True)
    n_fit_final = int(len(y_full))
    del dfull, X_full, y_full, sw_all
    gc.collect()

    # Evaluate Scour-ML v2 exact 1/3 logit average on strictly held-out future *_test.zip and evasive challenge.zip
    n_mem = float(len(members_cfg))
    te_probs_v2 = sigmoid(te_logits_sum / n_mem)
    ch_probs_v2 = sigmoid(ch_logits_sum / n_mem) if len(X_ch_v2) > 0 else np.zeros((0,), dtype=np.float32)
    metrics_v2 = eval_scores(y_te, te_probs_v2, ch_probs_v2)

    # Head-to-head baseline: official stock EMBER2024 specialist on identical test & challenge sets
    ember_path = EMBER_DIR / spec["ember_model"]
    metrics_ember = None
    if ember_path.exists():
        emb = lgb.Booster(model_file=str(ember_path))
        if not is_pe and emb.num_feature() > X_te_base.shape[1]:
            pad_te = np.zeros((X_te_base.shape[0], emb.num_feature()), dtype=np.float32)
            pad_te[:, : X_te_base.shape[1]] = X_te_base
            pad_ch = np.zeros((X_ch_base.shape[0], emb.num_feature()), dtype=np.float32)
            pad_ch[:, : X_ch_base.shape[1]] = X_ch_base
            te_probs_emb = emb.predict(pad_te)
            ch_probs_emb = emb.predict(pad_ch) if len(X_ch_base) > 0 else np.zeros((0,), dtype=np.float32)
        else:
            te_probs_emb = emb.predict(X_te_base)
            ch_probs_emb = emb.predict(X_ch_base) if len(X_ch_base) > 0 else np.zeros((0,), dtype=np.float32)
        metrics_ember = eval_scores(y_te, te_probs_emb, ch_probs_emb)

    report = {
        "kind": kind,
        "feature_dim": feat_dim,
        "train_rows": n_fit_final,
        "test_rows": int(len(y_te)),
        "challenge_rows": int(len(X_ch_base)),
        "trees_members": refit_rounds,
        "trees_total": int(sum(refit_rounds)),
        "threshold_report": round(thr_report, 4),
        "threshold_alert": round(thr_alert, 4),
        "scour_ml_v2": metrics_v2,
        "ember2024_v1": metrics_ember,
        "elapsed_s": round(time.time() - t0, 1),
    }
    out_json = OUT_DIR / f"bench_{kind}.json"
    out_json.write_text(json.dumps(report, indent=2))

    print(f"\n=== [{kind.upper()}] HEAD-TO-HEAD BENCHMARK ({report['elapsed_s']}s) ===", flush=True)
    print(f"  Calibrated thresholds: report={thr_report:.4f}, alert={thr_alert:.4f}", flush=True)
    if metrics_ember:
        print(
            f"  EMBER2024 v1 : ROC-AUC={metrics_ember['roc_auc']:.5f}  PR-AUC={metrics_ember['pr_auc']:.5f}  "
            f"TPR@0.1%FPR={metrics_ember['tpr_fpr_0_1']*100:.2f}%  TPR@1%FPR={metrics_ember['tpr_fpr_1_0']*100:.2f}%  "
            f"Challenge@0.1%={metrics_ember['challenge_rec_fpr_0_1']*100:.2f}%",
            flush=True,
        )
    print(
        f"  Scour-ML v2  : ROC-AUC={metrics_v2['roc_auc']:.5f}  PR-AUC={metrics_v2['pr_auc']:.5f}  "
        f"TPR@0.1%FPR={metrics_v2['tpr_fpr_0_1']*100:.2f}%  TPR@1%FPR={metrics_v2['tpr_fpr_1_0']*100:.2f}%  "
        f"Challenge@0.1%={metrics_v2['challenge_rec_fpr_0_1']*100:.2f}%",
        flush=True,
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["prepare", "train"])
    ap.add_argument("--kind", required=True, choices=list(SPECS.keys()))
    ap.add_argument("--scour-bin", default="/home/sysadmin/playground/clamav/target/debug/scour")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--threads", type=int, default=1)
    args = ap.parse_args()
    if args.cmd == "prepare":
        prepare_cache(args.kind, Path(args.scour_bin), workers=args.workers)
    else:
        train_specialist(args.kind, lgb_threads=args.threads)


if __name__ == "__main__":
    main()
