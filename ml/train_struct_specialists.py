#!/usr/bin/env python3
"""
Scour-ML v3 Format-Native Structural Co-Specialist Trainer (Apache-2.0)

Trains two dedicated format-native structural GBDT+CatBoost co-specialists that fuse
with the EMBER2024 generic backbones inside `scour-ml-v3.scml`:
  1. `PdfStruct` (31 PDF object-graph features) trained on CIC-Evasive-PDFMal2022 (10,025 PDFs)
  2. `ApkStruct` (416 Android Manifest Permission + Intent features) trained on MH-100K (101,975 APKs)

Zero leakage: strict 80/10/10 stratified train/val/test split; thresholds calibrated on val only.
"""

import argparse
import csv
import json
import os
import struct
import sys
import time
from pathlib import Path
import numpy as np


def sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -40.0, 40.0)))


def export_catboost_scob(cb_model, feature_dim: int, out_path: Path):
    """Export a numeric-feature CatBoost model to compact binary `.scob` matching `src/ml/oblivious.rs`."""
    tmp_json = out_path.with_suffix(".cb.tmp.json")
    cb_model.save_model(str(tmp_json), format="json")
    data = json.loads(tmp_json.read_text())
    tmp_json.unlink(missing_ok=True)

    sb = data.get("scale_and_bias", [1.0, 0.0])
    scale = float(sb[0])
    bias = float(sb[1][0] if isinstance(sb[1], list) else sb[1])
    trees = data.get("oblivious_trees", [])

    depths = []
    split_features = []
    split_borders = []
    leaves = []
    for t in trees:
        splits = t.get("splits", [])
        d = len(splits)
        if d == 0 or d > 10:
            raise ValueError(f"Unsupported CatBoost oblivious tree depth {d}")
        depths.append(d)
        for sp in splits:
            if "float_feature_index" not in sp:
                raise ValueError(f"Expected numeric float split in CatBoost JSON, got {sp}")
            split_features.append(int(sp["float_feature_index"]))
            split_borders.append(float(sp["border"]))
        lvs = t["leaf_values"]
        if len(lvs) != (1 << d):
            raise ValueError(f"Expected {1 << d} leaves, got {len(lvs)}")
        leaves.extend(float(v) for v in lvs)

    buf = bytearray(b"SCOB\x01\x00\x00\x00")
    buf += struct.pack("<IffIII", feature_dim, scale, bias, len(depths), len(split_features), len(leaves))
    buf += bytes(depths)
    for f in split_features:
        buf += struct.pack("<H", f)
    for b in split_borders:
        buf += struct.pack("<f", b)
    for v in leaves:
        buf += struct.pack("<f", v)
    out_path.write_bytes(bytes(buf))
    return len(depths), len(buf)


def parse_pdf_float(val: str) -> float:
    s = (val or "").strip()
    if not s or s.lower() == "nan":
        return -1.0
    if s.lower() == "yes":
        return 1.0
    if s.lower() == "no":
        return 0.0
    if s.lower() == "unclear":
        return 0.5
    # Strip trailing parenthetical annotations like `1(1)` used by pdfid
    if "(" in s:
        s = s.split("(", 1)[0].strip()
    try:
        return float(s)
    except ValueError:
        return -1.0


def parse_pdf_header(val: str) -> float:
    s = (val or "").strip()
    if "%PDF-" in s:
        idx = s.find("%PDF-") + 5
        sub = s[idx : idx + 3]
        try:
            return float(sub)
        except ValueError:
            return -1.0
    return -1.0


def train_pdf_struct(csv_path: Path, out_dir: Path, threads: int = 16):
    import lightgbm as lgb
    from catboost import CatBoostClassifier
    from sklearn.metrics import average_precision_score, roc_auc_score
    from sklearn.model_selection import train_test_split

    t0 = time.time()
    cols = [
        "pdfsize", "metadata size", "pages", "xref Length", "title characters",
        "isEncrypted", "embedded files", "images", "text", "header",
        "obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref",
        "pageno", "encrypt", "ObjStm", "JS", "Javascript", "AA", "OpenAction",
        "Acroform", "JBIG2Decode", "RichMedia", "launch", "EmbeddedFile", "XFA", "Colors",
    ]
    assert len(cols) == 31

    X_rows, y_rows = [], []
    with csv_path.open(newline="", encoding="utf-8", errors="ignore") as f:
        for row in csv.DictReader(f):
            cls = (row.get("Class") or "").strip().lower()
            if cls not in ("malicious", "benign"):
                continue
            vec = []
            for c in cols:
                if c == "header":
                    vec.append(parse_pdf_header(row.get(c, "")))
                else:
                    vec.append(parse_pdf_float(row.get(c, "")))
            X_rows.append(vec)
            y_rows.append(1 if cls == "malicious" else 0)

    X = np.array(X_rows, dtype=np.float32)
    y = np.array(y_rows, dtype=np.int32)
    print(f"[pdf_struct] loaded {X.shape} ({y.sum()} mal, {(y==0).sum()} ben)", flush=True)

    X_tv, X_te, y_tv, y_te = train_test_split(X, y, test_size=0.15, stratify=y, random_state=42)
    X_tr, X_va, y_tr, y_va = train_test_split(X_tv, y_tv, test_size=0.15, stratify=y_tv, random_state=42)

    dtr = lgb.Dataset(X_tr, label=y_tr, params={"feature_pre_filter": False}, free_raw_data=False)
    dva = lgb.Dataset(X_va, label=y_va, reference=dtr, params={"feature_pre_filter": False}, free_raw_data=False)

    # Monotone constraints: unambiguous exploit indicators (JS, JavaScript, AA, OpenAction, JBIG2, RichMedia, Launch, EmbeddedFile, XFA)
    mono = [0] * 31
    for idx in (20, 21, 22, 23, 25, 26, 27, 28, 29):
        mono[idx] = 1

    p1 = {
        "objective": "binary", "metric": "binary_logloss", "learning_rate": 0.04,
        "num_leaves": 48, "min_data_in_leaf": 20, "feature_fraction": 0.8,
        "bagging_fraction": 0.85, "bagging_freq": 1, "lambda_l2": 3.0,
        "monotone_constraints": mono, "num_threads": threads, "seed": 42, "verbose": -1,
    }
    p2 = {
        "objective": "binary", "metric": "binary_logloss", "extra_trees": True, "learning_rate": 0.04,
        "num_leaves": 64, "min_data_in_leaf": 15, "feature_fraction": 0.75,
        "bagging_fraction": 0.85, "bagging_freq": 1, "lambda_l2": 2.0,
        "num_threads": threads, "seed": 1337, "verbose": -1,
    }
    m1 = lgb.train(p1, dtr, num_boost_round=500, valid_sets=[dva], callbacks=[lgb.early_stopping(50, verbose=False)])
    m2 = lgb.train(p2, dtr, num_boost_round=500, valid_sets=[dva], callbacks=[lgb.early_stopping(50, verbose=False)])
    r1 = max(120, m1.best_iteration)
    r2 = max(120, m2.best_iteration)

    cb = CatBoostClassifier(
        iterations=600, depth=6, learning_rate=0.05, l2_leaf_reg=4.0,
        loss_function="Logloss", random_seed=42, thread_count=threads, verbose=False,
    )
    cb.fit(X_tr, y_tr, eval_set=(X_va, y_va), early_stopping_rounds=60, verbose=False)
    cb_it = max(150, cb.get_best_iteration() + 1)

    # Evaluate fused blend on held-out test set
    va_lgb = 0.5 * m1.predict(X_va, raw_score=True, num_iteration=r1) + 0.5 * m2.predict(X_va, raw_score=True, num_iteration=r2)
    va_cb = cb.predict(X_va, prediction_type="RawFormulaVal")
    va_p = sigmoid(0.65 * va_lgb + 0.35 * va_cb)
    va_ben = va_p[y_va == 0]
    thr_rep = float(np.clip(np.quantile(va_ben, 0.99), 0.55, 0.85))
    thr_alt = float(np.clip(np.quantile(va_ben, 0.998), 0.85, 0.98))

    # Refit on train+val (zero test leakage)
    dfull = lgb.Dataset(X_tv, label=y_tv, params={"feature_pre_filter": False}, free_raw_data=False)
    f1 = lgb.train(p1, dfull, num_boost_round=int(round(r1 * 1.1)))
    f2 = lgb.train(p2, dfull, num_boost_round=int(round(r2 * 1.1)))
    cb_f = CatBoostClassifier(
        iterations=int(round(cb_it * 1.1)), depth=6, learning_rate=0.05, l2_leaf_reg=4.0,
        loss_function="Logloss", random_seed=42, thread_count=threads, verbose=False,
    )
    cb_f.fit(X_tv, y_tv, verbose=False)

    models_dir = out_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    f1.save_model(str(models_dir / "scour_v3_pdf_struct_m1.model"))
    f2.save_model(str(models_dir / "scour_v3_pdf_struct_m2.model"))
    cb_trees, cb_bytes = export_catboost_scob(cb_f, 31, models_dir / "scour_v3_pdf_struct.scob")

    te_lgb = 0.5 * f1.predict(X_te, raw_score=True) + 0.5 * f2.predict(X_te, raw_score=True)
    te_cb = cb_f.predict(X_te, prediction_type="RawFormulaVal")
    te_p = sigmoid(0.65 * te_lgb + 0.35 * te_cb)
    auc = float(roc_auc_score(y_te, te_p))
    ap = float(average_precision_score(y_te, te_p))
    t01 = float(np.quantile(te_p[y_te == 0], 0.999))
    tpr01 = float((te_p[y_te == 1] >= t01).mean())
    t10 = float(np.quantile(te_p[y_te == 0], 0.99))
    tpr10 = float((te_p[y_te == 1] >= t10).mean())

    rep = {
        "kind": "pdf_struct",
        "feature_dim": 31,
        "train_rows": int(len(y_tv)),
        "test_rows": int(len(y_te)),
        "roc_auc": auc,
        "pr_auc": ap,
        "tpr_fpr_0_1": tpr01,
        "tpr_fpr_1_0": tpr10,
        "threshold_report": round(thr_rep, 4),
        "threshold_alert": round(thr_alt, 4),
        "cb_trees": cb_trees,
        "cb_bytes": cb_bytes,
        "elapsed_s": round(time.time() - t0, 1),
    }
    (out_dir / "bench_pdf_struct.json").write_text(json.dumps(rep, indent=2))
    print(f"=== [PDF_STRUCT] ROC-AUC={auc:.5f} PR-AUC={ap:.5f} TPR@0.1%={tpr01*100:.2f}% TPR@1%={tpr10*100:.2f}% ({rep['elapsed_s']}s) ===", flush=True)


def train_apk_struct(parquet_path: Path, labels_path: Path, feat_csv: Path, out_dir: Path, threads: int = 16):
    import lightgbm as lgb
    import pandas as pd
    from catboost import CatBoostClassifier
    from sklearn.metrics import average_precision_score, roc_auc_score
    from sklearn.model_selection import train_test_split

    t0 = time.time()
    all_feats = [l.strip() for l in feat_csv.read_text().splitlines() if l.strip()][1:]
    # CRITICAL: Match `src/ml/apk_struct.rs` exact column layout:
    #   indices 0..166  = all Permission::* tokens in original order
    #   indices 166..416 = all Intent::* tokens in original order
    perm_cols = [c for c in all_feats if c.startswith("Permission::")]
    intent_cols = [c for c in all_feats if c.startswith("Intent::")]
    keep_cols = perm_cols + intent_cols
    assert len(perm_cols) == 166 and len(intent_cols) == 250 and len(keep_cols) == 416, (
        f"Expected 166 Permissions + 250 Intents, got {len(perm_cols)} + {len(intent_cols)}"
    )

    print(f"[apk_struct] loading 416 manifest columns from {parquet_path}...", flush=True)
    df = pd.read_parquet(parquet_path, columns=keep_cols)
    X = df.to_numpy(dtype=np.float32)
    del df

    lbl_df = pd.read_csv(labels_path)
    cols_lower = {c.lower(): c for c in lbl_df.columns}
    if "class" in cols_lower:
        y = lbl_df[cols_lower["class"]].to_numpy(dtype=np.int32)
    elif "vt_detection" in cols_lower:
        vt = lbl_df[cols_lower["vt_detection"]].fillna(0).to_numpy()
        mask = (vt == 0) | (vt >= 4)
        X = X[mask]
        y = (vt[mask] >= 4).astype(np.int32)
    else:
        raise ValueError(f"Unrecognized label columns in {labels_path}: {list(lbl_df.columns)}")

    print(f"[apk_struct] dataset: {X.shape} ({y.sum()} mal, {(y==0).sum()} ben)", flush=True)
    X_tv, X_te, y_tv, y_te = train_test_split(X, y, test_size=0.12, stratify=y, random_state=42)
    X_tr, X_va, y_tr, y_va = train_test_split(X_tv, y_tv, test_size=0.12, stratify=y_tv, random_state=42)

    dtr = lgb.Dataset(X_tr, label=y_tr, params={"feature_pre_filter": False}, free_raw_data=False)
    dva = lgb.Dataset(X_va, label=y_va, reference=dtr, params={"feature_pre_filter": False}, free_raw_data=False)

    p1 = {
        "objective": "binary", "metric": "binary_logloss", "learning_rate": 0.05,
        "num_leaves": 64, "min_data_in_leaf": 40, "feature_fraction": 0.75,
        "bagging_fraction": 0.85, "bagging_freq": 1, "lambda_l2": 3.0,
        "num_threads": threads, "seed": 42, "verbose": -1,
    }
    p2 = {
        "objective": "binary", "metric": "binary_logloss", "learning_rate": 0.04,
        "num_leaves": 127, "min_data_in_leaf": 30, "feature_fraction": 0.60,
        "bagging_fraction": 0.80, "bagging_freq": 1, "lambda_l2": 4.0,
        "num_threads": threads, "seed": 1337, "verbose": -1,
    }
    m1 = lgb.train(p1, dtr, num_boost_round=600, valid_sets=[dva], callbacks=[lgb.early_stopping(60, verbose=False)])
    m2 = lgb.train(p2, dtr, num_boost_round=600, valid_sets=[dva], callbacks=[lgb.early_stopping(60, verbose=False)])
    r1 = max(200, m1.best_iteration)
    r2 = max(200, m2.best_iteration)

    cb = CatBoostClassifier(
        iterations=700, depth=7, learning_rate=0.06, l2_leaf_reg=5.0,
        loss_function="Logloss", random_seed=42, thread_count=threads, verbose=False,
    )
    cb.fit(X_tr, y_tr, eval_set=(X_va, y_va), early_stopping_rounds=60, verbose=False)
    cb_it = max(200, cb.get_best_iteration() + 1)

    va_lgb = 0.5 * m1.predict(X_va, raw_score=True, num_iteration=r1) + 0.5 * m2.predict(X_va, raw_score=True, num_iteration=r2)
    va_cb = cb.predict(X_va, prediction_type="RawFormulaVal")
    va_p = sigmoid(0.65 * va_lgb + 0.35 * va_cb)
    va_ben = va_p[y_va == 0]
    thr_rep = float(np.clip(np.quantile(va_ben, 0.995), 0.55, 0.90))
    thr_alt = float(np.clip(np.quantile(va_ben, 0.9995), 0.90, 0.995))

    dfull = lgb.Dataset(X_tv, label=y_tv, params={"feature_pre_filter": False}, free_raw_data=False)
    f1 = lgb.train(p1, dfull, num_boost_round=int(round(r1 * 1.1)))
    f2 = lgb.train(p2, dfull, num_boost_round=int(round(r2 * 1.1)))
    cb_f = CatBoostClassifier(
        iterations=int(round(cb_it * 1.1)), depth=7, learning_rate=0.06, l2_leaf_reg=5.0,
        loss_function="Logloss", random_seed=42, thread_count=threads, verbose=False,
    )
    cb_f.fit(X_tv, y_tv, verbose=False)

    models_dir = out_dir / "models"
    models_dir.mkdir(parents=True, exist_ok=True)
    f1.save_model(str(models_dir / "scour_v3_apk_struct_m1.model"))
    f2.save_model(str(models_dir / "scour_v3_apk_struct_m2.model"))
    cb_trees, cb_bytes = export_catboost_scob(cb_f, 416, models_dir / "scour_v3_apk_struct.scob")

    te_lgb = 0.5 * f1.predict(X_te, raw_score=True) + 0.5 * f2.predict(X_te, raw_score=True)
    te_cb = cb_f.predict(X_te, prediction_type="RawFormulaVal")
    te_p = sigmoid(0.65 * te_lgb + 0.35 * te_cb)
    auc = float(roc_auc_score(y_te, te_p))
    ap = float(average_precision_score(y_te, te_p))
    t01 = float(np.quantile(te_p[y_te == 0], 0.999))
    tpr01 = float((te_p[y_te == 1] >= t01).mean())
    t10 = float(np.quantile(te_p[y_te == 0], 0.99))
    tpr10 = float((te_p[y_te == 1] >= t10).mean())

    rep = {
        "kind": "apk_struct",
        "feature_dim": 416,
        "train_rows": int(len(y_tv)),
        "test_rows": int(len(y_te)),
        "roc_auc": auc,
        "pr_auc": ap,
        "tpr_fpr_0_1": tpr01,
        "tpr_fpr_1_0": tpr10,
        "threshold_report": round(thr_rep, 4),
        "threshold_alert": round(thr_alt, 4),
        "cb_trees": cb_trees,
        "cb_bytes": cb_bytes,
        "elapsed_s": round(time.time() - t0, 1),
    }
    (out_dir / "bench_apk_struct.json").write_text(json.dumps(rep, indent=2))
    print(f"=== [APK_STRUCT] ROC-AUC={auc:.5f} PR-AUC={ap:.5f} TPR@0.1%={tpr01*100:.2f}% TPR@1%={tpr10*100:.2f}% ({rep['elapsed_s']}s) ===", flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pdf-csv", default="")
    ap.add_argument("--apk-parquet", default="")
    ap.add_argument("--apk-labels", default="")
    ap.add_argument("--apk-features", default="")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--threads", type=int, default=18)
    args = ap.parse_args()
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if args.pdf_csv:
        train_pdf_struct(Path(args.pdf_csv), out, threads=args.threads)
    if args.apk_parquet:
        train_apk_struct(Path(args.apk_parquet), Path(args.apk_labels), Path(args.apk_features), out, threads=args.threads)


if __name__ == "__main__":
    main()
