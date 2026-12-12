#!/usr/bin/env python3
"""
Scour-ML v2 Pure-Rust Compiled Bundle (.scml) Verification & Host Benchmark (Apache-2.0)

Verifies:
  1. Bit-faithful Python LightGBM (3-model logit average) <-> Pure-Rust `.scml` score parity (< 1e-5)
  2. Strictly held-out real Ubuntu /usr/bin + /usr/sbin ELF false-positive rate & latency
  3. Strictly held-out real Ubuntu /usr/bin + /usr/sbin Script false-positive rate & latency
  4. Head-to-head comparison against stock EMBER2024 v1 `.scml` on the exact same live host corpus
"""

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path
import numpy as np


def sigmoid(x: float) -> float:
    return float(1.0 / (1.0 + np.exp(-np.clip(x, -40.0, 40.0))))


def collect_elfs(dirs, max_size=32 << 20):
    paths = []
    for d in dirs:
        dp = Path(d)
        if not dp.is_dir():
            continue
        for p in sorted(dp.iterdir()):
            if not p.is_file() or p.is_symlink():
                continue
            try:
                sz = p.stat().st_size
                if sz < 256 or sz > max_size:
                    continue
                with p.open("rb") as f:
                    if f.read(4) == b"\x7fELF":
                        paths.append(str(p))
            except OSError:
                continue
    return paths


def collect_scripts(dirs, max_size=1 << 20):
    paths = []
    for d in dirs:
        dp = Path(d)
        if not dp.is_dir():
            continue
        for p in sorted(dp.iterdir()):
            if not p.is_file() or p.is_symlink():
                continue
            try:
                sz = p.stat().st_size
                if sz < 64 or sz > max_size:
                    continue
                with p.open("rb") as f:
                    head = f.read(512)
                if head.startswith(b"#!") and b"\x00" not in head:
                    paths.append(str(p))
            except OSError:
                continue
    return paths


def score_batch(scour_bin: Path, scml_path: Path | None, paths: list[str], batch_size: int = 128):
    rows = []
    t0 = time.perf_counter()
    for i in range(0, len(paths), batch_size):
        chunk = paths[i : i + batch_size]
        cmd = [str(scour_bin), "ml-score", "--json"]
        if scml_path is not None:
            cmd += ["--ml-db", str(scml_path)]
        cmd += chunk
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        for line in res.stdout.splitlines():
            line = line.strip()
            if line.startswith("{"):
                rows.append(json.loads(line))
    wall_s = time.perf_counter() - t0
    return rows, wall_s


def verify_parity(scour_bin: Path, scml_path: Path, models_dir: Path):
    import lightgbm as lgb

    samples = []
    for p in ("/usr/bin/ls", "/usr/bin/python3", "/usr/bin/git", "/usr/bin/curl"):
        if Path(p).is_file():
            samples.append(("elf", p))
    # Also find a real Windows PE DLL if present on host (e.g., mingw/wine)
    for cand in (
        "/usr/x86_64-w64-mingw32/lib/libwinpthread-1.dll",
        "/usr/lib/gcc/x86_64-w64-mingw32/13-win32/libgcc_s_seh-1.dll",
    ):
        if Path(cand).is_file():
            samples.append(("win64", cand))
            break

    max_diff = 0.0
    checked = 0
    for kind, path in samples:
        m_paths = [models_dir / f"scour_v2_{kind}_m{i}.model" for i in (1, 2, 3)]
        if not all(mp.is_file() for mp in m_paths):
            continue
        feat_out = subprocess.run(
            [str(scour_bin), "ml-score", "--dump-features", "--v2", path],
            capture_output=True, text=True, check=True,
        ).stdout
        vec = None
        for line in feat_out.splitlines():
            if line.strip().startswith("["):
                vec = np.array(json.loads(line), dtype=np.float32).reshape(1, -1)
                break
        if vec is None:
            continue
        logits = []
        for mp in m_paths:
            b = lgb.Booster(model_file=str(mp))
            logits.append(float(b.predict(vec, raw_score=True)[0]))
        py_prob = sigmoid(sum(logits) / len(logits))

        rs_env = os.environ.copy()
        rs_env["SCOUR_ML_EXACT"] = "1"
        rs_out = subprocess.run(
            [str(scour_bin), "ml-score", "--ml-db", str(scml_path), "--json", path],
            capture_output=True, text=True, check=True, env=rs_env,
        ).stdout
        rs_prob = None
        for line in rs_out.splitlines():
            if line.strip().startswith("{"):
                obj = json.loads(line)
                if obj.get("ml"):
                    rs_prob = float(obj["ml"]["score"])
                break
        if rs_prob is None:
            continue
        diff = abs(py_prob - rs_prob)
        max_diff = max(max_diff, diff)
        checked += 1
        print(f"  [parity] {kind:6s} {Path(path).name:22s}: py={py_prob:.6f}  rust={rs_prob:.6f}  |Δ|={diff:.2e}")
    return {"checked": checked, "max_abs_diff": max_diff}


def summarize_scores(rows, wall_s: float):
    scored = [r["ml"] for r in rows if r.get("ml")]
    scores = np.array([m["score"] for m in scored], dtype=np.float64)
    us = np.array([m["elapsed_us"] for m in scored], dtype=np.float64)
    sus = sum(1 for m in scored if m["suspicious"])
    mal = sum(1 for m in scored if m["malicious"])
    top5 = sorted(
        [(r["path"], r["ml"]["score"], r["ml"]["model"]) for r in rows if r.get("ml")],
        key=lambda x: -x[1],
    )[:5]
    return {
        "count": len(scored),
        "suspicious_fp": sus,
        "malicious_fp": mal,
        "fpr_alert_pct": round(100.0 * mal / max(1, len(scored)), 4),
        "fpr_report_pct": round(100.0 * sus / max(1, len(scored)), 4),
        "p50_score": round(float(np.quantile(scores, 0.50)), 5) if len(scores) else 0.0,
        "p95_score": round(float(np.quantile(scores, 0.95)), 5) if len(scores) else 0.0,
        "p99_score": round(float(np.quantile(scores, 0.99)), 5) if len(scores) else 0.0,
        "max_score": round(float(scores.max()), 5) if len(scores) else 0.0,
        "p50_us": round(float(np.quantile(us, 0.50)), 1) if len(us) else 0.0,
        "p95_us": round(float(np.quantile(us, 0.95)), 1) if len(us) else 0.0,
        "wall_s": round(wall_s, 2),
        "files_per_sec": round(len(scored) / max(wall_s, 1e-6), 1),
        "top5": top5,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scour-bin", required=True)
    ap.add_argument("--v2-scml", required=True)
    ap.add_argument("--v1-scml", default="")
    ap.add_argument("--models-dir", default="")
    ap.add_argument("--out-json", default="")
    args = ap.parse_args()

    scour_bin = Path(args.scour_bin)
    v2_scml = Path(args.v2_scml)
    report = {"v2_scml_bytes": v2_scml.stat().st_size}

    if args.models_dir:
        print("=== 1. Python <-> Pure-Rust `.scml` Parity Verification ===")
        report["parity"] = verify_parity(scour_bin, v2_scml, Path(args.models_dir))

    print("\n=== 2. Strictly Held-Out Ubuntu /usr/bin + /usr/sbin ELF Benchmark ===")
    elfs = collect_elfs(["/usr/bin", "/usr/sbin"])
    print(f"Found {len(elfs)} real clean ELF executables in /usr/bin + /usr/sbin")
    v2_rows, v2_wall = score_batch(scour_bin, v2_scml, elfs)
    report["host_elf_v2"] = summarize_scores(v2_rows, v2_wall)
    print("  Scour-ML v2 :", json.dumps({k: v for k, v in report["host_elf_v2"].items() if k != "top5"}))

    if args.v1_scml and Path(args.v1_scml).is_file():
        report["v1_scml_bytes"] = Path(args.v1_scml).stat().st_size
        v1_rows, v1_wall = score_batch(scour_bin, Path(args.v1_scml), elfs)
        report["host_elf_v1"] = summarize_scores(v1_rows, v1_wall)
        print("  EMBER2024 v1:", json.dumps({k: v for k, v in report["host_elf_v1"].items() if k != "top5"}))

    print("\n=== 3. Strictly Held-Out Ubuntu /usr/bin + /usr/sbin Script Benchmark ===")
    scripts = collect_scripts(["/usr/bin", "/usr/sbin"])
    print(f"Found {len(scripts)} real clean scripts in /usr/bin + /usr/sbin")
    sc_rows, sc_wall = score_batch(scour_bin, v2_scml, scripts)
    report["host_script_v2"] = summarize_scores(sc_rows, sc_wall)
    print("  Scour-Script v2:", json.dumps({k: v for k, v in report["host_script_v2"].items() if k != "top5"}))

    if args.out_json:
        Path(args.out_json).write_text(json.dumps(report, indent=2))
        print(f"\nSaved host benchmark report to {args.out_json}")


if __name__ == "__main__":
    main()
