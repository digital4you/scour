#!/usr/bin/env python3
"""
Scour-ML v3 Multi-Distro Clean Linux ELF Bank Collector (Apache-2.0)

Runs inside an isolated training container to harvest thousands of diverse, legitimate
Linux ELF binaries (C/C++, Go static binaries, Rust binaries, Alpine musl binaries,
shared libraries) from official Debian/Ubuntu + Alpine repositories, extracting
728-dim Scour-ML v2/v3 features via `scour ml-score --dump-features --v2`.

Crucially, the host desktop's `/usr/bin` and `/usr/sbin` are NEVER touched during
collection so real-world host FP verification stays 100% strictly held-out!
"""

import argparse
import hashlib
import json
import os
import subprocess
import tarfile
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import numpy as np


def collect_elfs_from_dirs(dirs: list[Path], max_files: int = 8000) -> list[Path]:
    seen_hash = set()
    found = []
    for root in dirs:
        if not root.exists():
            continue
        for p in root.rglob("*"):
            if len(found) >= max_files:
                return found
            if not p.is_file() or p.is_symlink():
                continue
            try:
                sz = p.stat().st_size
                if sz < 512 or sz > (24 << 20):
                    continue
                with p.open("rb") as f:
                    head = f.read(4096)
                if not head.startswith(b"\x7fELF"):
                    continue
                h = hashlib.blake2b(head + sz.to_bytes(8, "little"), digest_size=12).digest()
                if h in seen_hash:
                    continue
                seen_hash.add(h)
                found.append(p)
            except OSError:
                continue
    return found


def fetch_alpine_apks(dest: Path, limit: int = 120):
    """Download and extract a curated spread of official Alpine Linux (musl, Go, Rust, C) packages."""
    base = "https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64"
    comm = "https://dl-cdn.alpinelinux.org/alpine/v3.21/community/x86_64"
    total_extracted = 0
    for url_base, prefixes, repo_limit in [
        (base, ("busybox-", "musl-", "curl-", "git-", "openssl-", "openssh-", "python3-", "binutils-", "gcc-", "sqlite-", "libcrypto", "libssl", "zlib-", "zstd-", "tar-", "gzip-", "jq-", "tmux-", "vim-", "nginx-", "haproxy-", "bind-"), limit // 2),
        (comm, ("go-", "docker-cli-", "containerd-", "runc-", "kubectl-", "caddy-", "ripgrep-", "fd-", "bat-", "hugo-", "prometheus-", "grafana-", "fzf-", "age-", "rust-", "cargo-", "helm-", "traefik-", "coredns-", "etcd-", "gh-", "git-lfs-", "starship-", "zoxide-", "eza-", "hyperfine-", "podman-", "buildah-", "skopeo-", "tailscale-", "wireguard-"), limit),
    ]:
        try:
            idx_path = dest / "APKINDEX.tar.gz"
            urllib.request.urlretrieve(f"{url_base}/APKINDEX.tar.gz", idx_path)
            with tarfile.open(idx_path, "r:gz") as tf:
                f = tf.extractfile("APKINDEX")
                text = f.read().decode("utf-8", errors="ignore") if f else ""
        except Exception as e:
            print(f"[clean-bank] warn fetching {url_base}: {e}", flush=True)
            continue

        pkgs = []
        cur_p, cur_v = None, None
        for line in text.splitlines():
            if line.startswith("P:"):
                cur_p = line[2:].strip()
            elif line.startswith("V:"):
                cur_v = line[2:].strip()
            elif not line.strip():
                if cur_p and cur_v:
                    fname = f"{cur_p}-{cur_v}.apk"
                    if any(fname.startswith(px) for px in prefixes) and not cur_p.endswith(("-doc", "-dev", "-lang")):
                        pkgs.append((url_base, fname))
                cur_p, cur_v = None, None

        repo_done = 0
        for url_base2, fname in pkgs:
            if repo_done >= repo_limit:
                break
            apk_p = dest / fname
            try:
                urllib.request.urlretrieve(f"{url_base2}/{fname}", apk_p)
                sub = dest / f"ext_{total_extracted}"
                sub.mkdir(exist_ok=True)
                with tarfile.open(apk_p, "r:gz") as tf:
                    for m in tf.getmembers():
                        if m.isfile() and m.size >= 512 and m.size <= (24 << 20):
                            tf.extract(m, sub, filter="data")
                apk_p.unlink(missing_ok=True)
                repo_done += 1
                total_extracted += 1
            except Exception:
                apk_p.unlink(missing_ok=True)
        print(f"[clean-bank]   {url_base}: extracted {repo_done} packages (matched {len(pkgs)})", flush=True)
    print(f"[clean-bank] extracted {total_extracted} total Alpine musl/Go/Rust packages", flush=True)


def extract_features_parallel(scour_bin: Path, paths: list[Path], workers: int = 12) -> np.ndarray:
    chunks = [paths[i : i + 64] for i in range(0, len(paths), 64)]

    def run_chunk(ch):
        res = subprocess.run(
            [str(scour_bin), "ml-score", "--dump-features", "--v2", *[str(p) for p in ch]],
            capture_output=True, text=True,
        )
        rows = []
        for line in res.stdout.splitlines():
            s = line.strip()
            if s.startswith("["):
                arr = np.array(json.loads(s), dtype=np.float32)
                if arr.shape[0] == 728:
                    rows.append(arr)
        return rows

    all_rows = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for batch in ex.map(run_chunk, chunks):
            all_rows.extend(batch)
    return np.vstack(all_rows) if all_rows else np.zeros((0, 728), dtype=np.float32)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scour-bin", required=True)
    ap.add_argument("--out-npy", required=True)
    ap.add_argument("--max-files", type=int, default=6000)
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--alpine", action="store_true")
    args = ap.parse_args()

    dirs = [Path("/usr/lib"), Path("/lib"), Path("/usr/local")]
    with tempfile.TemporaryDirectory() as td:
        if args.alpine:
            fetch_alpine_apks(Path(td), limit=160)
            dirs.append(Path(td))
        elfs = collect_elfs_from_dirs(dirs, max_files=args.max_files)
        print(f"[clean-bank] collected {len(elfs)} unique multi-distro clean ELFs; featurizing...", flush=True)
        X = extract_features_parallel(Path(args.scour_bin), elfs, workers=args.workers)
        np.save(args.out_npy, X)
        print(f"[clean-bank] saved {X.shape} -> {args.out_npy}", flush=True)


if __name__ == "__main__":
    main()
