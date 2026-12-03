#!/usr/bin/env bash
set -euo pipefail
repo=$(git rev-parse --show-toplevel)
study=$(realpath "${1:?supply a fresh scratch directory}")
evidence="$repo/bench/footprint"
parent=421936fa9afaa7150883017018dea43842330818
mkdir "$study/base" "$study/candidate" "$study/diffs"
git -C "$repo" archive "$parent" Cargo.toml Cargo.lock src | tar -x -C "$study/base"
tar -xzf "$evidence/source-diffs.tar.gz" -C "$study/diffs"
(cd "$study/base" && git apply --no-index "$study/diffs/baseline.patch")
cp -a "$study/base/." "$study/candidate/"
(cd "$study/candidate" && git apply --no-index "$study/diffs/candidate.patch")
for src in base candidate; do
    label=before
    if [[ $src == candidate ]]; then label=after; fi
    release="$study/$src/target/release"
    cargo build --manifest-path "$study/$src/Cargo.toml" --target-dir "$study/$src/target" \
        --locked --release --no-default-features --bin scour --message-format=json > "$study/$src/artifacts.jsonl"
    cp "$release/scour" "$study/$label"
    image_rlib=$(python3 -c '
import json, sys
for line in open(sys.argv[1]):
    item = json.loads(line)
    if item.get("target", {}).get("name") == "image":
        print(next(f for f in item["filenames"] if f.endswith(".rlib")))
' "$study/$src/artifacts.jsonl")
    cp "$evidence/hash_probe.rs" "$study/$src/"
    rustc --edition=2024 -Awarnings -C opt-level=3 -C panic=abort -L "dependency=$release/deps" \
        --extern "image=$image_rlib" "$study/$src/hash_probe.rs" -o "$study/hash-$label"
done
