#!/bin/bash -eu

cd "$SRC/scour"
cargo fuzz build -O

for bin in fuzz_scanner fuzz_http fuzz_sigs fuzz_archives fuzz_rar \
           fuzz_upx fuzz_nsis fuzz_pdf fuzz_ole2 fuzz_mime fuzz_docs fuzz_img; do
  cp "fuzz/target/x86_64-unknown-linux-gnu/release/$bin" "$OUT/"
done
