#!/bin/bash -eu

cd "$SRC/scour"
cargo fuzz build -O

for bin in fuzz_scanner fuzz_parsers fuzz_http fuzz_sigs fuzz_archives fuzz_rar \
           fuzz_upx fuzz_nsis fuzz_pdf fuzz_ole2 fuzz_mime fuzz_docs fuzz_img \
           fuzz_agent_db fuzz_dmg_hfs fuzz_chm_lzh fuzz_heur fuzz_url fuzz_sim \
           fuzz_scripts fuzz_ar_rpm_lz4; do
  cp "fuzz/target/x86_64-unknown-linux-gnu/release/$bin" "$OUT/"
done

# Attach format dictionaries automatically consumed by libFuzzer / ClusterFuzzLite / OSS-Fuzz
for bin in fuzz_archives fuzz_dmg_hfs fuzz_chm_lzh fuzz_ar_rpm_lz4 fuzz_rar fuzz_upx fuzz_nsis fuzz_scanner; do
  cp fuzz/dicts/archives.dict "$OUT/${bin}.dict"
done
for bin in fuzz_scripts fuzz_heur fuzz_docs; do
  cp fuzz/dicts/scripts.dict "$OUT/${bin}.dict"
done
cp fuzz/dicts/yara.dict "$OUT/fuzz_sigs.dict"
for bin in fuzz_url fuzz_sim fuzz_agent_db; do
  cp fuzz/dicts/url.dict "$OUT/${bin}.dict"
done
