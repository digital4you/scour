# scour

[![CI](https://github.com/digital4you/scour/actions/workflows/ci.yml/badge.svg)](https://github.com/digital4you/scour/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](Cargo.toml)

A fast, low-memory, Landlock-sandboxed **file-upload security & malware scanning API** written in pure Rust.

`scour` compiles ClamAV® signature databases, YARA rules, and threat-intel hash feeds into a single read-only memory-mapped database (`.scdb`), then serves a rich JSON **HTTP/1.1 REST API** (over TCP or an air-gapped Unix socket) — plus an optional stateless `clamd` `INSTREAM` adapter for existing mail gateways and self-hosted apps.

Idle memory stays around **6–9 MiB RSS (<1 MiB anonymous RAM)** compared to ~1 GiB for `clamd`, startup takes ~10 ms, and live database reloads happen with zero memory doubling and zero scan pause.

> *Disclaimer: `scour` is an independent open-source project compatible with ClamAV® signature databases and the stateless `INSTREAM` protocol. It is not affiliated with, endorsed by, or sponsored by Cisco Systems, Inc. or the ClamAV® project.*

## Benchmarks vs `clamd 1.5.4` (same host, same official signatures)

| Metric | `clamd 1.5.4` | `scour` |
|---|---:|---:|
| Startup / DB open | 14,928 ms | **10.5 ms (1,425× faster)** |
| Resident memory, idle | ~969 MiB (956 MiB anon) | **6.0 MiB (0.52 MiB anon, 161× less)** |
| Peak memory under load (`VmHWM`) | 998.8 MiB | **62.1 MiB (16× less)** |
| 10.9 MiB Linux binary (`clambc`), fresh | 997.7 ms | **217.8 ms (4.6× faster)** |
| 4.3 MiB Linux binary (`git`), fresh | 658.0 ms | **95.2 ms (6.9× faster)** |
| 11.1 MiB HTML tarball (`jtreport-hotspot.tar.gz`), fresh | 4,627.6 ms | **616.7 ms (7.5× faster)** |
| 165 mixed files (6.3 MiB), 1-thread / 4-thread fresh | 5.90 s / 1.80 s | **0.47 s / 0.15 s (12× faster)** |
| 165 mixed files (6.3 MiB), 4-thread cached | 0.329 s (19.0 MiB/s) | **0.035 s (176.4 MiB/s, 9.3× faster)** |
| 1,505 clean system files (72.8 MiB: ELF/HTML/TXT/PDF/PNG/Py/tar.gz) | – | **1.48 s (48.8 MiB/s, 0 FPs)** |
| Apache Tika 367 real Office docs (56.9 MiB) | 122.7 s (2 timeouts) | **2.77 s (44× faster, 0 FPs)** |
| CPython 65 real `.eml` emails | 2.35 s | **0.05 s (0 FPs)** |
| Official `clamav_hdb_scanfiles` unpacker suite (89 files) | 65 / 89 (555 ms) | **66 / 89 (9.8 ms, 56× faster; +18 RAR/MIME `clamd` missed)** |
| Differential parity (1,334 real-sig samples vs `clamd 1.5.4`) | 1,257 confirmed | **1,257 / 1,257 (100.00%)** in 0.26 s |
| Official signatures loaded | 100% | **99.9998%** (+133 `.cdb` rules; only 8 body/LDB rules skipped out of 3.63M) |
| Compile time / peak RAM (`VmHWM`) | – | **19.0 s / 573 MB** |
| Concurrent soak (HTTP + compat + 5 live reloads) | – | **27,066 scans in 12.0 s (2,249 req/s, 0 errors)** |
| Live MalwareBazaar eval (93 real malware samples, 56.5 MiB) | 14 / 93 (107.6 s, 963 MiB) | **14 / 14 sig parity + 21 policy alerts = 35 / 93 (9.5 s, 8.4 MiB)** |
| Distributed `libFuzzer` + ASan (`overflow-checks=true`, 12 targets) | – | **~746M execs / 48 CPU-hours, 39,856 edges, 0 unresolved crashes** |

## Features

### HTTP/1.1 API (TCP & Air-Gapped Unix Socket)
Full OpenAPI 3.1 specification: [`docs/openapi.yaml`](docs/openapi.yaml).
- `POST /scan` — accepts `multipart/form-data` uploads or raw binary bodies (including chunked transfer & `100-continue`). Returns structured JSON:
  - `clean`, `verdict`, `matches[]`, `detected_type`, `declared_mime`, `mime_mismatch`, `size`, `blake3`, `cached`, `scan_ms`, `entropy`
  - `signals`: `macros`, `pdf_js`, `svg_script`, `encrypted`, `polyglot`, `external_rels`, `suspicious_lnk`, `signed` (PE Authenticode), `archive_entries`
  - Per-request policy query overrides: `?allmatch=1`, `?policy=strict`, `?alert_macros=1`, `?alert_pdf_js=1`, `?alert_svg_script=1`, `?alert_polyglot=1`, `?alert_encrypted=1`, `?alert_lnk=1`, `?alert_mime_mismatch=1`
  - `POST /scan?attachment_details=1` scans all email attachments within the configured limits and adds `flagged_attachments` to the response. Each finding includes the one-based MIME part position, the supplied filename (or `null`), and the matching signatures. Detections inside attached archives or forwarded messages are attributed to the enclosing attachment. Detailed email scans bypass the result cache.
- `GET /health` — unauthenticated health/readiness probe with DB version and active Landlock sandbox status
- `GET /stats` — JSON scan, cache, and memory statistics
- `GET /metrics` — Prometheus text exposition metrics (`scour_scans_total`, `scour_infected_total`, `scour_cache_*`, `scour_rss_bytes`)
- `POST /reload` — atomic zero-downtime `.scdb` reload
- Optional bearer / `X-API-Key` authentication (constant-time comparison)

### Signature Engines & Threat Feeds
- **ClamAV® signatures:** `.hdb`/`.hsb`/`.mdb`/`.msb` hashes, `.fp`/`.sfp` allow-lists, `.ndb`/`.ldb` body & logical rules, `.cdb` container rules (133/133 official + Sanesecurity `foxhole`), PCRE subsignatures (1,201 rules: ReDoS-safe linear regex + backtrack-capped `fancy-regex`), `fuzzy_img#` perceptual image hashing, PE `.rsrc` `.idb` icon hashing (222 rules), PE `VI:` VersionInfo, `ByteCmp`, `HandlerType`, optional `--include-pua` (+14,681 rules)
- **YARA compiler frontend:** compile `.yar`/`.yara` rules directly into Scour's trigger-indexed engine
- **Threat-intel hash feeds:** import flat `.sha256`, `.md5`, `.sha1`, and MalwareBazaar `.csv` feeds

### Deep Pure-Rust Unpacking & Content Analysis (Zero C Dependencies)
- **Archives:** ZIP (Deflate, Deflate64, BZip2, split-ZIP, OOXML + external `.rels`), **RAR4 (v2/v3) & RAR5** (solid & non-solid Store + LZSS/Huffman + RAR5 Delta/E8/E8E9/ARM filters + `.cdb` + encryption detection), **7-Zip (`.7z`)**, **ISO-9660 / Joliet (`.iso`)**, **macOS XAR / `.pkg`**, **Zstd (`.zst`)**, **MS-CAB (`.cab`)**, **CPIO** (newc/CRC/odc/bin-LE/BE), **SZDD** (LZSS), **BinHex 4.0 (`.hqx`)**, gzip, bzip2, xz/LZMA, tar, plus **polyglot / SFX trailing-ZIP**
- **Executables, Shortcuts & Installers:** **UPX** (PE & ELF: NRV2B/2D/2E/LZMA + x86 unfilter + PE rebuild), **NSIS** (solid & non-solid: LZMA/Deflate/BZip2), **Windows `.lnk` Shell Links** (command/arg extraction + LOLBin detection), **embedded PE dropper** extraction, **PE Authenticode** presence signal, and **PE overlay** scanning
- **Office & MSI:** OLE2 / CFBF + MS-OVBA VBA macro decompression + `\x01Ole10Native` embedded payloads + **`.msi` embedded CAB** extraction + PowerPoint `ExOleObjStg` + RTF `\objdata` + OneNote (`.one` desktop & WebApp)
- **Email:** smuggling-hardened MIME (`multipart/*`, RFC-822 comments, RFC-2231 continuations, unquoted/escaped boundary variants, base64, quoted-printable, uuencode, **MS-TNEF `winmail.dat`**, nested `message/rfc822`)
- **PDF:** empty-password RC4/AES-128/**AES-256 (`R=5` & PDF 2.0 `R=6`)** decryption, `/ObjStm` unpacking, `/JS`/`/JavaScript`/`/Launch` extraction, `/FlateDecode`/`/ASCIIHexDecode`/`/ASCII85Decode`/`/LZWDecode`
- **Web & Scripts:** HTML normalization, generic `data:<mime>;base64,...` URI extraction, SVG `<script>`/event detection, and HTML smuggling `atob()` / PHP `base64_decode`/`gzinflate` / PowerShell `-enc` deobfuscation

### Optional Stateless `clamd` Adapter
Enable `--clamd-socket` and/or `--clamd-tcp` for zero-code drop-in integration with Nextcloud, Postfix, Rspamd, Amavis, or `clamd` client libraries. Supports stateless `INSTREAM`, `FILDES` (`SCM_RIGHTS`), `PING`, `VERSION`, `VERSIONCOMMANDS`, `STATS`, `IDSESSION`/`END`, `RELOAD`, `SHUTDOWN`. Legacy host-filesystem commands (`SCAN`/`MULTISCAN`) are intentionally omitted so the daemon never needs host filesystem read access.

### Intentionally Out of Scope
- ClamAV `bytecode.cvd`
- Legacy PE executable packers beyond UPX/NSIS (ASPack/FSG/MEW/InstallShield/AutoIt/etc.), ARJ, CHM, Symbian SIS
- Phishing URL/cert DBs (`.pdb`, `.wdb`, `.crb`) and 5 PCRE2-only `\K`/verb rules

## Security & Sandboxing

- **Memory-safe Rust** across every parser with checked arithmetic, decompression caps, image allocation caps (`16384×16384` / 64 MiB), FAT/MiniFAT & PE `.rsrc` cycle guards, O(N) wildcard verification, and ReDoS-safe regex evaluation.
- **Unconditional Linux Landlock self-sandbox (`--sandbox=auto|strict|off`):** applied after opening `.scdb` and binding listeners (inherited by all threads). Because `scour serve` never scans arbitrary host paths, Landlock ABI v1–v8 always enforces a read-only DB / no-exec `--tmpdir` allowlist, **blocks 100% of outbound TCP `connect()` and new `bind()`**, and scopes abstract Unix sockets & signals.
- **3-tier locked-down Docker deployments (`deploy/`):** ~13 MiB `FROM scratch` image (zero shell, non-root `65532`):
  - **Tier 1 Standard:** `deploy/docker-compose.tier1-standard.yml`
  - **Tier 2 Strict Seccomp + `--internal` network:** `deploy/seccomp-scour.json` + `deploy/docker-compose.tier2-strict.yml`
  - **Tier 3 Air-Gapped (`--network=none`, 64 MiB RAM, full JSON HTTP over Unix socket):** `deploy/docker-compose.tier3-airgap.yml`
  - **Turnkey signature updater sidecar:** `deploy/docker-compose.updater.yml` + `deploy/update-sigs.sh` (keeps `freshclam` + `scour compile` separate from the zero-egress scanner)

## Usage

```sh
cargo build --release

# 1. Fetch official ClamAV signatures via freshclam (verifies Talos digital signatures).
freshclam

# 2. Compile ClamAV DBs + optional YARA rules / MalwareBazaar hash feeds (~19 s, ~573 MB peak RAM).
scour compile -o /var/lib/scour/sigs.scdb [--include-pua] \
    /var/lib/clamav /etc/scour/custom.yar /etc/scour/bazaar.csv

# 3. Run the API server (TCP, air-gapped Unix socket, and/or optional clamd INSTREAM compat).
scour serve \
    --db /var/lib/scour/sigs.scdb \
    --http 127.0.0.1:8080 --api-key "$SCOUR_API_KEY"
# or with a config file:
scour serve --config /etc/scour/scour.toml

# 4. Scan uploads over HTTP (TCP or Unix socket):
curl -H "Authorization: Bearer $SCOUR_API_KEY" -F file=@upload.pdf http://127.0.0.1:8080/scan
curl -H "X-API-Key: $SCOUR_API_KEY" --data-binary @avatar.png -H "Content-Type: image/png" \
    "http://127.0.0.1:8080/scan?policy=strict"
curl --unix-socket /run/scour/scour.sock -F file=@upload.pdf http://localhost/scan
curl http://127.0.0.1:8080/health
curl -H "X-API-Key: $SCOUR_API_KEY" http://127.0.0.1:8080/metrics

# 5. Local parallel CLI scans:
scour scan --db sigs.scdb [--threads N] [--allmatch] [--alert-macros] FILE_OR_DIR...

# 6. Built-in multi-feed updater (ClamAV, ESET malware-ioc, YARA-Forge Core, Sanesecurity, AmnestyTech, MalwareBazaar):
scour update --list-feeds
scour update --feeds clamav,eset,yara-forge --feeds-dir /var/lib/scour/feeds \
    -o /var/lib/scour/sigs.scdb --reload-url http://127.0.0.1:8080/reload

# 7. Server / Desktop privilege-separated endpoint agent (real-time watcher + XOR quarantine vault + local Control API):
#    Spawns a Landlock-sandboxed `scour serve` worker automatically; never parses files in the host agent!
scour agent --db /var/lib/scour/sigs.scdb --watch ~/Downloads --listen 127.0.0.1:8081
```

> **Container deployments stay minimal:** `deploy/Dockerfile` builds with `--no-default-features`, omitting the `endpoint` feature (`ureq`/`notify`/`scour update`/`scour agent`) so the air-gapped `FROM scratch` image keeps its ~13 MiB size and zero-host-FS Landlock guarantees.

## How It Stays Fast With Tiny RAM

The Compose profiles use a disk-backed Docker volume for large uploads and reserve up to 200 MiB across active spill files. Fixed-length uploads above 4 MiB go directly to disk. Chunked uploads spill when they cross that threshold. HTTP clients receive `503` when temporary capacity is exhausted and can retry after other scans finish. The daemon settings are `--spill-max` and `--tmpdir`.

`--image-work-memory` controls concurrent fuzzy-image decodes using an estimate based on image dimensions and decoder output size. An image larger than the budget runs alone. The estimate covers image work only. Allow additional container memory for the database working set, uploads, decompression and the result cache.

- **Trigger-only LDB indexing:** compile-time AST analysis picks minimal rare required triggers (avoiding generic headers like `MZ`/`\x7fELF`), evaluating remaining subsignatures, PCREs, PE icons, and `VI:` lazily.
- **64-bit word-blocked 3-bit Bloom filters:** 4-byte anchor tables test 3 bits inside a single `u64` (~0.07% FPR) with 4× unrolled scanning and nocase anchors folded directly in.
- **Fixed-offset fast path (`SEC_FIXED`):** ~52,500 narrow fixed-offset triggers scan ~1 KB instead of the whole file.
- **Streaming `.scdb` compiler:** writes large sections directly to disk and drops them immediately (~573 MB peak RAM).
- **Deterministic anchor cost model (`src/model.bin`):** `src/model.bin` is a plain 64 KiB 2-byte/trigram frequency lookup table used at compile time to pick the rarest 4-byte trigger anchors. It contains no executable code or opaque ML weights and can be regenerated deterministically with `cargo run --bin gen_model`.

## Fuzzing

`scour` ships both a stable-Rust multi-threaded mutation fuzzer (`fuzz_runner`), **12 focused `cargo-fuzz` / LLVM `libFuzzer` targets** (`fuzz/fuzz_targets/`: `fuzz_scanner`, `fuzz_http`, `fuzz_sigs`, `fuzz_archives`, `fuzz_rar`, `fuzz_upx`, `fuzz_nsis`, `fuzz_pdf`, `fuzz_ole2`, `fuzz_mime`, `fuzz_docs`, `fuzz_img`, plus the combined `fuzz_parsers`) compiled with `overflow-checks = true`, and **ClusterFuzzLite** continuous PR + nightly fuzzing (`.clusterfuzzlite/` + `.github/workflows/cflite_*.yml`). Prior to `v0.1.0`, all 12 targets completed a **48-CPU-hour (~746M executions)** distributed ASan fuzzing campaign.

```sh
# Stable Rust (zero extra tools):
cargo run --profile fuzz --bin fuzz_runner -- --secs 30 --threads 4 /path/to/seed_corpus

# Nightly libFuzzer / OSS-Fuzz:
cargo +nightly fuzz run fuzz_scanner
cargo +nightly fuzz run fuzz_archives
cargo +nightly fuzz run fuzz_http
```

## Development Transparency, Upstream Compatibility & Security

- **AI-assisted development:** `scour` was built using AI-assisted development under human direction, architecture, and review. Because this is security-critical parsing code, safety does not rest on trust alone: every parser is written in memory-safe Rust with strict bounds/cycle/allocation caps, runs behind unconditional Linux Landlock + `FROM scratch` seccomp isolation, and is validated against `clamd 1.5.4` (1,257/1,257 differential parity), 1,937 clean real-world files (0 FPs), and concurrent reload soak tests (27,066 scans, 0 errors).
- **Upstream signature format drift:** Cisco Talos occasionally introduces new ClamAV signature modifiers or extensions. `scour compile` handles unknown/future syntax gracefully by skipping only the unrecognized rules and printing an explicit `Skipped (...)` breakdown — operators should monitor for sudden jumps in the skipped count after `freshclam` updates.
- **Audit status & vulnerability reporting:** `scour` is early-stage (`v0.1`) and has not yet undergone an independent third-party security audit. Always deploy it inside the provided sandboxed container tiers, and see [`SECURITY.md`](SECURITY.md) to report parser crashes, DoS bugs, or evasion bypasses privately.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
