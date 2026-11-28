# clamlite

A fast, low-memory, memory-safe virus-scanning daemon that runs the official
ClamAV signatures (plus optional YARA rules and threat-intel hash feeds) and
speaks both the `clamd` socket protocol (`clamdscan`, `clamdscan --fdpass`,
milters, mail gateways) and a built-in **HTTP/1.1 REST API** for scanning
uploaded files.

Signatures are compiled into a single memory-mapped database (`.cldb` v7).
The daemon stays at ~8–9 MB RSS (<1 MB anonymous RAM) compared to ~1 GB for
`clamd`. Switching to a new signature database takes milliseconds with zero
memory doubling and zero scan pause.

## Measured against clamd 1.5.4 (same host, same official signatures)

| Metric | clamd 1.5.4 | clamlite (baseline) | clamlite (v7) |
|---|---:|---:|---:|
| Startup / DB open | 13,979 ms | ~1–2 ms | **10.5 ms** (DB open 0.1 ms) |
| Resident memory, idle | ~969 MiB (956 MiB anon) | ~6 MiB | **8.5 MiB (0.54 MiB anon)** |
| 10.9 MiB Linux binary (`clambc`), fresh | 797.9 ms | 526.8 ms | **172.2 ms** (**4.6× faster**) |
| 4.3 MiB Linux binary (`git`), fresh | 339.6 ms | – | **65.0 ms** (**5.2× faster**) |
| 11.1 MiB HTML tarball (`jtreport-hotspot.tar.gz`), fresh | 4,017.7 ms | – | **459.7 ms** (**8.7× faster**) |
| 165 mixed files (6.3 MiB), 4-thread fresh | 1.122 s (5.6 MiB/s) | – | **0.079 s (79.2 MiB/s, 14.2× faster)** |
| 165 mixed files (6.3 MiB), 4-thread cached | 0.203 s (30.7 MiB/s) | no cache | **0.035 s (179.1 MiB/s, 5.8× faster)** |
| 1,505 clean system files (72.8 MiB: ELF/HTML/TXT/PDF/PNG/Py/tar.gz) | – | – | **1.16 s (62.5 MiB/s, 0.77 ms/file, 0 FPs)** |
| Apache Tika 367 real Office docs (56.9 MiB: `.doc`/`.docx`/`.xls`/`.xlsx`/`.ppt`/`.msg`) | 122.7 s (2 timeouts) | – | **2.51–4.07 s (0 FPs, 30–49× faster)** |
| CPython 65 real `.eml` emails + ClamAV 56 `other+htmlnorm` files | 2.35 s | – | **0.13 s (18× faster, 100% agreement)** |
| Official `clamav_hdb_scanfiles` unpacker stress suite (89 files) | 65 / 89 (847 ms) | – | **60 / 89 (16.9 ms, 50× faster; +16 MIME bypasses `clamd` missed)** |
| Differential parity (1,334 real-sig samples vs `clamd 1.5.4`) | 1,257 confirmed | – | **1,257 / 1,257 (100.00%)** in 0.26 s |
| Official signatures loaded | 100% | 99.93% (2,620 skipped) | **99.9998%** (+133 `.cdb` rules; only 8 body/LDB rules skipped out of 3.63M) |
| Compile time / peak RAM (`VmHWM`) | – | 32.6 s / 1.31 GB | **19.0 s / 573 MB** |
| Concurrent soak (HTTP + clamd + 5 live reloads) | – | – | **27,066 scans in 12.0 s (2,249 req/s, 0 errors)** |

## What it does and doesn't do

Supported:

- **Hashes:** file hashes (`.hdb`, `.hsb`), PE section hashes (`.mdb`, `.msb`), allow-lists (`.fp`, `.sfp`), single-pass chunked multi-hash computation, plus flat threat-intel hash feeds (`.sha256`, `.md5`, `.sha1`, MalwareBazaar `.csv`)
- **Body, logical & container rules:** `.ndb`, `.ldb`, and `.cdb` (133 official container filename/size/CRC/encryption rules + Sanesecurity `foxhole` rules), wildcards, ranges, multi-byte negated alternatives (`!(536574)`), `i`/`w`/`a`/`f` modifiers, EP/section/EOF offsets across PE/ELF/Mach-O, PE `VI:` VersionInfo, byte-compare subsignatures, `HandlerType`, and 2-byte anchor fallback
- **PCRE subsignatures:** 1,201 official PCRE rules (99.6%) — linear-time ReDoS-safe `regex::bytes` by default, with backtrack-bounded (`100,000`-step) `fancy-regex` fallback for backreferences & lookarounds
- **Perceptual image hashing & PE icons:** `fuzzy_img#` (PNG/JPEG/GIF/BMP/TIFF/WebP + HTML `data:image/...;base64,...`) and PE `.rsrc` `RT_ICON` `.idb` matching (`IconGroup1`/`IconGroup2`, 222 rules)
- **Additional signature sources:** `--include-pua` (+14,681 PUA rules), YARA compiler frontend (`.yar`/`.yara`), and threat-intel hash feeds (`.sha256`/`.md5`/`.sha1`/`.csv`)
- **Deep format unpacking, deobfuscation & recursion:**
  - Archives: ZIP (Deflate + Deflate64 + **BZip2** + **split-ZIP** + OOXML detection + external `.rels`), **7-Zip (`.7z`)**, **ISO-9660 / Joliet (`.iso`)**, **Zstd (`.zst`)**, **MS-CAB (`.cab`, Uncompressed/MSZIP)**, **CPIO (newc/CRC/odc/bin-LE/BE)**, **SZDD (LZSS)**, **BinHex 4.0 (`.hqx`)**, gzip, bzip2, xz/LZMA, tar, plus **polyglot / SFX trailing-ZIP** and **PE overlay** extraction
  - Office: OLE2 / CFBF + MS-OVBA VBA macro decompression + **`\x01Ole10Native`** embedded payloads + **PowerPoint `ExOleObjStg`** + **RTF `\objdata`** + **OneNote (`.one` desktop & WebApp)**
  - Email: MIME (`multipart/*`, RFC-822 comments, RFC-2231 continuations, smuggling-hardened unquoted/escaped boundaries, base64, quoted-printable, uuencode, **MS-TNEF `winmail.dat`**, nested `message/rfc822`)
  - PDF: **empty-password RC4/AES-128 decryption**, **`/ObjStm`** unpacking, **`/JS`/`/JavaScript`/`/Launch`** extraction, `/FlateDecode`/`/ASCIIHexDecode`/`/ASCII85Decode`/`/LZWDecode`
  - Web & Scripts: HTML entity decoding + normalization, **generic `data:<mime>;base64,...` URI extraction**, **SVG `<script>`/event detection**, and **HTML smuggling `atob()` / PHP `base64_decode`/`gzinflate` / PowerShell `-enc` UTF-16LE base64** deobfuscation
- **Daemon, `clamd` protocol, HTTP/1.1 REST API & policy alerts:**
  - `clamd` socket/TCP: `PING`, `VERSION`, `VERSIONCOMMANDS`, `INSTREAM`, `FILDES` (`SCM_RIGHTS`), `SCAN`, `CONTSCAN`, parallel `MULTISCAN`, `ALLMATCHSCAN`, `RELOAD`, `SHUTDOWN`, `STATS`, `IDSESSION`/`END`
  - Built-in HTTP/1.1 API (`--http 127.0.0.1:8080 [--api-key KEY]`): `POST /scan[?allmatch=1]` returns verdict + `detected_type`, `entropy`, and `signals` (`macros`, `pdf_js`, `svg_script`, `encrypted`, `polyglot`, `external_rels`, `archive_entries`); plus `GET /health`, `GET /stats`, `POST /reload`
  - Opt-in policy alerts: `--alert-encrypted`, `--alert-exceeds-max`, `--alert-macros`, `--alert-pdf-js`, `--alert-svg-script`, `--alert-polyglot`
- **Result cache:** 16-shard concurrent cache keyed by `(db_generation, allmatch, size, BLAKE3)` caching full `ScanReport`s

Not supported:

- **Bytecode signatures:** `bytecode.cvd`
- **Executable packers (UPX/NSIS/ASPack/InstallShield/AutoIt, etc.), RAR, ARJ, CHM, Symbian SIS**
- **Phishing URL/cert databases (`.pdb`, `.wdb`, `.crb`)** and 5 PCRE2-only rules using `\K`/verbs

## Security & Safety vs `clamd`

- **Memory-safe Rust** for all parsers (PE, ELF, Mach-O, PNG/JPEG/GIF/BMP/TIFF/WebP, ZIP, gzip, bzip2, xz, tar, OLE2/VBA, MIME, PDF, hex patterns, HTTP/1.1) with checked arithmetic and strict resource limits.
- **No `SIGBUS` on concurrent file truncation:** external scanned files are never `mmap`'d directly (read into RAM up to 4 MiB or copied into a private unlinked `0600` temp file).
- **TOCTOU & FIFO/symlink defense:** scanned paths are opened with `O_NOFOLLOW | O_NONBLOCK` and `fstat`-verified as regular files (`S_ISREG`).
- **In-process Linux Landlock self-sandbox (`--sandbox=auto|strict|off`):** applied right after opening `.cldb` and binding listeners (inherited by all threads). On Linux kernels with Landlock ABI v1–v8, enforces a strict read-only DB / no-exec `--tmpdir` filesystem allowlist, **blocks 100% of outbound TCP `connect()` and new `bind()`** (preventing SSRF/reverse shells even when serving `--http`), and scopes abstract Unix sockets & signals. `--sandbox=strict` is fail-closed and disables `SCAN` path-scanning commands.
- **3-tier locked-down Docker deployments (`deploy/`):** ~13 MiB `FROM scratch` image (zero shell, non-root `65532`) with Tier 1 Standard (`deploy/docker-compose.tier1-standard.yml`), Tier 2 Strict Seccomp + `--internal` network (`deploy/seccomp-clamlite.json`, `deploy/docker-compose.tier2-strict.yml`), and Tier 3 Air-Gapped `--network=none` 64 MiB Unix socket (`deploy/docker-compose.tier3-airgap.yml`).
- **ReDoS & decompression-bomb defense:** linear-time regex by default + hard `100,000`-step backtrack cap on fancy PCREs, image dimension/allocation caps (`16384×16384` / 64 MiB), O(N) incremental wildcard verification, capped ZIP header reservations, FAT/MiniFAT cycle detection in OLE2, cyclic PE `.rsrc` guard, constant-time API key comparison, socket read + write timeouts, structural `.cldb` validation on open, and Linux `PR_SET_NO_NEW_PRIVS` + hardened systemd service.

## Usage

```sh
cargo build --release

# 1. Download official signatures with freshclam (verifies Talos' digital signatures).
freshclam

# 2. Compile ClamAV DBs + optional YARA rules / MalwareBazaar hash feeds (~18 s, ~573 MB peak RAM).
clamlite compile -o /var/lib/clamlite/sigs.cldb [--include-pua] \
    /var/lib/clamav /etc/clamlite/custom.yar /etc/clamlite/bazaar.csv

# 3. Run the daemon (clamd socket, HTTP REST API, or both).
clamlite serve \
    --db /var/lib/clamlite/sigs.cldb \
    --socket /run/clamlite/clamlite.sock --socket-mode 0660 \
    --http 127.0.0.1:8080 --api-key "$CLAMLITE_API_KEY"
# or:
clamlite serve --config /etc/clamlite/clamlite.conf

# 4. Scan an uploaded file over HTTP (multipart form or raw binary):
curl -H "Authorization: Bearer $CLAMLITE_API_KEY" -F file=@upload.pdf http://127.0.0.1:8080/scan
curl -H "X-API-Key: $CLAMLITE_API_KEY" --data-binary @upload.pdf "http://127.0.0.1:8080/scan?allmatch=1"
curl http://127.0.0.1:8080/health

# 5. Parallel CLI scans:
clamlite scan --db sigs.cldb [--threads N] [--allmatch] [--alert-encrypted] FILE_OR_DIR...
```

## How it stays fast with little memory

- **Trigger-only LDB indexing:** each logical expression AST is analyzed at compile time to select a minimal, rarest required trigger set (avoiding file-magic headers like `MZ`/`\x7fELF` when payload branches exist). Remaining subsignatures, PCREs, PE icons, and `VI:` VersionInfo checks are evaluated lazily with short-circuiting `AND`/`OR` only when a trigger fires.
- **64-bit word-blocked 3-bit Bloom filters:** each 4-byte anchor table checks 3 bits inside a single `u64` word (~0.07% FPR, ~45× fewer bucket probes than a 1-bit bitmap), with 4× unrolled scanning and nocase anchors folded directly into exact tables.
- **Fixed-offset fast path (`SEC_FIXED`):** ~52,500 narrow fixed-offset triggers (`0`, `EP`, `EOF`, `S0..Sn`, `SL`) — including bounded prefixes of wildcard rules — scan only ~1 KB of a file instead of polluting the full-file scan.
- **Streaming `.cldb` compiler:** writes large sections directly to disk and drops them before building subsequent tables, cutting compile peak RAM by ~56% vs baseline (1.31 GB -> 573 MB).
